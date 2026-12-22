"""GitHub Advisory Database lookup.

Two complementary paths are used:

1. Direct package + version queries for Nmap services that map to a GitHub
   ecosystem package (`ecosystem` + `affects=package@version`).
2. CVE-linked enrichment: NVD CVE findings from the previous stage are looked
   up via `cve_id=...` to add GitHub advisories (and ecosystem details) for
   open-source services such as Apache HTTP Server or OpenSSH that are not
   published as installable ecosystem packages.

Rate limits: without GITHUB_TOKEN the REST API allows 60 requests/hour. The
module respects the server headers and stops gracefully with a warning when
the limit is reached.
"""
from __future__ import annotations

import os
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from ..config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
    GITHUB_MAX_REQUESTS_PER_SCAN,
    GITHUB_TIMEOUT_SECONDS,
    GITHUB_TOKEN_ENV,
    USER_AGENT,
)
from ..errors import ScanCancelled
from ..models import Finding, Service, clean_version
from ..routing import RoutingPlan
from ..service_intel import github_package_for, service_lookup
from .base import ModuleResult, ScanContext

_SEVERITY_SCORE_FALLBACK = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 2.5,
    "unknown": 0.0,
}


class GitHubError(Exception):
    def __init__(self, message: str, stop: bool = True) -> None:
        super().__init__(message)
        self.stop = stop


class GitHubAdvisoryClient:
    def __init__(
        self,
        token: Optional[str] = None,
        api_url: str = GITHUB_API_URL,
        timeout: float = GITHUB_TIMEOUT_SECONDS,
        max_requests: int = GITHUB_MAX_REQUESTS_PER_SCAN,
        http_get: Optional[Callable[..., Any]] = None,
    ) -> None:
        if token is None:
            token = os.environ.get(GITHUB_TOKEN_ENV, "")
        self.token = (token or "").strip()
        self.api_url = api_url
        self.timeout = float(timeout)
        self.max_requests = int(max_requests)
        self._http_get = http_get or requests.get
        self.requests_made = 0
        self.remaining: Optional[int] = None
        self.limit: Optional[int] = None
        self.reset_at: Optional[int] = None
        self.rate_limited = False

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def fetch_page(
        self,
        params: Dict[str, Any],
        page: int = 1,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[Dict[str, Any]]:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Scan wurde abgebrochen.")
        if self.requests_made >= self.max_requests:
            raise GitHubError(
                f"GitHub-Anfragenlimit pro Scan ({self.max_requests}) erreicht.", stop=True
            )
        if self.remaining is not None and self.remaining <= 0:
            self.rate_limited = True
            raise GitHubError("GitHub-API-Rate-Limit erreicht.", stop=True)

        query = dict(params)
        query["per_page"] = 100
        query["page"] = page
        self.requests_made += 1
        try:
            response = self._http_get(
                self.api_url,
                params=query,
                headers=self._headers(),
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise GitHubError(f"GitHub-API nicht erreichbar: {exc}", stop=True) from exc

        headers = getattr(response, "headers", {}) or {}
        remaining_raw = headers.get("X-RateLimit-Remaining", headers.get("x-ratelimit-remaining"))
        limit_raw = headers.get("X-RateLimit-Limit", headers.get("x-ratelimit-limit"))
        reset_raw = headers.get("X-RateLimit-Reset", headers.get("x-ratelimit-reset"))
        try:
            if remaining_raw is not None:
                self.remaining = int(remaining_raw)
        except (TypeError, ValueError):
            pass
        try:
            if limit_raw is not None:
                self.limit = int(limit_raw)
        except (TypeError, ValueError):
            pass
        try:
            if reset_raw is not None:
                self.reset_at = int(reset_raw)
        except (TypeError, ValueError):
            pass

        status = int(getattr(response, "status_code", 0))
        if status == 200:
            try:
                data = response.json()
            except ValueError as exc:
                raise GitHubError("GitHub-API lieferte ungültiges JSON.", stop=True) from exc
            if not isinstance(data, list):
                raise GitHubError("GitHub-API lieferte ein unerwartetes Format.", stop=True)
            return data

        message = ""
        try:
            body = response.json()
            if isinstance(body, dict):
                message = str(body.get("message") or "")
        except ValueError:
            message = (getattr(response, "text", "") or "")[:200]
        lowered = message.lower()
        if status in (403, 429) and (
            (self.remaining is not None and self.remaining <= 0) or "rate limit" in lowered
        ):
            self.remaining = 0
            self.rate_limited = True
            raise GitHubError(
                f"GitHub-API-Rate-Limit erreicht (HTTP {status}): {message or 'rate limit'}",
                stop=True,
            )
        if status in (401, 403, 429) or status >= 500:
            raise GitHubError(
                f"GitHub-API-Fehler HTTP {status}: {message or 'Unbekannter Fehler'}", stop=True
            )
        raise GitHubError(
            f"GitHub-API-Anfrage abgelehnt (HTTP {status}): {message or 'Unbekannter Fehler'}",
            stop=False,
        )

    def fetch_all(
        self,
        params: Dict[str, Any],
        cancel_event: Optional[threading.Event] = None,
        max_pages: int = 5,
    ) -> List[Dict[str, Any]]:
        advisories: List[Dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            data = self.fetch_page(params, page=page, cancel_event=cancel_event)
            advisories.extend(adv for adv in data if isinstance(adv, dict))
            if len(data) < 100:
                break
        return advisories


def pick_advisory_score(advisory: Dict[str, Any]) -> Tuple[float, str, str, bool]:
    """Return (score, score_basis, vector, has_cvss).

    GitHub reports CVSS data in `cvss_severities` (cvss_v4 / cvss_v3); the
    legacy `cvss` field can contain null/0.0 values for unavailable scores.
    Real CVSS values are preferred; only when none exists the GitHub severity
    is mapped to a transparent estimated score.
    """
    candidates: List[Tuple[int, float, str]] = []

    def add_candidate(rank: int, block: Any) -> None:
        if not isinstance(block, dict) or block.get("score") is None:
            return
        block_vector = str(block.get("vector_string") or "").strip()
        try:
            candidate = float(block["score"])
        except (TypeError, ValueError):
            return
        # GitHub sometimes reports 0.0 with no vector for an unavailable score.
        if candidate > 0.0 or block_vector:
            candidates.append((rank, max(0.0, min(10.0, candidate)), block_vector))

    severities = advisory.get("cvss_severities") or {}
    if isinstance(severities, dict):
        add_candidate(0, severities.get("cvss_v4"))
        add_candidate(1, severities.get("cvss_v3"))
    add_candidate(2, advisory.get("cvss"))

    if candidates:
        # Prefer CVSS v4 over v3 over legacy; among equals prefer a real > 0 score.
        candidates.sort(key=lambda item: (item[0], 0 if item[1] > 0.0 else 1))
        _, score, vector = candidates[0]
        version = ""
        if vector.startswith("CVSS:"):
            version = vector.split("/", 1)[0].replace("CVSS:", "")
        basis = f"CVSS v{version} (GitHub)" if version else "CVSS (GitHub Advisory)"
        return round(score, 1), basis, vector, True
    severity = str(advisory.get("severity") or "unknown").lower()
    fallback = _SEVERITY_SCORE_FALLBACK.get(severity, 0.0)
    return fallback, "Schweregrad (GitHub, geschätzt)", "", False


def _vulnerability_ranges(
    advisory: Dict[str, Any], ecosystem: str = "", package: str = ""
) -> Tuple[List[str], List[str], List[str]]:
    """Collect affected packages, version ranges and first patched versions."""
    packages: List[str] = []
    ranges: List[str] = []
    patched: List[str] = []
    eco_l = ecosystem.lower()
    pkg_l = package.lower()
    for vuln in advisory.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg_info = vuln.get("package") or {}
        eco = str(pkg_info.get("ecosystem") or "")
        name = str(pkg_info.get("name") or "")
        if ecosystem and package and (eco.lower() != eco_l or name.lower() != pkg_l):
            # For direct lookups prefer entries of the queried package, but
            # fall back to all entries if the API returned alias packages only.
            if not packages and not ranges:
                pass
            else:
                continue
        label = f"{eco}:{name}".strip(":")
        if label and label not in packages:
            packages.append(label)
        rng = str(vuln.get("vulnerable_version_range") or "").strip()
        if rng and rng not in ranges:
            ranges.append(rng)
        first = vuln.get("first_patched_version")
        if first:
            text = str(first).strip()
            if text and text not in patched:
                patched.append(text)
    # If filtering by package dropped everything, use all vulnerability entries.
    if not packages and not ranges and (ecosystem or package):
        for vuln in advisory.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            pkg_info = vuln.get("package") or {}
            label = f"{pkg_info.get('ecosystem', '')}:{pkg_info.get('name', '')}".strip(":")
            if label and label not in packages:
                packages.append(label)
            rng = str(vuln.get("vulnerable_version_range") or "").strip()
            if rng and rng not in ranges:
                ranges.append(rng)
            first = vuln.get("first_patched_version")
            if first and str(first).strip() not in patched:
                patched.append(str(first).strip())
    return packages, ranges, patched


def _cwe_ids(advisory: Dict[str, Any]) -> List[str]:
    cwes: List[str] = []
    for item in advisory.get("cwes") or []:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("cwe_id") or "").strip()
        if cid and cid not in cwes:
            cwes.append(cid)
    for cid in advisory.get("cwe_ids") or []:
        text = str(cid).strip()
        if text and text not in cwes:
            cwes.append(text)
    return cwes


def _advisory_references(advisory: Dict[str, Any]) -> List[str]:
    refs: List[str] = []
    html_url = str(advisory.get("html_url") or "").strip()
    ghsa_id = str(advisory.get("ghsa_id") or "").strip()
    if not html_url and ghsa_id:
        html_url = f"https://github.com/advisories/{ghsa_id}"
    if html_url:
        refs.append(html_url)
    for url in advisory.get("references") or []:
        if isinstance(url, dict):
            url = url.get("url")
        text = str(url or "").strip()
        if text and text not in refs:
            refs.append(text)
    return refs


class GitHubAdvisoryModule:
    key = "github"

    def __init__(self, ctx: ScanContext, client: Optional[GitHubAdvisoryClient] = None) -> None:
        self.ctx = ctx
        self._client = client

    def _make_finding(
        self,
        advisory: Dict[str, Any],
        service: Service,
        match_type: str,
        ecosystem: str = "",
        package: str = "",
        version: str = "",
    ) -> Finding:
        ghsa_id = str(advisory.get("ghsa_id") or "").strip()
        cve_id = str(advisory.get("cve_id") or "").strip()
        summary = str(advisory.get("summary") or "").strip()
        description = str(advisory.get("description") or summary).strip()
        identifier = ghsa_id or cve_id or "GHSA-?"
        title = summary or identifier
        score, basis, vector, has_cvss = pick_advisory_score(advisory)
        packages, ranges, patched = _vulnerability_ranges(advisory, ecosystem, package)
        cwes = _cwe_ids(advisory)
        details: Dict[str, Any] = {
            "ghsa_id": ghsa_id,
            "cve_id": cve_id,
            "github_severity": str(advisory.get("severity") or ""),
            "match_type": match_type,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "affected_packages": packages,
            "vulnerable_version_ranges": ranges,
            "first_patched_versions": patched,
            "published_at": str(advisory.get("published_at") or ""),
            "updated_at": str(advisory.get("updated_at") or ""),
            "cwe": cwes,
            "has_cvss": has_cvss,
            "advisory_url": str(advisory.get("html_url") or (f"https://github.com/advisories/{ghsa_id}" if ghsa_id else "")),
        }
        if match_type == "Paket + Version":
            evidence = f"GitHub Advisory: {ecosystem}:{package}@{version}"
            if ranges:
                evidence += f" · betroffene Bereiche: {' | '.join(ranges[:4])}"
            if patched:
                evidence += f" · Fix: {', '.join(patched[:4])}"
        else:
            linked = f" über {details.get('cve_id') or 'CVE'}"
            if packages:
                affected = ", ".join(f"{p} ({r})" if r else p for p, r in zip(packages, ranges or [""] * len(packages)))
                evidence = f"GitHub Advisory{linked} · betroffene Pakete: {affected[:240]}"
            else:
                evidence = f"GitHub Advisory{linked} · verknüpft mit NVD-CVE"
        return Finding(
            source="GitHub Advisory",
            category="GHSA",
            title=title,
            score=score,
            score_basis=basis,
            identifier=identifier,
            service=service.label,
            port=service.port,
            protocol=service.protocol,
            description=description,
            evidence=evidence,
            cvss_vector=vector,
            references=_advisory_references(advisory),
            details=details,
        )

    def _cve_services_from_nvd(self) -> Tuple[Dict[str, List[Service]], Dict[str, float]]:
        lookup = service_lookup(self.ctx.services)
        cve_services: Dict[str, List[Service]] = {}
        cve_scores: Dict[str, float] = {}
        for finding in self.ctx.findings:
            if finding.source != "NVD":
                continue
            cve = (finding.identifier or "").upper()
            if not cve.startswith("CVE-"):
                continue
            service = lookup.get((finding.port, (finding.protocol or "tcp").lower()))
            if service is None:
                continue
            bucket = cve_services.setdefault(cve, [])
            if all(existing.key != service.key for existing in bucket):
                bucket.append(service)
            cve_scores[cve] = max(cve_scores.get(cve, 0.0), float(finding.score or 0.0))
        return cve_services, cve_scores

    def run(self, plan: RoutingPlan) -> ModuleResult:
        result = ModuleResult()
        ctx = self.ctx
        groups: Dict[Tuple[str, str, str], List[Service]] = {}
        for service in plan.github_services:
            hint = github_package_for(service)
            version = clean_version(service.version)
            if not hint:
                continue
            if not version:
                ctx.log(f"GitHub: {service.label} hat keine erkannte Version – Paketabgleich übersprungen.", "info")
                continue
            ecosystem, package = hint
            groups.setdefault((ecosystem, package, version), []).append(service)

        cve_services, cve_scores = self._cve_services_from_nvd()
        cve_list = sorted(cve_services.keys(), key=lambda cve: (-cve_scores.get(cve, 0.0), cve))
        total_cves = len(cve_list)

        if not groups and not cve_list:
            ctx.log(
                "GitHub Advisory: keine Paket-Mappings und keine NVD-CVEs für eine CVE-Verknüpfung – Modul übersprungen.",
                "info",
            )
            ctx.progress("github", 1.0, "Keine GitHub-Prüfziele")
            return result

        client = self._client or GitHubAdvisoryClient()
        ctx.log(
            "GitHub Advisory: "
            f"{'Token aktiv' if client.token else 'kein GITHUB_TOKEN (Limit 60 Anfragen/Stunde)'} · "
            f"{len(groups)} Paketgruppe(n), {total_cves} CVE(s) für CVE-Verknüpfung.",
            "module",
        )

        total_units = max(1, len(groups) + total_cves)
        done_units = 0
        new_findings = 0
        added_advisories: set = set()
        stop_queries = False
        budget_warned = False

        def progress(detail: str) -> None:
            ctx.progress("github", min(1.0, done_units / total_units), detail)

        def emit_advisory(
            advisory: Dict[str, Any],
            service: Service,
            match_type: str,
            ecosystem: str = "",
            package: str = "",
            version: str = "",
        ) -> None:
            nonlocal new_findings
            if advisory.get("withdrawn_at") or advisory.get("is_withdrawn"):
                return
            finding = self._make_finding(advisory, service, match_type, ecosystem, package, version)
            if ctx.emit_finding(finding):
                new_findings += 1
                added_advisories.add((finding.identifier, service.key))

        # --- 1) Direct package + version queries ---------------------------
        for (ecosystem, package, version), services in groups.items():
            ctx.check_cancel()
            progress(f"GitHub: {ecosystem}:{package}@{version}")
            if stop_queries:
                done_units += 1
                continue
            ctx.log(f"GitHub: frage {ecosystem}:{package}@{version} ab …", "module")
            params = {"ecosystem": ecosystem, "affects": f"{package}@{version}"}
            try:
                advisories = client.fetch_all(params, ctx.cancel_event, max_pages=5)
            except ScanCancelled:
                raise
            except GitHubError as exc:
                done_units += 1
                if exc.stop:
                    stop_queries = True
                    if client.rate_limited:
                        message = (
                            "GitHub-API-Rate-Limit erreicht – direkte Paketabfragen gestoppt. "
                            "Setze GITHUB_TOKEN für ein höheres Limit (5.000 Anfragen/Stunde)."
                        )
                        result.warnings.append(message)
                        ctx.log(message, "warn")
                    elif client.requests_made >= client.max_requests:
                        budget_warned = True
                        message = f"GitHub-Anfragenlimit pro Scan ({client.max_requests}) erreicht – weitere Abfragen gestoppt."
                        result.warnings.append(message)
                        ctx.log(message, "warn")
                    else:
                        message = f"GitHub-Advisory-Abfrage fehlgeschlagen: {exc}"
                        result.errors.append(message)
                        ctx.log(message, "error")
                else:
                    ctx.log(f"GitHub: Anfrage für {ecosystem}:{package}@{version} abgelehnt: {exc}", "warn")
                continue
            for advisory in advisories:
                for service in services:
                    emit_advisory(advisory, service, "Paket + Version", ecosystem, package, version)
            ctx.log(
                f"GitHub: {ecosystem}:{package}@{version} → {len(advisories)} Advisory(s).",
                "ok" if advisories else "info",
            )
            done_units += 1
            progress(f"GitHub: {ecosystem}:{package}@{version} geprüft")

        # --- 2) CVE-linked enrichment via NVD findings ---------------------
        if cve_list:
            ctx.log(
                f"GitHub: CVE-Verknüpfung für {total_cves} CVE(s) aus NVD-Funden "
                f"(Remaining laut API: {client.remaining if client.remaining is not None else 'unbekannt'}).",
                "module",
            )
        queried_cves = 0
        for index, cve in enumerate(cve_list, start=1):
            ctx.check_cancel()
            if stop_queries:
                break
            progress(f"GitHub: CVE-Verknüpfung {index}/{total_cves} · {cve}")
            if index == 1 or index % 10 == 0:
                ctx.log(f"GitHub: CVE-Abfrage {index}/{total_cves} ({cve}) …", "module")
            try:
                advisories = client.fetch_all({"cve_id": cve}, ctx.cancel_event, max_pages=2)
            except ScanCancelled:
                raise
            except GitHubError as exc:
                if exc.stop:
                    stop_queries = True
                    if client.rate_limited:
                        message = (
                            f"GitHub-API-Rate-Limit erreicht – CVE-Verknüpfung nach {queried_cves} von {total_cves} "
                            "CVE(s) gestoppt. Setze GITHUB_TOKEN für ein höheres Limit (5.000 Anfragen/Stunde)."
                        )
                        result.warnings.append(message)
                        ctx.log(message, "warn")
                    elif client.requests_made >= client.max_requests:
                        budget_warned = True
                        message = (
                            f"GitHub-Anfragenlimit pro Scan ({client.max_requests}) erreicht – CVE-Verknüpfung "
                            f"nach {queried_cves} von {total_cves} CVE(s) gestoppt."
                        )
                        result.warnings.append(message)
                        ctx.log(message, "warn")
                    else:
                        message = f"GitHub-CVE-Abfrage fehlgeschlagen: {exc}"
                        result.errors.append(message)
                        ctx.log(message, "error")
                else:
                    ctx.log(f"GitHub: CVE {cve} abgelehnt: {exc}", "warn")
                done_units += 1
                continue
            queried_cves += 1
            for advisory in advisories:
                for service in cve_services.get(cve, []):
                    before = new_findings
                    emit_advisory(advisory, service, "CVE-Verknüpfung (NVD)")
                    if new_findings > before:
                        ghsa = advisory.get("ghsa_id") or advisory.get("cve_id") or "Advisory"
                        ctx.log(
                            f"GitHub: {ghsa} zu {cve} gefunden ({service.label}).", "ok"
                        )
            done_units += 1
            progress(f"GitHub: {index}/{total_cves} CVE(s) verknüpft")

        if not budget_warned and not stop_queries and client.remaining is not None and not client.token:
            ctx.log(
                f"GitHub: API-Kontingent nach diesem Lauf: {client.remaining} Anfrage(n) verbleibend.",
                "info",
            )
        ctx.progress("github", 1.0, "GitHub Advisory abgeschlossen")
        ctx.log(
            f"GitHub Advisory abgeschlossen: {new_findings} Fund(e), {client.requests_made} API-Anfrage(n).",
            "ok",
        )
        return result
