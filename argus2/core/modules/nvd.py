"""NVD CVE lookup with structured CPE mapping and a local JSON cache.

* CPE 2.2/2.3 names from Nmap are normalized to CPE 2.3 and sent to the
  official NVD CVE API 2.0 (`cpeName`).
* Every API response is stored per CPE in a local JSON file.
* The cache file age is checked against 24 hours. If the file (or a cached
  feed) is older, a daemon thread refreshes the stale entries in the
  background while the scan continues.
"""
from __future__ import annotations

import copy
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from ..cache import (
    age_hours_from_iso,
    atomic_write_json,
    file_age_seconds,
    iso_utc,
    load_json,
)
from ..config import (
    NVD_API_KEY_ENV,
    NVD_API_URL,
    NVD_CACHE_TTL_HOURS,
    NVD_MAX_PAGES,
    NVD_PAGE_SIZE,
    NVD_TIMEOUT_SECONDS,
    USER_AGENT,
    nvd_cache_path,
)
from ..errors import ScanCancelled
from ..models import Finding, Service
from ..routing import RoutingPlan
from .base import ModuleResult, ScanContext

_METRIC_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]


class NvdError(Exception):
    """NVD API or cache error."""


def short_summary(text: str, max_len: int = 110) -> str:
    clean = re.sub(r"\s+", " ", text or "").strip()
    if len(clean) <= max_len:
        return clean
    cut = clean[:max_len]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "…"


def _pick_metric(cve: Dict[str, Any]) -> Tuple[float, str, str, str, bool]:
    """Return (score, cvss_version, vector, nvd_severity, has_cvss)."""
    metrics = cve.get("metrics") or {}
    if not isinstance(metrics, dict):
        return 0.0, "", "", "", False
    keys = list(_METRIC_KEYS)
    for key in metrics:
        if key.startswith("cvssMetric") and key not in keys:
            keys.append(key)
    for key in keys:
        entries = metrics.get(key) or []
        if not isinstance(entries, list) or not entries:
            continue
        ordered = [e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"]
        ordered += [e for e in entries if isinstance(e, dict) and e.get("type") != "Primary"]
        for entry in ordered:
            data = entry.get("cvssData") or {}
            raw_score = data.get("baseScore")
            if raw_score is None:
                continue
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                continue
            version = str(data.get("version") or "").strip()
            vector = str(data.get("vectorString") or "").strip()
            severity = str(entry.get("baseSeverity") or data.get("baseSeverity") or "").strip()
            return score, version, vector, severity, True
    return 0.0, "", "", "", False


def parse_nvd_vulnerability(cve: Dict[str, Any], queried_cpe: str = "") -> Dict[str, Any]:
    """Normalize one NVD API 2.0 CVE object for cache and reporting."""
    descriptions = cve.get("descriptions") or []
    by_lang: Dict[str, str] = {}
    fallback = ""
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value") or "").strip()
        lang = str(item.get("lang") or "").lower()
        if value and not fallback:
            fallback = value
        if value and lang and lang not in by_lang:
            by_lang[lang] = value
    description = by_lang.get("de") or by_lang.get("en") or fallback

    score, version, vector, nvd_severity, has_cvss = _pick_metric(cve)
    if has_cvss:
        basis = f"CVSS v{version}" if version else "CVSS"
    else:
        basis = "ohne CVSS"

    cwes: List[str] = []
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            value = str(desc.get("value") or "").strip()
            if value and value not in ("NVD-CWE-noinfo", "NVD-CWE-Other") and value not in cwes:
                cwes.append(value)

    references: List[str] = []
    for ref in cve.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if url and url not in references:
            references.append(url)

    criteria: List[str] = []
    exact: List[str] = []
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict):
                    continue
                crit = str(match.get("criteria") or "").strip()
                if not crit:
                    continue
                if crit == queried_cpe and crit not in exact:
                    exact.append(crit)
                if crit not in criteria:
                    criteria.append(crit)
                if len(criteria) >= 5 and len(exact) >= 1:
                    break
    affected = exact[:1] if exact else criteria[:3]

    return {
        "id": str(cve.get("id") or "").strip(),
        "description": description,
        "published": str(cve.get("published") or "").strip(),
        "last_modified": str(cve.get("lastModified") or "").strip(),
        "vuln_status": str(cve.get("vulnStatus") or "").strip(),
        "source_identifier": str(cve.get("sourceIdentifier") or "").strip(),
        "score": round(max(0.0, min(10.0, score)), 1) if has_cvss else 0.0,
        "has_cvss": has_cvss,
        "cvss_version": version,
        "score_basis": basis,
        "cvss_vector": vector,
        "nvd_severity": nvd_severity,
        "cwe": cwes,
        "references": references,
        "affected_criteria": affected,
        "query_cpe": queried_cpe,
    }


class NvdClient:
    """Thread-safe NVD API client with local JSON feed cache."""

    def __init__(
        self,
        cache_path: Optional[Path] = None,
        api_key: Optional[str] = None,
        ttl_hours: float = NVD_CACHE_TTL_HOURS,
        timeout: float = NVD_TIMEOUT_SECONDS,
        auto_refresh: bool = True,
        api_url: str = NVD_API_URL,
        http_get: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.cache_path = Path(cache_path) if cache_path else nvd_cache_path()
        self.api_url = api_url
        self.ttl_hours = float(ttl_hours)
        self.ttl_seconds = self.ttl_hours * 3600.0
        if api_key is None:
            api_key = os.environ.get(NVD_API_KEY_ENV, "")
        self.api_key = (api_key or "").strip()
        self.timeout = float(timeout)
        self._http_get = http_get or requests.get
        self._lock = threading.RLock()
        self._key_locks_guard = threading.Lock()
        self._key_locks: Dict[str, threading.Lock] = {}
        self._throttle_lock = threading.Lock()
        self._next_slot = 0.0
        self._refresh_thread: Optional[threading.Thread] = None
        self.background_messages: List[str] = []
        self.cache_created_at_load = False
        self.cache_was_stale = False
        self._data = self._load_cache()
        if auto_refresh and self.cache_was_stale:
            self._start_background_refresh()

    # -- cache handling -----------------------------------------------------
    def _load_cache(self) -> Dict[str, Any]:
        data: Optional[Any] = None
        file_stale = False
        if self.cache_path.exists():
            age = file_age_seconds(self.cache_path)
            file_stale = age is None or age > self.ttl_seconds
            loaded = load_json(self.cache_path)
            if isinstance(loaded, dict) and isinstance(loaded.get("feeds"), dict):
                data = loaded
                data.setdefault("version", 1)
                data.setdefault("updated_at", "")
                top_age = age_hours_from_iso(data.get("updated_at"))
                if top_age is None or top_age > self.ttl_hours:
                    file_stale = True
            else:
                # Corrupt or foreign file: start with an empty cache but mark
                # it stale so a refresh can run.
                file_stale = True
        if data is None:
            data = {"version": 1, "updated_at": iso_utc(), "feeds": {}}
            self.cache_created_at_load = True
        feeds = data.get("feeds") or {}
        stale_entries = False
        for entry in feeds.values():
            if not isinstance(entry, dict):
                stale_entries = True
                continue
            hours = age_hours_from_iso(entry.get("fetched_at"))
            if hours is None or hours > self.ttl_hours:
                stale_entries = True
        self.cache_was_stale = bool(self.cache_path.exists() and (file_stale or stale_entries))
        return data

    def _save_locked(self) -> None:
        self._data["version"] = 1
        self._data["updated_at"] = iso_utc()
        try:
            atomic_write_json(self.cache_path, self._data)
        except OSError as exc:
            self.background_messages.append(f"Cache konnte nicht geschrieben werden: {exc}")

    def _store_feed(self, cpe: str, vulnerabilities: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._data["feeds"][cpe] = {
                "fetched_at": iso_utc(),
                "cpe": cpe,
                "vulnerabilities": vulnerabilities,
            }
            self._save_locked()

    def _key_lock(self, cpe: str) -> threading.Lock:
        with self._key_locks_guard:
            lock = self._key_locks.get(cpe)
            if lock is None:
                lock = threading.Lock()
                self._key_locks[cpe] = lock
            return lock

    def _entry_hours(self, entry: Dict[str, Any]) -> Optional[float]:
        return age_hours_from_iso(entry.get("fetched_at"))

    def _fresh_entry(self, cpe: str) -> Optional[List[Dict[str, Any]]]:
        with self._lock:
            entry = self._data["feeds"].get(cpe)
            if not isinstance(entry, dict):
                return None
            hours = self._entry_hours(entry)
            if hours is None or hours > self.ttl_hours:
                return None
            return copy.deepcopy(entry.get("vulnerabilities") or [])

    def get_cached(self, cpe: str, allow_stale: bool = False) -> Optional[List[Dict[str, Any]]]:
        """Return cached vulnerabilities (fresh, or stale when allowed)."""
        fresh = self._fresh_entry(cpe)
        if fresh is not None or not allow_stale:
            return fresh
        with self._lock:
            entry = self._data["feeds"].get(cpe)
            if isinstance(entry, dict):
                return copy.deepcopy(entry.get("vulnerabilities") or [])
        return None

    def cache_file_age_hours(self) -> Optional[float]:
        age = file_age_seconds(self.cache_path)
        return None if age is None else age / 3600.0

    # -- background refresh -------------------------------------------------
    def _start_background_refresh(self) -> None:
        if self._refresh_thread is not None and self._refresh_thread.is_alive():
            return
        thread = threading.Thread(
            target=self._refresh_worker, name="argus-nvd-refresh", daemon=True
        )
        self._refresh_thread = thread
        self.background_messages.append(
            "NVD-Cache ist älter als 24 h – Hintergrundaktualisierung gestartet."
        )
        thread.start()

    def _refresh_worker(self) -> None:
        with self._lock:
            cpes = list(self._data["feeds"].keys())
        failed = False
        refreshed = 0
        for cpe in cpes:
            with self._lock:
                entry = self._data["feeds"].get(cpe)
            if not isinstance(entry, dict):
                continue
            hours = self._entry_hours(entry)
            if hours is not None and hours <= self.ttl_hours:
                continue
            lock = self._key_lock(cpe)
            if not lock.acquire(blocking=False):
                continue
            try:
                if self._fresh_entry(cpe) is not None:
                    continue
                vulns = self._fetch_cpe(cpe, None)
                self._store_feed(cpe, vulns)
                refreshed += 1
                self.background_messages.append(f"NVD-Hintergrundaktualisierung: {cpe} ({len(vulns)} CVE(s))")
            except ScanCancelled:
                break
            except Exception as exc:  # background thread must never crash the app
                failed = True
                self.background_messages.append(
                    f"NVD-Hintergrundaktualisierung fehlgeschlagen für {cpe}: {exc}"
                )
                break
            finally:
                lock.release()
        if not failed:
            with self._lock:
                # Refresh the top-level cache timestamp even when only the file
                # age had expired and no individual feed needed a reload.
                self._save_locked()
            if refreshed:
                self.background_messages.append(
                    f"NVD-Hintergrundaktualisierung abgeschlossen ({refreshed} Feed(s))."
                )

    # -- API access ---------------------------------------------------------
    def _interruptible_sleep(self, seconds: float, cancel_event: Optional[threading.Event]) -> None:
        end = time.monotonic() + max(0.0, seconds)
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")
            remaining = end - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(remaining, 0.2))

    def _wait_for_slot(self, cancel_event: Optional[threading.Event]) -> None:
        # NVD rate limit: 5 requests / 30 s without key, ~10 / s with key.
        spacing = 0.65 if self.api_key else 6.1
        with self._throttle_lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + spacing
            wait = slot - now
        if wait > 0:
            self._interruptible_sleep(wait, cancel_event)

    def _request_page(self, params: Dict[str, Any], cancel_event: Optional[threading.Event]) -> Dict[str, Any]:
        attempt = 0
        while True:
            self._wait_for_slot(cancel_event)
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")
            headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
            if self.api_key:
                headers["apiKey"] = self.api_key
            try:
                response = self._http_get(
                    self.api_url, params=params, headers=headers, timeout=self.timeout
                )
            except requests.RequestException as exc:
                if attempt >= 2:
                    raise NvdError(f"NVD-API nicht erreichbar: {exc}") from exc
                attempt += 1
                self._interruptible_sleep(min(8.0, 3.0 * attempt), cancel_event)
                continue

            status = int(response.status_code)
            if status == 200:
                try:
                    data = response.json()
                except ValueError as exc:
                    raise NvdError("NVD-API lieferte ungültiges JSON.") from exc
                if not isinstance(data, dict):
                    raise NvdError("NVD-API lieferte ein unerwartetes Format.")
                return data
            if status == 404:
                # NVD answers 404 for CPEs without any associated CVE.
                return {"vulnerabilities": [], "totalResults": 0}

            message = ""
            try:
                body = response.json()
                if isinstance(body, dict):
                    message = str(body.get("message") or body.get("error") or "")
            except ValueError:
                message = (getattr(response, "text", "") or "")[:200]
            if status in (403, 429, 503) and attempt < 2:
                attempt += 1
                retry_after = (getattr(response, "headers", {}) or {}).get("Retry-After", "")
                delay = 6.0 * attempt
                if str(retry_after).isdigit():
                    delay = float(min(60, max(6, int(retry_after))))
                self._interruptible_sleep(delay, cancel_event)
                continue
            raise NvdError(f"NVD-API-Fehler HTTP {status}: {message or 'Unbekannter Fehler'}")

    def _fetch_cpe(self, cpe: str, cancel_event: Optional[threading.Event]) -> List[Dict[str, Any]]:
        start = 0
        pages = 0
        results: List[Dict[str, Any]] = []
        seen: set = set()
        while pages < NVD_MAX_PAGES:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")
            params = {
                "cpeName": cpe,
                "resultsPerPage": NVD_PAGE_SIZE,
                "startIndex": start,
            }
            data = self._request_page(params, cancel_event)
            raw_items = data.get("vulnerabilities") or []
            if not isinstance(raw_items, list):
                raw_items = []
            try:
                total = int(data.get("totalResults") or 0)
            except (TypeError, ValueError):
                total = 0
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                cve = item.get("cve") or {}
                if not isinstance(cve, dict):
                    continue
                cve_id = str(cve.get("id") or "").strip()
                if not cve_id or cve_id in seen:
                    continue
                seen.add(cve_id)
                results.append(parse_nvd_vulnerability(cve, cpe))
            pages += 1
            start += len(raw_items)
            if not raw_items or start >= total:
                break
            if pages >= NVD_MAX_PAGES:
                self.background_messages.append(
                    f"NVD-Ergebnis für {cpe} bei {len(results)} von {total} CVEs begrenzt."
                )
                break
        return results

    def lookup(
        self, cpe: str, cancel_event: Optional[threading.Event] = None
    ) -> Tuple[List[Dict[str, Any]], str]:
        """Return (vulnerabilities, origin) where origin is 'cache' or 'live'."""
        fresh = self._fresh_entry(cpe)
        if fresh is not None:
            return fresh, "cache"
        lock = self._key_lock(cpe)
        while not lock.acquire(timeout=0.2):
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")
        try:
            fresh = self._fresh_entry(cpe)
            if fresh is not None:
                return fresh, "cache"
            vulns = self._fetch_cpe(cpe, cancel_event)
            self._store_feed(cpe, vulns)
            return copy.deepcopy(vulns), "live"
        finally:
            lock.release()


class NvdModule:
    key = "nvd"

    def __init__(self, ctx: ScanContext, client: Optional[NvdClient] = None) -> None:
        self.ctx = ctx
        self._client = client

    def _make_finding(self, service: Service, cpe: str, vuln: Dict[str, Any]) -> Finding:
        cve_id = vuln.get("id") or "CVE-?"
        description = vuln.get("description") or ""
        summary = short_summary(description, 112)
        title = f"{cve_id} · {summary}" if summary else cve_id
        basis = vuln.get("score_basis") or "ohne CVSS"
        details: Dict[str, Any] = {
            "published": vuln.get("published", ""),
            "last_modified": vuln.get("last_modified", ""),
            "vuln_status": vuln.get("vuln_status", ""),
            "source_identifier": vuln.get("source_identifier", ""),
            "nvd_severity": vuln.get("nvd_severity", ""),
            "cwe": list(vuln.get("cwe") or []),
            "affected_criteria": list(vuln.get("affected_criteria") or []),
            "has_cvss": bool(vuln.get("has_cvss", basis.startswith("CVSS"))),
            "query_cpe": cpe,
        }
        evidence_bits = [f"CPE: {cpe}", f"Bewertung: {basis}"]
        if details["cwe"]:
            evidence_bits.append("CWE: " + ", ".join(details["cwe"]))
        return Finding(
            source="NVD",
            category="CVE",
            title=title,
            score=vuln.get("score", 0.0),
            score_basis=basis,
            identifier=cve_id,
            service=service.label,
            port=service.port,
            protocol=service.protocol,
            description=description,
            evidence=" · ".join(evidence_bits),
            cvss_vector=vuln.get("cvss_vector", ""),
            cpe=cpe,
            references=list(vuln.get("references") or []),
            details=details,
        )

    def run(self, plan: RoutingPlan) -> ModuleResult:
        result = ModuleResult()
        routes = plan.nvd_routes
        if not routes:
            self.ctx.log("NVD: keine Dienste mit CPE/Version geroutet – Modul übersprungen.", "info")
            self.ctx.progress("nvd", 1.0, "Keine CPE-Ziele")
            return result

        client = self._client
        if client is None:
            client = NvdClient()
            if client.cache_was_stale:
                self.ctx.log(
                    f"NVD-Cache ist älter als 24 h ({client.cache_path}) – Aktualisierung läuft im Hintergrund.",
                    "info",
                )
            else:
                self.ctx.log(f"NVD-Cache: {client.cache_path}", "info")
        key_hint = "mit NVD-API-Key" if client.api_key else "ohne API-Key (Rate-Limit 5 Anfragen / 30 s)"
        self.ctx.log(f"NVD-Abfrage startet {key_hint}.", "module")

        total_queries = sum(len(route.cpes) for route in routes)
        completed = 0
        new_findings = 0
        seen_cves_per_service: Dict[str, set] = {}

        for route in routes:
            service = route.service
            seen_for_service = seen_cves_per_service.setdefault(service.key, set())
            for cpe in route.cpes:
                self.ctx.check_cancel()
                fraction = completed / total_queries if total_queries else 0.0
                self.ctx.progress(
                    "nvd", fraction, f"NVD-Abfrage {completed + 1}/{total_queries} · {cpe[:72]}"
                )
                self.ctx.log(f"NVD: frage CPE ab → {cpe} ({service.label})", "module")
                origin = "live"
                try:
                    vulns, origin = client.lookup(cpe, self.ctx.cancel_event)
                except ScanCancelled:
                    raise
                except NvdError as exc:
                    stale = client.get_cached(cpe, allow_stale=True)
                    if stale is not None:
                        vulns = stale
                        origin = "stale"
                        message = (
                            f"NVD nicht erreichbar ({exc}); verwende veralteten Cache für {cpe}."
                        )
                        result.warnings.append(message)
                        self.ctx.log(message, "warn")
                    else:
                        message = f"NVD-Abfrage fehlgeschlagen für {cpe}: {exc}"
                        result.errors.append(message)
                        self.ctx.log(message, "error")
                        completed += 1
                        self.ctx.progress(
                            "nvd", completed / total_queries if total_queries else 1.0,
                            f"NVD-Fehler für {cpe[:64]}"
                        )
                        continue

                origin_label = {"cache": "Cache", "live": "Live-API", "stale": "Cache (veraltet)"}.get(origin, origin)
                self.ctx.log(
                    f"NVD: {len(vulns)} CVE(s) für {service.label} · {cpe} ({origin_label}).",
                    "ok" if vulns else "info",
                )
                for vuln in vulns:
                    cve_id = vuln.get("id") or ""
                    if cve_id in seen_for_service:
                        continue
                    finding = self._make_finding(service, cpe, vuln)
                    # Deduplicate within this service even if NVD lists a CVE once per CPE.
                    seen_for_service.add(cve_id)
                    if self.ctx.emit_finding(finding):
                        new_findings += 1
                completed += 1
                self.ctx.progress(
                    "nvd", completed / total_queries if total_queries else 1.0,
                    f"NVD: {completed}/{total_queries} CPE(s) abgefragt"
                )

        self.ctx.log(f"NVD abgeschlossen: {new_findings} CVE-Fund(e).", "ok")
        return result
