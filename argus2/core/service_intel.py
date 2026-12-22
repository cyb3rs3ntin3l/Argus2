"""Derive routing facts and CPE/package candidates from discovered services."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .config import CPE_HINTS, GITHUB_PACKAGE_HINTS, TLS_PORTS, WEB_PORTS
from .models import Service, clean_version

_VERSION_ALLOWED_RE = re.compile(r"[^A-Za-z0-9._~\-]")


def _sanitize_cpe_version(version: str) -> str:
    value = _VERSION_ALLOWED_RE.sub("_", (version or "").strip())
    return value.strip("_")


def _is_concrete(value: str) -> bool:
    return bool(value) and value not in ("*", "-") and any(ch.isdigit() for ch in value) and "?" not in value


def _parse_cpe(raw: str) -> Optional[Dict[str, object]]:
    """Parse CPE 2.2 URI or CPE 2.3 formatted string into fields."""
    if not raw:
        return None
    text = raw.strip()
    if text.startswith("cpe:2.3:"):
        parts = text.split(":")
        body = parts[2:]
        if len(body) < 3:
            return None
        body = (body + ["*"] * 11)[:11]
    elif text.startswith("cpe:/"):
        parts = text[5:].split(":")
        body = (parts + ["*"] * 7)[:7]
        # CPE 2.2: part, vendor, product, version, update, edition, language
        # CPE 2.3 adds sw_edition, target_sw, target_hw, other (all "*").
        body = body + ["*"] * 4
    else:
        return None
    body = [("*" if part == "" else part) for part in body]
    return {
        "part": body[0],
        "vendor": body[1],
        "product": body[2],
        "version": body[3],
        "update": body[4],
        "fields": body,
    }


def _build_cpe23(part: str, vendor: str, product: str, version: str, update: str = "*") -> str:
    fields = [part, vendor, product, version, update, "*", "*", "*", "*", "*", "*"]
    return "cpe:2.3:" + ":".join(fields[:11])


def normalize_cpe(raw: str, version_hint: str = "") -> Optional[str]:
    """Normalize a CPE to CPE 2.3; fill a wildcard version from Nmap data."""
    parsed = _parse_cpe(raw)
    if parsed is None:
        return None
    version = str(parsed["version"])
    if not _is_concrete(version):
        hint = _sanitize_cpe_version(clean_version(version_hint))
        if _is_concrete(hint):
            version = hint
    if not _is_concrete(version):
        return None
    fields = list(parsed["fields"])
    fields[3] = version
    return _build_cpe23(str(fields[0]), str(fields[1]), str(fields[2]), str(fields[3]), str(fields[4]))


def nvd_cpe_candidates(service: Service) -> List[str]:
    """Return concrete CPE 2.3 names for NVD lookups.

    Nmap CPEs take priority. If Nmap did not deliver a CPE, known products are
    mapped with a small curated table. Services without a concrete version are
    not sent to NVD (wildcard CPEs would return thousands of unrelated CVEs).
    """
    candidates: List[str] = []
    hint_version = clean_version(service.version)
    for raw in service.cpes:
        parsed = _parse_cpe(raw)
        if parsed is None:
            continue
        part = str(parsed["part"]).lower()
        if part not in ("a", "*", ""):
            continue
        version = str(parsed["version"])
        if not _is_concrete(version):
            version = _sanitize_cpe_version(hint_version)
        if not _is_concrete(version):
            continue
        cpe = _build_cpe23(
            part or "a",
            str(parsed["vendor"]),
            str(parsed["product"]),
            version,
            str(parsed["update"]),
        )
        if cpe not in candidates:
            candidates.append(cpe)
        if len(candidates) >= 4:
            break
    if candidates:
        return candidates

    combined = f"{service.product} {service.name}".strip().lower()
    if not combined:
        return []
    for pattern, part, vendor, product in CPE_HINTS:
        if re.search(pattern, combined, re.IGNORECASE):
            version = _sanitize_cpe_version(hint_version)
            if _is_concrete(version):
                candidates.append(_build_cpe23(part, vendor, product, version))
            break
    return candidates


def github_package_for(service: Service) -> Optional[Tuple[str, str]]:
    """Return (ecosystem, package) if the service maps to a GitHub ecosystem."""
    combined = f"{service.product} {service.name}".strip().lower()
    if not combined:
        return None
    for pattern, ecosystem, package in GITHUB_PACKAGE_HINTS:
        if re.search(pattern, combined, re.IGNORECASE):
            return ecosystem, package
    return None


def is_web_service(service: Service) -> bool:
    if service.protocol != "tcp":
        return False
    name = (service.name or "").strip().lower()
    tunnel = (service.tunnel or "").strip().lower()
    if name.startswith("http") or name in ("https", "www", "ssl/http", "http-proxy"):
        return True
    if tunnel in ("ssl", "tls") and name in ("http", "http-proxy", "www"):
        return True
    if name in ("", "unknown", "tcpwrapped", "ssl", "tls") and service.port in WEB_PORTS:
        return True
    return False


def is_tls_service(service: Service, target_scheme: str = "") -> bool:
    name = (service.name or "").strip().lower()
    tunnel = (service.tunnel or "").strip().lower()
    if tunnel in ("ssl", "tls"):
        return True
    if "ssl" in name or name.startswith("https") or name in ("ftps", "smtps", "imaps", "pop3s", "ldaps"):
        return True
    if service.port in TLS_PORTS and tunnel != "plain":
        return True
    if target_scheme == "https" and is_web_service(service) and service.port in WEB_PORTS:
        return True
    return False


def auth_handler_for(service: Service) -> Optional[str]:
    """Choose the authentication handler for a discovered service."""
    if service.protocol != "tcp":
        return None
    name = (service.name or "").strip().lower()
    if name in ("ssh", "ssh-alt", "ssh1", "ssh2") or name.startswith("ssh-"):
        return "ssh"
    if name in ("ftp", "ftps"):
        return "ftp"
    if "telnet" in name:
        return "telnet"
    if is_web_service(service):
        return "http_basic"
    return None


def is_banner_eligible(service: Service) -> bool:
    """Raw banner grabbing makes sense for line-based TCP services."""
    if service.protocol != "tcp":
        return False
    if is_web_service(service):
        return False
    name = (service.name or "").strip().lower()
    if not name or name in ("unknown", "tcpwrapped"):
        return False
    return True


def is_exploit_searchable(service: Service) -> bool:
    name = (service.name or "").strip().lower()
    if name in ("", "unknown"):
        return bool(service.product.strip())
    if name == "tcpwrapped" and not service.product:
        return False
    return bool(service.product.strip() or service.name.strip() or service.version.strip())


def service_lookup(services: List[Service]) -> Dict[Tuple[int, str], Service]:
    return {(s.port, s.protocol.lower()): s for s in services}


AUTH_HANDLER_LABELS = {
    "ssh": "SSH",
    "ftp": "FTP",
    "telnet": "Telnet",
    "http_basic": "HTTP Basic Auth",
}
