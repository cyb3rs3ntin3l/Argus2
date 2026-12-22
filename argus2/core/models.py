"""Data models shared by the scanner, the modules, exporters and the GUI."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .config import default_modules
from .target import ScanTarget

SEVERITY_LABELS = {
    "critical": "KRITISCH",
    "high": "HOCH",
    "medium": "MITTEL",
    "low": "NIEDRIG",
    "info": "INFO",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SOURCE_LABELS = {
    "NVD": "NVD",
    "GitHub Advisory": "GITHUB",
    "Exploit-DB": "EXPLOIT-DB",
    "Heuristik": "HEURISTIK",
    "Authentifizierung": "AUTH",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def severity_for_score(score: Optional[float]) -> str:
    try:
        value = float(score) if score is not None else 0.0
    except (TypeError, ValueError):
        value = 0.0
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0.0:
        return "low"
    return "info"


def clean_version(version: str) -> str:
    """Return the first usable version token, or an empty string."""
    if not version:
        return ""
    text = re.sub(r"\s+", " ", str(version)).strip()
    if not text:
        return ""
    token = text.split(" ")[0].strip(",;()[]")
    if token.lower() in ("", "*", "-", "unknown", "unbekannt"):
        return ""
    return token


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    method: str = ""
    conf: int = 0
    cpes: List[str] = field(default_factory=list)
    scripts: Dict[str, str] = field(default_factory=dict)
    banner: str = ""

    @property
    def key(self) -> str:
        return f"{self.protocol}/{self.port}"

    @property
    def display_name(self) -> str:
        product = self.product.strip()
        version = self.version.strip()
        name = self.name.strip() or "unbekannt"
        base = product or name
        if version and version not in base:
            base = f"{base} {version}".strip()
        return base

    @property
    def label(self) -> str:
        return f"{self.display_name} · {self.key.upper()}"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["key"] = self.key
        data["label"] = self.label
        return data


@dataclass
class Finding:
    source: str
    category: str
    title: str
    score: Optional[float] = 0.0
    score_basis: str = "Heuristik"
    identifier: str = ""
    service: str = ""
    port: Optional[int] = None
    protocol: str = ""
    description: str = ""
    evidence: str = ""
    cvss_vector: str = ""
    cpe: str = ""
    references: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    uid: str = ""

    def __post_init__(self) -> None:
        try:
            self.score = round(float(self.score), 1) if self.score is not None else 0.0
        except (TypeError, ValueError):
            self.score = 0.0
        if self.score < 0:
            self.score = 0.0
        if not self.uid:
            raw = f"{self.source}|{self.category}|{self.identifier}|{self.title}|{self.protocol}|{self.port}"
            self.uid = hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]

    @property
    def severity(self) -> str:
        return severity_for_score(self.score)

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS[self.severity]

    @property
    def source_label(self) -> str:
        return SOURCE_LABELS.get(self.source, self.source.upper())

    @property
    def score_text(self) -> str:
        if self.score is None:
            return "–"
        return f"{self.score:.1f}"

    def dedupe_key(self) -> tuple:
        return (
            self.source,
            self.identifier,
            self.port,
            self.protocol,
            self.title.strip().lower(),
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity
        data["severity_label"] = self.severity_label
        data["source_label"] = self.source_label
        return data


@dataclass
class ScanRequest:
    target: ScanTarget
    profile_key: str = "regular"
    modules: Dict[str, bool] = field(default_factory=default_modules)
    usernames: List[str] = field(default_factory=list)
    passwords: List[str] = field(default_factory=list)
    username_source: str = "Standard (Top 100)"
    password_source: str = "Standard (Top 100)"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "profile_key": self.profile_key,
            "modules": dict(self.modules),
            "username_source": self.username_source,
            "password_source": self.password_source,
            "username_count": len(self.usernames),
            "password_count": len(self.passwords),
        }


@dataclass
class ScanResult:
    target: ScanTarget
    profile_key: str
    profile_label: str
    command_display: str
    nmap_args: List[str] = field(default_factory=list)
    modules_enabled: List[str] = field(default_factory=list)
    username_source: str = ""
    password_source: str = ""
    username_count: int = 0
    password_count: int = 0
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    services: List[Service] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    routing_plan: Dict[str, Any] = field(default_factory=dict)
    logs: List[Dict[str, str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    cancelled: bool = False
    host_address: str = ""
    hostnames: List[str] = field(default_factory=list)
    nmap_version: str = ""

    @property
    def elapsed_total_label(self) -> str:
        return f"{self.duration_seconds:.1f} s"

    def stats(self) -> Dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        sources: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] += 1
            sources[finding.source] = sources.get(finding.source, 0) + 1
        max_score = max((float(f.score or 0.0) for f in self.findings), default=0.0)
        return {
            "total_findings": len(self.findings),
            "total_services": len(self.services),
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "info": counts["info"],
            "max_score": round(max_score, 1),
            "sources": sources,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "profile_key": self.profile_key,
            "profile_label": self.profile_label,
            "command_display": self.command_display,
            "nmap_args": list(self.nmap_args),
            "modules_enabled": list(self.modules_enabled),
            "username_source": self.username_source,
            "password_source": self.password_source,
            "username_count": self.username_count,
            "password_count": self.password_count,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "services": [s.to_dict() for s in self.services],
            "findings": [f.to_dict() for f in self.findings],
            "routing_plan": self.routing_plan,
            "logs": self.logs,
            "warnings": self.warnings,
            "errors": self.errors,
            "cancelled": self.cancelled,
            "host_address": self.host_address,
            "hostnames": list(self.hostnames),
            "nmap_version": self.nmap_version,
            "stats": self.stats(),
        }
