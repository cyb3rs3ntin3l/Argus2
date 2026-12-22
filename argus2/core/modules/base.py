"""Base types shared by all check modules and the orchestrator."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ..errors import ScanCancelled
from ..models import Finding, ScanRequest, Service
from ..target import ScanTarget


@dataclass
class ModuleResult:
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class ScanContext:
    target: ScanTarget
    services: List[Service] = field(default_factory=list)
    request: Optional[ScanRequest] = None
    findings: List[Finding] = field(default_factory=list)
    shared: Dict[str, Any] = field(default_factory=dict)
    cancel_event: threading.Event = field(default_factory=threading.Event)
    log_callback: Optional[Callable[[str, str], None]] = None
    progress_callback: Optional[Callable[[str, float, str], None]] = None
    finding_callback: Optional[Callable[[Finding], None]] = None
    _seen: Set[Tuple] = field(default_factory=set, repr=False)

    def log(self, message: str, level: str = "info") -> None:
        if self.log_callback:
            self.log_callback(message, level)

    def progress(self, module_key: str, fraction: float, detail: str = "") -> None:
        if self.progress_callback:
            self.progress_callback(module_key, max(0.0, min(1.0, float(fraction))), detail)

    def emit_finding(self, finding: Finding) -> bool:
        """Deduplicate, store and stream a finding to the GUI."""
        key = finding.dedupe_key()
        if key in self._seen:
            return False
        self._seen.add(key)
        self.findings.append(finding)
        if self.finding_callback:
            self.finding_callback(finding)
        return True

    def check_cancel(self) -> None:
        if self.cancel_event.is_set():
            raise ScanCancelled("Scan wurde abgebrochen.")

    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()
