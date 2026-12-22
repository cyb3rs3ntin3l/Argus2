"""Linear scan pipeline: Discovery → Parse → Dynamic Routing → Modules."""
from __future__ import annotations

import os
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .config import MODULE_ORDER, MODULES, SCAN_PROFILES, default_modules
from .errors import ScanCancelled, ScanError
from .models import (
    SEVERITY_ORDER,
    Finding,
    ScanRequest,
    ScanResult,
    Service,
    utc_now_iso,
)
from .modules.base import ModuleResult, ScanContext
from .modules.credentials import AuthAudit
from .modules.exploitdb import ExploitDBModule
from .modules.github_advisory import GitHubAdvisoryModule
from .modules.heuristics import HeuristicsModule
from .modules.nvd import NvdModule
from .nmap_scanner import NmapScanner, build_nmap_args, command_display
from .routing import RoutingPlan, build_routing_plan

# Percentage bands of the global progress bar for each module.
MODULE_BANDS: Dict[str, Tuple[float, float]] = {
    "nvd": (44.0, 62.0),
    "github": (62.0, 76.0),
    "exploitdb": (76.0, 87.0),
    "heuristics": (87.0, 99.0),
}
MODULE_STAGES: Dict[str, str] = {
    "nvd": "NVD-ABGLEICH",
    "github": "GITHUB ADVISORY",
    "exploitdb": "EXPLOIT-DB",
    "heuristics": "HEURISTIK & AUTH",
}


class ScanOrchestrator:
    """Run one complete scan. Designed to run inside a QThread worker."""

    def __init__(
        self,
        request: ScanRequest,
        cancel_event: Optional[threading.Event] = None,
        log_cb: Optional[Callable[[str, str], None]] = None,
        progress_cb: Optional[Callable[[int, str, str], None]] = None,
        finding_cb: Optional[Callable[[Finding], None]] = None,
        services_cb: Optional[Callable[[List[Service]], None]] = None,
        require_root: bool = True,
    ) -> None:
        self.request = request
        self.cancel_event = cancel_event or threading.Event()
        self.log_cb = log_cb
        self.progress_cb = progress_cb
        self.finding_cb = finding_cb
        self.services_cb = services_cb
        self.require_root = require_root
        self._log_lock = threading.Lock()
        self._progress_lock = threading.Lock()
        self._logs: List[Dict[str, str]] = []
        self._result: Optional[ScanResult] = None
        self._last_percent = 0
        self._last_stage = "BEREIT"
        self._last_detail = ""

    # -- callbacks ----------------------------------------------------------
    def _log(self, message: str, level: str = "info") -> None:
        text = str(message)
        with self._log_lock:
            self._logs.append({"time": utc_now_iso(), "level": level, "message": text})
        if self.log_cb:
            try:
                self.log_cb(text, level)
            except Exception:
                pass

    def _emit_progress(self, percent: float, stage: str, detail: str = "", force: bool = False) -> None:
        with self._progress_lock:
            value = int(round(max(0.0, min(100.0, percent))))
            if not force and value < self._last_percent:
                value = self._last_percent
            self._last_percent = value
            self._last_stage = stage
            self._last_detail = detail
        if self.progress_cb:
            try:
                self.progress_cb(value, stage, detail)
            except Exception:
                pass

    def _ctx_log(self, message: str, level: str = "info") -> None:
        self._log(message, level)

    def _ctx_progress(self, module_key: str, fraction: float, detail: str = "") -> None:
        band = MODULE_BANDS.get(module_key)
        if band is None:
            return
        start, end = band
        fraction = max(0.0, min(1.0, float(fraction)))
        self._emit_progress(
            start + (end - start) * fraction,
            MODULE_STAGES.get(module_key, module_key.upper()),
            detail,
        )

    def _ctx_finding(self, finding: Finding) -> None:
        if self.finding_cb:
            try:
                self.finding_cb(finding)
            except Exception:
                pass

    def _ctx_services(self, services: List[Service]) -> None:
        if self.services_cb:
            try:
                self.services_cb(list(services))
            except Exception:
                pass

    # -- pipeline -----------------------------------------------------------
    def _add_messages(self, target: List[str], messages: List[str]) -> None:
        for message in messages:
            if message and message not in target:
                target.append(message)

    def run(self) -> ScanResult:
        request = self.request
        target = request.target
        profile = SCAN_PROFILES.get(request.profile_key)
        if profile is None:
            raise ScanError(f"Unbekanntes Scan-Profil: {request.profile_key}")
        enabled_modules = [key for key in MODULE_ORDER if request.modules.get(key, default_modules().get(key, False))]

        result = ScanResult(
            target=target,
            profile_key=request.profile_key,
            profile_label=profile["label"],
            command_display=command_display(request.profile_key, target),
            nmap_args=build_nmap_args(request.profile_key, target, operational=True),
            modules_enabled=enabled_modules,
            username_source=request.username_source,
            password_source=request.password_source,
            username_count=len(request.usernames),
            password_count=len(request.passwords),
            started_at=utc_now_iso(),
        )
        self._result = result
        ctx = ScanContext(
            target=target,
            services=[],
            request=request,
            cancel_event=self.cancel_event,
            log_callback=self._ctx_log,
            progress_callback=self._ctx_progress,
            finding_callback=self._ctx_finding,
        )
        started = time.monotonic()
        result.findings = ctx.findings

        try:
            if self.require_root and os.geteuid() != 0:
                raise ScanError("ARGUS benötigt Root-Rechte. Bitte mit sudo starten.")
            if self.cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")

            # -- Stage 1: Discovery (Nmap subprocess, XML on stdout) --------
            self._log(
                f"ARGUS Scan gestartet · Ziel: {target.host} · Profil: {profile['label']} · "
                f"Module: {', '.join(MODULES[key]['label'] for key in enabled_modules) or 'keine'}",
                "info",
            )
            self._log(
                "Hinweis: Nur Systeme scannen, für die eine ausdrückliche Genehmigung vorliegt.",
                "info",
            )
            self._emit_progress(2, "DISCOVERY", f"Nmap-{profile['label']} auf {target.host} …")
            if profile.get("host_timeout"):
                self._log(
                    f"UDP-Timeout aktiv: --host-timeout {profile['host_timeout']} verhindert Hänger bei ausbleibenden UDP-Antworten.",
                    "info",
                )

            def nmap_log(message: str, level: str = "nmap") -> None:
                self._log(message, level)

            def nmap_progress(key: str, fraction: float, detail: str) -> None:
                _ = key
                self._emit_progress(3.0 + 35.0 * fraction, "DISCOVERY", detail)

            scanner = NmapScanner(
                request.profile_key,
                target,
                cancel_event=self.cancel_event,
                log_cb=nmap_log,
                progress_cb=nmap_progress,
            )
            nmap_result = scanner.scan()
            ctx.services = nmap_result.services
            result.services = ctx.services
            result.host_address = nmap_result.address
            result.hostnames = nmap_result.hostnames
            result.nmap_version = nmap_result.nmap_version
            self._emit_progress(
                39.0, "DISCOVERY",
                f"{len(ctx.services)} offene(r) Dienst(e) erkannt",
                force=True,
            )
            self._log(
                f"Discovery abgeschlossen: {len(ctx.services)} offene(r) Dienst(e), "
                f"Adresse {nmap_result.address or target.host}.",
                "ok",
            )
            for service in ctx.services:
                self._log(
                    f"  {service.key.upper():9s} {service.display_name}"
                    + (f" [CPE: {', '.join(service.cpes)}]" if service.cpes else ""),
                    "nmap",
                )
            self._ctx_services(ctx.services)

            # -- Stage 2: Dynamic routing -----------------------------------
            self._emit_progress(41.0, "ROUTING", "Dienste werden analysiert und Modulen zugeordnet …")
            plan: RoutingPlan = build_routing_plan(ctx.services, request.modules)
            result.routing_plan = plan.to_dict()
            for note in plan.notes:
                self._log(note, "route")

            # -- Stage 3: Module analysis -----------------------------------
            if not ctx.services:
                self._log("Keine offenen Dienste gefunden – Modulanalyse übersprungen.", "warn")
            else:
                self._run_modules(ctx, plan, result)

            # -- Finish -----------------------------------------------------
            self._finalize_result(result, ctx, started)
            if not result.cancelled:
                stats = result.stats()
                self._log(
                    "Scan abgeschlossen: "
                    f"{stats['total_findings']} Fund(e) – "
                    f"{stats['critical']} kritisch, {stats['high']} hoch, {stats['medium']} mittel, "
                    f"{stats['low']} niedrig, {stats['info']} info · "
                    f"{stats['total_services']} Dienst(e) · {result.duration_seconds:.1f} s.",
                    "ok",
                )
                # Refresh the snapshot so the completion log is part of result.logs.
                self._finalize_result(result, ctx, started)
                self._emit_progress(
                    100,
                    "ABGESCHLOSSEN",
                    f"{len(result.findings)} Fund(e) · {len(result.services)} Dienst(e) · "
                    f"{result.duration_seconds:.1f} s",
                    force=True,
                )
            return result
        except ScanCancelled:
            result.cancelled = True
            self._log("Scan wurde durch den Benutzer abgebrochen.", "warn")
            self._finalize_result(result, ctx, started)
            self._emit_progress(
                self._last_percent,
                "ABGEBROCHEN",
                f"Abbruch · {len(result.findings)} Fund(e) bis hierher",
                force=True,
            )
            return result
        except ScanError as exc:
            self._log(f"FEHLER: {exc}", "error")
            self._finalize_result(result, ctx, started)
            raise
        except Exception as exc:
            self._log(f"Unerwarteter Fehler: {exc}", "error")
            self._finalize_result(result, ctx, started)
            raise ScanError(f"Unerwarteter Fehler: {exc}") from exc

    def _finalize_result(self, result: ScanResult, ctx: ScanContext, started: float) -> None:
        result.finished_at = utc_now_iso()
        result.duration_seconds = max(0.0, time.monotonic() - started)
        result.findings = ctx.findings
        result.findings.sort(
            key=lambda f: (
                -(float(f.score or 0.0)),
                SEVERITY_ORDER.get(f.severity, 9),
                f.source,
                f.title.lower(),
            )
        )
        with self._log_lock:
            result.logs = list(self._logs)

    def _run_single_module(
        self,
        key: str,
        label: str,
        runner: Callable[[], ModuleResult],
        result: ScanResult,
    ) -> None:
        start, end = MODULE_BANDS[key]
        if self.cancel_event.is_set():
            raise ScanCancelled("Scan wurde abgebrochen.")
        self._emit_progress(start, MODULE_STAGES[key], f"{label} startet …", force=True)
        self._log(f"── {label} ──", "module")
        try:
            module_result = runner() or ModuleResult()
        except ScanCancelled:
            raise
        except Exception as exc:
            message = f"{label}: Modul fehlgeschlagen – {exc}"
            result.errors.append(message)
            self._log(message, "error")
            self._emit_progress(end, MODULE_STAGES[key], f"{label} fehlgeschlagen")
            return
        self._add_messages(result.warnings, module_result.warnings)
        self._add_messages(result.errors, module_result.errors)
        self._emit_progress(end, MODULE_STAGES[key], f"{label} abgeschlossen", force=True)

    def _run_modules(self, ctx: ScanContext, plan: RoutingPlan, result: ScanResult) -> None:
        request = self.request
        modules = request.modules

        if modules.get("nvd", True):
            self._run_single_module(
                "nvd", "NVD-Schwachstellen",
                lambda: NvdModule(ctx).run(plan),
                result,
            )

        if modules.get("github", True):
            self._run_single_module(
                "github", "GitHub Advisory Database",
                lambda: GitHubAdvisoryModule(ctx).run(plan),
                result,
            )

        if modules.get("exploitdb", True):
            self._run_single_module(
                "exploitdb", "Exploit-DB",
                lambda: ExploitDBModule(ctx).run(plan),
                result,
            )

        if modules.get("heuristics", True):
            start, end = MODULE_BANDS["heuristics"]
            self._emit_progress(start, MODULE_STAGES["heuristics"], "Heuristik & Authentifizierung starten …", force=True)
            self._log("── Heuristik, Banner & HTTP-Header ──", "module")
            try:
                heur_result = HeuristicsModule(ctx).run(plan) or ModuleResult()
                self._add_messages(result.warnings, heur_result.warnings)
                self._add_messages(result.errors, heur_result.errors)
            except ScanCancelled:
                raise
            except Exception as exc:
                message = f"Heuristik: Modul fehlgeschlagen – {exc}"
                result.errors.append(message)
                self._log(message, "error")
            self._emit_progress(
                start + (end - start) * HeuristicsModule.PROGRESS_SHARE,
                MODULE_STAGES["heuristics"],
                "Heuristik abgeschlossen – Authentifizierung startet",
                force=True,
            )
            self._log("── Standard-Zugangsdaten (Authentifizierung) ──", "module")
            try:
                auth_result = AuthAudit(ctx).run(plan) or ModuleResult()
                self._add_messages(result.warnings, auth_result.warnings)
                self._add_messages(result.errors, auth_result.errors)
            except ScanCancelled:
                raise
            except Exception as exc:
                message = f"Authentifizierung: Modul fehlgeschlagen – {exc}"
                result.errors.append(message)
                self._log(message, "error")
            self._emit_progress(end, MODULE_STAGES["heuristics"], "Heuristik & Authentifizierung abgeschlossen", force=True)
