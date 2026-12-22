"""Hintergrund-Thread für den Vulnerability-Scan (Nmap + Prüfmodule)."""

from __future__ import annotations

import queue
import threading
import traceback
from typing import Any

from .core.errors import ScanCancelled, ScanError
from .core.models import ScanRequest
from .core.orchestrator import ScanOrchestrator


class VulnRunner:
    """Führt den ARGUS-Orchestrator in einem Thread aus.

    Ereignisse werden mit Präfix ``vuln_`` in die gemeinsame Event-Queue
    gelegt, damit die Oberfläche Recon- und Vulnerability-Ereignisse in
    einem Takt verarbeiten kann.
    """

    def __init__(
        self,
        request: ScanRequest,
        events: "queue.Queue[tuple[str, object]]",
        require_root: bool = True,
    ) -> None:
        self.request = request
        self.events = events
        self.require_root = require_root
        self.cancel_event = threading.Event()
        self.result: Any = None
        self._orchestrator: ScanOrchestrator | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="argus2-vuln-scan", daemon=True)
        self._thread.start()

    @property
    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def cancel(self) -> None:
        self.cancel_event.set()

    def _run(self) -> None:
        events = self.events
        try:
            orchestrator = ScanOrchestrator(
                self.request,
                cancel_event=self.cancel_event,
                log_cb=lambda message, level="info": events.put(("vuln_log", {"message": message, "level": level})),
                progress_cb=lambda percent, stage, detail: events.put(
                    ("vuln_progress", {"percent": int(percent), "stage": str(stage), "detail": str(detail)})
                ),
                finding_cb=lambda finding: events.put(("vuln_finding", finding)),
                services_cb=lambda services: events.put(("vuln_services", list(services))),
                require_root=self.require_root,
            )
            self._orchestrator = orchestrator
            result = orchestrator.run()
            self.result = result
            events.put(("vuln_finished", result))
        except ScanCancelled as exc:
            events.put(("vuln_error", str(exc)))
        except ScanError as exc:
            events.put(("vuln_error", str(exc)))
        except BaseException as exc:  # noqa: BLE001 - Thread darf nie stumm sterben
            traceback.print_exc()
            events.put(("vuln_error", f"Unerwarteter Fehler: {exc}"))
