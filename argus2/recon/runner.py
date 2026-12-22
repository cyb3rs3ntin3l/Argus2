"""Hintergrund-Thread für DNS-/Subdomain-Scans."""

from __future__ import annotations

import asyncio
import queue
import threading
import traceback

from .engine import ScanControl, ScanEngine, ScanResult, ScanSettings


class ScanRunner:
    """Führt den asynchronen Recon-Scan in einem eigenen Thread aus."""

    def __init__(
        self,
        settings: ScanSettings,
        control: ScanControl,
        events: "queue.Queue[tuple[str, object]]",
    ) -> None:
        self.settings = settings
        self.control = control
        self.events = events
        self.result: ScanResult | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="argus2-recon-scan", daemon=True)
        self._thread.start()

    @property
    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def _run(self) -> None:
        try:
            engine = ScanEngine(self.settings, self.control, self._emit)
            result = asyncio.run(engine.run())
            self.result = result
            self.events.put(("finished", result.summary()))
        except BaseException as exc:  # noqa: BLE001 - Thread darf nie stumm sterben
            traceback.print_exc()
            try:
                self.events.put(("error", f"Unerwarteter Fehler: {exc}"))
                self.events.put(
                    (
                        "finished",
                        {
                            "target": self.settings.host,
                            "base": self.settings.base,
                            "error": str(exc),
                            "stopped": self.control.stopped,
                        },
                    )
                )
            except Exception:
                pass

    def _emit(self, kind: str, payload: object) -> None:
        self.events.put((kind, payload))
