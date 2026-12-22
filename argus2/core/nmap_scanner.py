"""Nmap execution (safe argument list, XML parsing) for ARGUS."""
from __future__ import annotations

import math
import os
import queue
import re
import signal
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .config import SCAN_PROFILES
from .errors import ScanCancelled, ScanError
from .models import Service
from .target import ScanTarget

# Match nmap's timing lines, e.g. "SYN Stealth Scan Timing: About 12.34% done"
_PERCENT_RE = re.compile(r"About\s+([0-9.]+)%\s+done", re.IGNORECASE)
_STATS_RE = re.compile(r"Stats:\s+(.+)$", re.IGNORECASE)


@dataclass
class NmapResult:
    target: str = ""
    address: str = ""
    hostnames: List[str] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    raw_args: str = ""
    nmap_version: str = ""
    elapsed: float = 0.0
    started_at: str = ""
    filtered_count: int = 0
    closed_count: int = 0
    host_state: str = "up"


def build_nmap_args(profile_key: str, target: ScanTarget, operational: bool = True) -> List[str]:
    """Build the Nmap argv for a profile.

    The base arguments come unchanged from SCAN_PROFILES. Operational options
    add XML output on stdout, periodic progress stats and the mandatory UDP
    host timeout. No shell is involved.
    """
    if profile_key not in SCAN_PROFILES:
        raise ScanError(f"Unbekanntes Scan-Profil: {profile_key}")
    profile = SCAN_PROFILES[profile_key]
    args: List[str] = ["nmap", *profile["args"]]
    if target.is_ipv6:
        args.append("-6")
    if profile.get("host_timeout"):
        args.extend(["--host-timeout", str(profile["host_timeout"])])
    if operational:
        args.extend(["--stats-every", "5s", "-oX", "-"])
    args.append(target.host)
    return args


def command_display(profile_key: str, target: ScanTarget) -> str:
    """Readable command including the operational XML/timeout options."""
    return " ".join(build_nmap_args(profile_key, target, operational=True))


def _parse_service(port_el: ET.Element, protocol: str, portid: int, state: str) -> Service:
    service_el = port_el.find("service")
    attrs = service_el.attrib if service_el is not None else {}
    cpes: List[str] = []
    if service_el is not None:
        for cpe_el in service_el.findall("cpe"):
            text = (cpe_el.text or "").strip()
            if text and text not in cpes:
                cpes.append(text)
    attr_cpe = (attrs.get("cpe") or "").strip()
    if attr_cpe and attr_cpe not in cpes:
        cpes.append(attr_cpe)
    scripts: Dict[str, str] = {}
    for script in port_el.findall("script"):
        sid = script.attrib.get("id") or ""
        output = (script.attrib.get("output") or "").strip()
        if sid:
            scripts[sid] = output[:1000]
    try:
        conf = int(attrs.get("conf") or 0)
    except ValueError:
        conf = 0
    return Service(
        port=portid,
        protocol=protocol.lower() or "tcp",
        state=state,
        name=(attrs.get("name") or "").strip(),
        product=(attrs.get("product") or "").strip(),
        version=(attrs.get("version") or "").strip(),
        extrainfo=(attrs.get("extrainfo") or "").strip(),
        tunnel=(attrs.get("tunnel") or "").strip(),
        method=(attrs.get("method") or "").strip(),
        conf=conf,
        cpes=cpes,
        scripts=scripts,
    )


def parse_nmap_xml(xml_text: str) -> NmapResult:
    """Parse Nmap XML output (-oX -) into an NmapResult."""
    if not xml_text or not xml_text.strip():
        raise ScanError("Nmap lieferte keine XML-Ausgabe.")
    start = xml_text.find("<nmaprun")
    if start > 0:
        xml_text = xml_text[start:]
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ScanError(f"Nmap-XML konnte nicht gelesen werden: {exc}") from exc
    if root.tag != "nmaprun":
        raise ScanError("Unerwartete Nmap-Ausgabe (kein <nmaprun>-Element).")

    result = NmapResult(
        raw_args=root.attrib.get("args", ""),
        nmap_version=root.attrib.get("version", ""),
        started_at=root.attrib.get("startstr", ""),
    )
    hosts = root.findall("host")
    if not hosts:
        raise ScanError("Nmap hat keinen Host zurückgeliefert.")

    seen_ports: set = set()
    services: List[Service] = []
    for host in hosts:
        status = host.find("status")
        host_state = status.attrib.get("state", "") if status is not None else ""
        if host_state:
            result.host_state = host_state
        # Prefer an IPv4/IPv6 address, fall back to any address element.
        addresses = host.findall("address")
        chosen = None
        for addr in addresses:
            if addr.attrib.get("addrtype") in ("ipv4", "ipv6"):
                chosen = addr
                break
        if chosen is None and addresses:
            chosen = addresses[0]
        if chosen is not None and not result.address:
            result.address = chosen.attrib.get("addr", "")
        hostnames_el = host.find("hostnames")
        if hostnames_el is not None:
            for hn in hostnames_el.findall("hostname"):
                name = hn.attrib.get("name", "").strip()
                if name and name not in result.hostnames:
                    result.hostnames.append(name)

        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            try:
                portid = int(port_el.attrib.get("portid", "0"))
            except ValueError:
                continue
            protocol = (port_el.attrib.get("protocol") or "tcp").lower()
            state_el = port_el.find("state")
            state = (state_el.attrib.get("state") if state_el is not None else "unknown") or "unknown"
            if state == "open":
                service = _parse_service(port_el, protocol, portid, state)
                key = (service.protocol, service.port)
                if key not in seen_ports:
                    seen_ports.add(key)
                    services.append(service)
            elif state in ("closed", "unfiltered"):
                result.closed_count += 1
            else:
                result.filtered_count += 1

    services.sort(key=lambda s: (0 if s.protocol == "tcp" else 1, s.port))
    result.services = services

    runstats = root.find("runstats/finished")
    if runstats is not None:
        try:
            result.elapsed = float(runstats.attrib.get("elapsed", "0") or 0)
        except ValueError:
            result.elapsed = 0.0
    return result


class NmapScanner:
    """Run Nmap asynchronously in a child process and parse its XML output."""

    def __init__(
        self,
        profile_key: str,
        target: ScanTarget,
        cancel_event: Optional[threading.Event] = None,
        log_cb: Optional[Callable[[str, str], None]] = None,
        progress_cb: Optional[Callable[[str, float, str], None]] = None,
    ) -> None:
        self.profile_key = profile_key
        self.target = target
        self.cancel_event = cancel_event or threading.Event()
        self.log_cb = log_cb
        self.progress_cb = progress_cb
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    def _log(self, message: str, level: str = "nmap") -> None:
        if self.log_cb:
            self.log_cb(message, level)

    def _progress(self, fraction: float, detail: str) -> None:
        if self.progress_cb:
            self.progress_cb("discovery", max(0.0, min(1.0, fraction)), detail)

    def _terminate(self) -> None:
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def scan(self) -> NmapResult:
        if not shutil_which("nmap"):
            raise ScanError("nmap wurde nicht gefunden. Bitte install.sh ausführen oder nmap installieren.")
        if os.geteuid() != 0:
            raise ScanError("ARGUS benötigt Root-Rechte für die Nmap-Ausführung.")
        profile = SCAN_PROFILES[self.profile_key]
        args = build_nmap_args(self.profile_key, self.target, operational=True)
        self._log(f"Nmap-Befehl: {' '.join(args)}", "nmap")
        if profile.get("host_timeout"):
            self._log(f"UDP-Schutz aktiv: --host-timeout {profile['host_timeout']}", "nmap")

        try:
            proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise ScanError("nmap wurde nicht gefunden.") from exc
        except OSError as exc:
            raise ScanError(f"Nmap konnte nicht gestartet werden: {exc}") from exc
        with self._lock:
            self._proc = proc

        stdout_parts: List[str] = []
        stderr_queue: "queue.Queue[Optional[str]]" = queue.Queue()

        def read_stdout() -> None:
            try:
                stdout_parts.append(proc.stdout.read() if proc.stdout else "")
            except (OSError, ValueError):
                pass
            finally:
                if proc.stdout:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

        def read_stderr() -> None:
            try:
                if proc.stderr:
                    for line in proc.stderr:
                        stderr_queue.put(line.rstrip("\r\n"))
            except (OSError, ValueError):
                pass
            finally:
                if proc.stderr:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass
                stderr_queue.put(None)

        out_thread = threading.Thread(target=read_stdout, daemon=True, name="argus-nmap-stdout")
        err_thread = threading.Thread(target=read_stderr, daemon=True, name="argus-nmap-stderr")
        out_thread.start()
        err_thread.start()

        timeout = int(profile.get("process_timeout") or 900)
        started = time.monotonic()
        last_progress = 0.0
        last_estimate_tick = 0.0
        # With `-oX -` Nmap writes only XML to stdout and emits no stats lines
        # on stderr, so the discovery progress uses a smooth time-based estimate
        # until the XML result arrives. It stays below the end of the discovery
        # band (39 %) and never claims completion early.
        estimate_tau = {"fast": 18.0, "regular": 65.0, "intensive": 280.0, "max": 320.0}.get(
            self.profile_key, 90.0
        )
        max_phase = 0.0
        cancelled = False
        timed_out = False
        stderr_tail: List[str] = []

        try:
            while True:
                if self.cancel_event.is_set() and proc.poll() is None:
                    cancelled = True
                    self._log("Nmap-Scan wird abgebrochen …", "warn")
                    self._terminate()
                    break
                if proc.poll() is not None:
                    break
                now = time.monotonic()
                if now - started > timeout:
                    timed_out = True
                    self._log(f"Zeitlimit für Nmap ({timeout} s) erreicht – Prozess wird beendet.", "error")
                    self._terminate()
                    break
                if max_phase <= 0.001 and now - last_estimate_tick >= 0.6:
                    last_estimate_tick = now
                    elapsed = max(0.0, now - started)
                    estimate = 0.82 * (1.0 - math.exp(-elapsed / estimate_tau))
                    self._progress(
                        estimate,
                        f"Nmap-{profile['label']} läuft · {int(elapsed)} s",
                    )
                # Drain stderr queue for progress and log output.
                while True:
                    try:
                        line = stderr_queue.get_nowait()
                    except queue.Empty:
                        break
                    if line is None:
                        continue
                    line = line.strip()
                    if not line:
                        continue
                    stderr_tail.append(line)
                    if len(stderr_tail) > 40:
                        stderr_tail.pop(0)
                    percent_match = _PERCENT_RE.search(line)
                    if percent_match:
                        try:
                            pct = float(percent_match.group(1)) / 100.0
                        except ValueError:
                            pct = 0.0
                        # Nmap can report several phases; keep overall progress monotonic.
                        max_phase = max(max_phase, min(0.97, pct))
                        now = time.monotonic()
                        if now - last_progress >= 0.8 or pct >= 0.97:
                            last_progress = now
                            self._progress(max_phase * 0.95, f"Nmap: {line[:150]}")
                        self._log(f"Nmap: {line}", "nmap")
                    elif line.startswith("Stats:") or "Stats:" in line:
                        stats_match = _STATS_RE.search(line)
                        detail = stats_match.group(1) if stats_match else line
                        self._progress(max_phase * 0.95, f"Nmap: {detail[:150]}")
                        self._log(f"Nmap: {line}", "nmap")
                    elif line.startswith(("Starting Nmap", "Initiating", "Completed ", "Nmap done", "Warning:", "QUITTING")):
                        self._log(f"Nmap: {line}", "nmap")
                        self._progress(max_phase * 0.95, line[:150])
                time.sleep(0.1)
        finally:
            with self._lock:
                self._proc = None
            out_thread.join(timeout=10)
            err_thread.join(timeout=5)
            # Drain whatever stderr remains.
            while True:
                try:
                    line = stderr_queue.get_nowait()
                except queue.Empty:
                    break
                if line:
                    stderr_tail.append(line)
                    if len(stderr_tail) > 40:
                        stderr_tail.pop(0)

        if cancelled:
            raise ScanCancelled("Scan wurde abgebrochen.")
        if timed_out:
            raise ScanError(f"Nmap hat das Zeitlimit von {timeout} s überschritten.")
        returncode = proc.returncode
        stderr_text = "\n".join(stderr_tail)
        if returncode != 0:
            detail = stderr_text.strip() or "keine Fehlermeldung"
            if len(detail) > 400:
                detail = detail[-400:]
            raise ScanError(f"Nmap wurde mit Code {returncode} beendet: {detail}")

        xml_text = "".join(stdout_parts)
        if not xml_text.strip():
            raise ScanError("Nmap lieferte keine XML-Ausgabe. " + (stderr_text.strip()[-300:] or ""))
        self._progress(0.98, "Nmap-XML wird ausgewertet …")
        result = parse_nmap_xml(xml_text)
        if not result.address:
            result.address = self.target.host
        if not result.hostnames:
            result.hostnames = [self.target.host]
        self._log(
            f"Nmap abgeschlossen: {len(result.services)} offene(r) Port(s), "
            f"{result.filtered_count} gefilterte/offene|gefilterte Ports.",
            "ok",
        )
        return result


def shutil_which(program: str) -> Optional[str]:
    import shutil

    return shutil.which(program)
