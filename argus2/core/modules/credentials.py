"""Protocol-spanning default credential checks (authorized security testing).

Supported handlers: SSH (Paramiko), FTP/FTPS (ftplib), Telnet (native
socket + IAC negotiation) and HTTP Basic Auth (requests). The handler is
selected from the service discovered during the Nmap phase.

For every service the configured username × password wordlists are tested
with a bounded worker pool. Testing stops at the first valid credential pair
for that service to limit account lockout and network load. All waits are
interruptible and the global cancel event stops pending and running checks.
"""
from __future__ import annotations

import ftplib
import re
import socket
import ssl
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import paramiko
import requests
import urllib3

from ..config import AUTH_TIMEOUT_SECONDS, AUTH_WORKERS, HTTP_TIMEOUT_SECONDS, USER_AGENT
from ..errors import ScanCancelled
from ..models import Finding, Service
from ..routing import AuthRoute, RoutingPlan
from ..service_intel import AUTH_HANDLER_LABELS, is_tls_service
from ..target import ScanTarget
from .base import ModuleResult, ScanContext
from .heuristics import base_url_for

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------
class SSHHandler:
    name = "ssh"

    def attempt(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = AUTH_TIMEOUT_SECONDS,
        stop_event: Optional[threading.Event] = None,
    ) -> str:
        if stop_event is not None and stop_event.is_set():
            return "cancelled"
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            return "ok"
        except paramiko.AuthenticationException:
            return "fail"
        except (paramiko.SSHException, EOFError, OSError, TimeoutError, ValueError):
            return "error"
        except Exception:
            return "error"
        finally:
            try:
                client.close()
            except Exception:
                pass


class FTPHandler:
    name = "ftp"

    def __init__(self, tls: bool = False) -> None:
        self.tls = bool(tls)

    def attempt(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = AUTH_TIMEOUT_SECONDS,
        stop_event: Optional[threading.Event] = None,
    ) -> str:
        if stop_event is not None and stop_event.is_set():
            return "cancelled"
        ftp: Optional[ftplib.FTP] = None
        try:
            if self.tls:
                ftps = ftplib.FTP_TLS()
                ftp = ftps
                ftps.connect(host, port, timeout=timeout)
                ftps.auth()
                ftps.prot_p()
            else:
                ftp = ftplib.FTP()
                ftp.connect(host, port, timeout=timeout)
            ftp.login(username, password)
            return "ok"
        except ftplib.error_perm:
            return "fail"
        except (ftplib.Error, EOFError, OSError, TimeoutError, ssl.SSLError):
            return "error"
        except Exception:
            return "error"
        finally:
            if ftp is not None:
                try:
                    ftp.close()
                except Exception:
                    pass


class _TelnetParser:
    """Strip Telnet IAC negotiations and refuse options."""

    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self) -> None:
        self.state = "data"
        self.cmd = 0

    def feed(self, data: bytes) -> Tuple[bytes, bytes]:
        out = bytearray()
        reply = bytearray()
        for value in data:
            if self.state == "data":
                if value == self.IAC:
                    self.state = "iac"
                else:
                    out.append(value)
            elif self.state == "iac":
                if value == self.IAC:
                    out.append(value)
                    self.state = "data"
                elif value == self.SB:
                    self.state = "sb"
                elif value in (self.WILL, self.WONT, self.DO, self.DONT):
                    self.cmd = value
                    self.state = "opt"
                else:
                    # NOP, GA, AYT, ... have no payload.
                    self.state = "data"
            elif self.state == "opt":
                if self.cmd == self.DO:
                    reply.extend((self.IAC, self.WONT, value))
                elif self.cmd == self.WILL:
                    reply.extend((self.IAC, self.DONT, value))
                self.state = "data"
            elif self.state == "sb":
                if value == self.IAC:
                    self.state = "sb_iac"
            elif self.state == "sb_iac":
                # IAC SE ends subnegotiation; any other IAC keeps us inside.
                self.state = "data" if value == self.SE else "sb"
        return bytes(out), bytes(reply)


class TelnetHandler:
    name = "telnet"

    _LOGIN_PATTERNS = [
        ("password", re.compile(r"password\s*:", re.IGNORECASE)),
        ("login", re.compile(r"(?:login|username|user\s*name|user)\s*:", re.IGNORECASE)),
        ("fail", re.compile(r"(?:login\s+incorrect|incorrect|invalid|denied|not\s+authorized)", re.IGNORECASE)),
    ]
    _PASSWORD_PATTERNS = [
        ("password", re.compile(r"password\s*:", re.IGNORECASE)),
        ("fail", re.compile(r"(?:login\s+incorrect|incorrect|invalid|denied|unknown\s+user|try\s+again)", re.IGNORECASE)),
    ]
    _RESULT_PATTERNS = [
        (
            "fail",
            re.compile(
                # Re-prompts must start a line so that "Last login: ..." is not
                # mistaken for a failed login prompt.
                r"(?:login\s+incorrect|incorrect|invalid|authentication\s+failed|access\s+denied|"
                r"denied|unknown\s+user|try\s+again|too\s+many|"
                r"(?:^|\n)\s*(?:username|login|password)\s*:)",
                re.IGNORECASE,
            ),
        ),
        (
            "success",
            re.compile(
                r"(?:last\s+login|login\s+successful|successfully\s+logged|authorized\s+use|"
                r"(?:^|\n)[^\n]{0,80}[#$>]\s*$)",
                re.IGNORECASE,
            ),
        ),
    ]

    def attempt(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = AUTH_TIMEOUT_SECONDS,
        stop_event: Optional[threading.Event] = None,
    ) -> str:
        sock: Optional[socket.socket] = None
        parser = _TelnetParser()

        def read_phase(
            patterns: List[Tuple[str, re.Pattern]], phase_timeout: float
        ) -> Tuple[str, str, bool]:
            """Return (status_label, buffer, closed)."""
            buffer = ""
            deadline = time.monotonic() + max(0.5, phase_timeout)
            while time.monotonic() < deadline:
                if stop_event is not None and stop_event.is_set():
                    return "cancelled", buffer, False
                try:
                    chunk = sock.recv(4096) if sock is not None else b""
                except socket.timeout:
                    chunk = None
                except (OSError, ConnectionError):
                    return "closed", buffer, True
                if chunk == b"":
                    return "closed", buffer, True
                if chunk:
                    clean, reply = parser.feed(chunk)
                    if reply and sock is not None:
                        try:
                            sock.sendall(reply)
                        except OSError:
                            return "closed", buffer, True
                    if clean:
                        buffer += clean.decode("latin-1", errors="replace")
                for label, pattern in patterns:
                    if pattern.search(buffer):
                        return label, buffer, False
            return "timeout", buffer, False

        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(0.25)

            status, first, _ = read_phase(self._LOGIN_PATTERNS, min(7.0, max(3.5, timeout + 1.0)))
            if status == "cancelled":
                return "cancelled"
            if status == "fail":
                return "fail"
            if status == "closed":
                # Server closed directly after connect: not a usable Telnet login.
                return "error" if not first.strip() else "fail"
            if status == "timeout":
                # No recognizable login prompt; avoid 10,000 pointless attempts.
                return "error"
            if status == "login":
                if sock is None:
                    return "error"
                sock.sendall((username + "\r\n").encode("latin-1", errors="replace"))
                status2, second, _ = read_phase(self._PASSWORD_PATTERNS, max(2.5, timeout))
                if status2 == "cancelled":
                    return "cancelled"
                if status2 == "fail":
                    return "fail"
                if status2 == "closed":
                    return "fail" if second.strip() else "error"
                if status2 != "password":
                    return "fail"
            elif status == "password":
                # Password-only prompt: send the password (username is not asked).
                pass
            else:
                return "error"

            if sock is None:
                return "error"
            sock.sendall((password + "\r\n").encode("latin-1", errors="replace"))
            status3, third, closed3 = read_phase(self._RESULT_PATTERNS, max(2.5, timeout + 0.5))
            if status3 == "cancelled":
                return "cancelled"
            if status3 == "success":
                return "ok"
            if status3 == "fail":
                return "fail"
            if status3 == "closed":
                return "fail"
            # Timeout with no clear prompt is treated as a failed login.
            return "fail"
        except socket.timeout:
            return "error"
        except (OSError, ValueError):
            return "error"
        except Exception:
            return "error"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


class HTTPBasicHandler:
    name = "http_basic"

    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint

    def attempt(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        timeout: float = AUTH_TIMEOUT_SECONDS,
        stop_event: Optional[threading.Event] = None,
    ) -> str:
        _ = host, port
        if stop_event is not None and stop_event.is_set():
            return "cancelled"
        try:
            response = requests.get(
                self.endpoint,
                auth=(username, password),
                headers={"User-Agent": USER_AGENT, "Connection": "close"},
                timeout=(3.0, timeout),
                verify=False,
                allow_redirects=False,
                stream=True,
            )
            status = int(response.status_code)
            try:
                response.close()
            except Exception:
                pass
            if status == 401:
                return "fail"
            if status >= 500 or status in (407, 429):
                return "error"
            # 2xx/3xx or 403 after a 401 challenge means authentication passed.
            return "ok"
        except requests.RequestException:
            return "error"
        except Exception:
            return "error"


def discover_http_basic(
    target: ScanTarget,
    service: Service,
    preferred_scheme: str = "",
    timeout: float = HTTP_TIMEOUT_SECONDS,
    cancel_event: Optional[threading.Event] = None,
) -> Optional[str]:
    """Find a path protected by HTTP Basic Auth and return its URL."""
    if preferred_scheme in ("http", "https"):
        schemes = [preferred_scheme, "https" if preferred_scheme == "http" else "http"]
    else:
        schemes = ["https", "http"] if is_tls_service(service, target.scheme) else ["http", "https"]
    paths = ["/", "/admin/", "/manager/html"]
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}

    for scheme in schemes:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Scan wurde abgebrochen.")
        base = base_url_for(scheme, target, service.port)
        scheme_responded = False
        for path in paths:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Scan wurde abgebrochen.")
            try:
                response = requests.get(
                    base + path,
                    headers=headers,
                    timeout=(3.0, timeout),
                    verify=False,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException:
                # Scheme does not speak HTTP on this port; try the other one.
                break
            scheme_responded = True
            status = int(response.status_code)
            challenge = str(response.headers.get("WWW-Authenticate") or "")
            try:
                response.close()
            except Exception:
                pass
            if status == 401 and "basic" in challenge.lower():
                return base + path
        if scheme_responded:
            return None
    return None


# ---------------------------------------------------------------------------
# Orchestration of credential tests
# ---------------------------------------------------------------------------
@dataclass
class AuthJob:
    service: Service
    handler_name: str
    handler: Any
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        name = AUTH_HANDLER_LABELS.get(self.handler_name, self.handler_name)
        if self.handler_name == "ftp" and getattr(self.handler, "tls", False):
            name = "FTPS"
        return f"{name} · {self.service.key.upper()}"


@dataclass
class JobOutcome:
    status: str  # found | exhausted | aborted | cancelled
    username: str = ""
    password: str = ""
    attempts: int = 0
    errors: int = 0
    message: str = ""


class AuthAudit:
    """Prepare auth targets and run bounded credential tests."""

    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self.workers = AUTH_WORKERS
        self.timeout = AUTH_TIMEOUT_SECONDS
        self.progress_start = 0.30  # continue after HeuristicsModule.PROGRESS_SHARE
        self.progress_span = 1.0 - self.progress_start

    def _auth_progress(self, fraction: float, detail: str) -> None:
        fraction = max(0.0, min(1.0, fraction))
        self.ctx.progress("heuristics", self.progress_start + self.progress_span * fraction, detail)

    def _prepare_jobs(self, routes: List[AuthRoute]) -> Tuple[List[AuthJob], List[str]]:
        jobs: List[AuthJob] = []
        notes: List[str] = []
        web_probes = self.ctx.shared.get("web_probes", {})
        for route in routes:
            self.ctx.check_cancel()
            service = route.service
            name = route.handler
            if name == "ssh":
                jobs.append(AuthJob(service, "ssh", SSHHandler()))
            elif name == "ftp":
                if service.port == 990:
                    notes.append(f"Implizites FTPS auf Port 990 ({service.label}) wird nicht getestet.")
                    continue
                tls = is_tls_service(service, self.ctx.target.scheme)
                jobs.append(AuthJob(service, "ftp", FTPHandler(tls=tls), {"tls": tls}))
            elif name == "telnet":
                jobs.append(AuthJob(service, "telnet", TelnetHandler()))
            elif name == "http_basic":
                preferred = str(web_probes.get(service.key, {}).get("scheme") or "")
                endpoint = discover_http_basic(
                    self.ctx.target, service, preferred, HTTP_TIMEOUT_SECONDS, self.ctx.cancel_event
                )
                if not endpoint:
                    notes.append(f"HTTP Basic: kein geschützter Bereich für {service.label} gefunden.")
                    self.ctx.log(
                        f"Auth: {service.label} – kein HTTP-Basic-geschützter Bereich gefunden, übersprungen.",
                        "info",
                    )
                    continue
                jobs.append(
                    AuthJob(service, "http_basic", HTTPBasicHandler(endpoint), {"endpoint": endpoint})
                )
        return jobs, notes

    def _attempt_safe(
        self,
        job: AuthJob,
        username: str,
        password: str,
        stop_event: threading.Event,
    ) -> Tuple[str, str, str]:
        if stop_event.is_set():
            return "cancelled", username, password
        try:
            status = job.handler.attempt(
                self.ctx.target.host,
                job.service.port,
                username,
                password,
                self.timeout,
                stop_event,
            )
        except ScanCancelled:
            return "cancelled", username, password
        except Exception:
            status = "error"
        return status, username, password

    def _test_job(
        self,
        job: AuthJob,
        usernames: List[str],
        passwords: List[str],
        already_done: int,
        total_all: int,
    ) -> JobOutcome:
        ctx = self.ctx
        total = len(usernames) * len(passwords)
        workers = max(1, min(self.workers, AUTH_WORKERS, total if total > 0 else 1))
        error_limit = max(20, workers * 3)
        stop_event = threading.Event()
        found: Optional[Tuple[str, str, int]] = None
        attempts_done = 0
        errors = 0
        stop_reason = ""
        combo_iter = ((u, p) for u in usernames for p in passwords)
        exhausted = False
        pending: set = set()
        last_report = 0.0

        def report(detail: str, force: bool = False) -> None:
            nonlocal last_report
            now = time.monotonic()
            if not force and now - last_report < 0.15:
                return
            last_report = now
            overall = (already_done + attempts_done) / total_all if total_all else 1.0
            self._auth_progress(
                overall,
                f"Authentifizierung {job.label} · {attempts_done}/{total} Kombinationen · {detail}",
            )

        executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="argus-auth")
        wait_workers = False
        try:
            while True:
                if ctx.cancelled:
                    stop_reason = "cancelled"
                    stop_event.set()
                    break
                while (
                    not exhausted
                    and not stop_event.is_set()
                    and len(pending) < workers * 2
                ):
                    try:
                        username, password = next(combo_iter)
                    except StopIteration:
                        exhausted = True
                        break
                    pending.add(executor.submit(self._attempt_safe, job, username, password, stop_event))

                if stop_event.is_set():
                    if found is not None:
                        stop_reason = "found"
                    elif ctx.cancelled:
                        stop_reason = "cancelled"
                    else:
                        stop_reason = "errors"
                    break
                if not pending:
                    if exhausted:
                        break
                    continue

                done, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
                for future in done:
                    if future.cancelled():
                        continue
                    try:
                        status, username, password = future.result()
                    except Exception:
                        status, username, password = "error", "", ""
                    if status == "cancelled":
                        continue
                    attempts_done += 1
                    if status == "ok":
                        if found is None:
                            found = (username, password, attempts_done)
                            stop_event.set()
                        report("gültige Zugangsdaten gefunden!", force=True)
                    elif status == "error":
                        errors += 1
                        if errors >= error_limit and found is None:
                            stop_reason = "errors"
                            stop_event.set()
                            break
                    report(f"{errors} Verbindungsfehler" if errors else "läuft")
                if stop_reason == "errors" or (stop_event.is_set() and found is not None):
                    break
                if exhausted and not pending:
                    break
        finally:
            stop_event.set()
            for future in pending:
                future.cancel()
            wait_workers = bool(stop_reason in ("",) and not ctx.cancelled and found is None)
            executor.shutdown(wait=wait_workers, cancel_futures=True)

        if found is not None:
            username, password, attempt_number = found
            return JobOutcome(
                status="found",
                username=username,
                password=password,
                attempts=attempt_number,
                errors=errors,
            )
        if ctx.cancelled or stop_reason == "cancelled":
            return JobOutcome(status="cancelled", attempts=attempts_done, errors=errors)
        if stop_reason == "errors" or (attempts_done > 0 and errors >= attempts_done):
            return JobOutcome(
                status="aborted",
                attempts=attempts_done,
                errors=errors,
                message=(
                    f"Verbindungsfehler bei {errors} von {attempts_done} Versuchen – "
                    "Dienst nicht erreichbar oder kein passendes Protokoll."
                ),
            )
        return JobOutcome(status="exhausted", attempts=attempts_done, errors=errors)

    def _make_finding(
        self,
        job: AuthJob,
        outcome: JobOutcome,
        total: int,
    ) -> Finding:
        ctx = self.ctx
        proto_label = AUTH_HANDLER_LABELS.get(job.handler_name, job.handler_name)
        if job.handler_name == "ftp" and getattr(job.handler, "tls", False):
            proto_label = "FTPS"
        username = outcome.username
        password = outcome.password
        endpoint = str(job.meta.get("endpoint") or "")
        target_text = f" unter {endpoint}" if endpoint else ""
        description = (
            f"Der Dienst {job.service.label} akzeptierte das Benutzerkonto „{username}“ mit dem "
            f"Passwort „{password}“{target_text}. Angreifer können sich mit diesen Standard- "
            "Zugangsdaten authentifizieren und erhalten Zugriff auf den Dienst. "
            "Die betroffenen Zugangsdaten sollten sofort geändert und Mehrfaktor-Authentifizierung "
            "sowie Zugriffsbeschränkungen eingerichtet werden."
        )
        details: Dict[str, Any] = {
            "username": username,
            "password": password,
            "handler": job.handler_name,
            "protocol": proto_label,
            "endpoint": endpoint,
            "attempts": outcome.attempts,
            "service": job.service.label,
            "username_source": ctx.request.username_source if ctx.request else "",
            "password_source": ctx.request.password_source if ctx.request else "",
            "username_count": len(ctx.request.usernames) if ctx.request else 0,
            "password_count": len(ctx.request.passwords) if ctx.request else 0,
            "score_type": "heuristisch",
        }
        evidence_bits = [
            f"Login erfolgreich: Benutzer „{username}“ / Passwort „{password}“",
            f"nach {outcome.attempts} Versuch(en)",
            f"Protokoll: {proto_label}",
        ]
        if endpoint:
            evidence_bits.append(f"Endpunkt: {endpoint}")
        if outcome.errors:
            evidence_bits.append(f"{outcome.errors} Verbindungsfehler")
        return Finding(
            source="Authentifizierung",
            category="Standard-Zugangsdaten",
            title=f"Standard-Zugangsdaten akzeptiert ({proto_label})",
            score=9.8,
            score_basis="Heuristik (kritisch)",
            identifier=f"AUTH-{job.handler_name.upper()}-{job.service.protocol}-{job.service.port}",
            service=job.service.label,
            port=job.service.port,
            protocol=job.service.protocol,
            description=description,
            evidence=" · ".join(evidence_bits),
            references=[],
            details=details,
        )

    def run(self, plan: RoutingPlan) -> ModuleResult:
        result = ModuleResult()
        ctx = self.ctx
        request = ctx.request
        usernames = list(request.usernames) if request else []
        passwords = list(request.passwords) if request else []
        if not plan.auth_routes:
            ctx.log("Authentifizierung: keine passenden Dienste (SSH/FTP/Telnet/HTTP) gefunden.", "info")
            self._auth_progress(1.0, "Authentifizierung übersprungen")
            return result
        if not usernames or not passwords:
            message = "Authentifizierung: Wortlisten sind leer – Standard-Zugangsdaten werden nicht getestet."
            result.warnings.append(message)
            ctx.log(message, "warn")
            self._auth_progress(1.0, "Keine Wortlisten geladen")
            return result

        ctx.check_cancel()
        self._auth_progress(0.0, "Authentifizierungsziele werden vorbereitet …")
        jobs, notes = self._prepare_jobs(plan.auth_routes)
        for note in notes:
            ctx.log(f"Authentifizierung: {note}", "info")
        if not jobs:
            ctx.log("Authentifizierung: keine prüfbaren Auth-Ziele – übersprungen.", "info")
            self._auth_progress(1.0, "Keine prüfbaren Auth-Ziele")
            return result

        combos_per_job = max(1, len(usernames) * len(passwords))
        total_all = combos_per_job * len(jobs)
        ctx.log(
            f"Authentifizierung: {len(jobs)} Dienst(e) · je {len(usernames)} Benutzer × "
            f"{len(passwords)} Passwörter = {combos_per_job} Kombinationen · {AUTH_WORKERS} Worker.",
            "module",
        )
        if combos_per_job >= 1_000_000:
            ctx.log(
                f"Authentifizierung: sehr große Wortlisten ({combos_per_job} Kombinationen pro Dienst) – "
                "der Vorgang kann lange dauern und lässt sich jederzeit abbrechen.",
                "warn",
            )
        ctx.log(
            f"Auth-Wortlisten: Benutzer = {request.username_source} ({len(usernames)}), "
            f"Passwörter = {request.password_source} ({len(passwords)}).",
            "info",
        )

        new_findings = 0
        already_done = 0
        for position, job in enumerate(jobs, start=1):
            ctx.check_cancel()
            self._auth_progress(
                already_done / total_all if total_all else 0.0,
                f"Authentifizierung: {job.label} ({position}/{len(jobs)}) startet …",
            )
            ctx.log(
                f"Auth: teste {job.label} mit {len(usernames)} × {len(passwords)} = "
                f"{combos_per_job} Kombinationen …",
                "module",
            )
            outcome = self._test_job(job, usernames, passwords, already_done, total_all)
            if outcome.status == "cancelled":
                raise ScanCancelled("Scan wurde abgebrochen.")
            if outcome.status == "found":
                finding = self._make_finding(job, outcome, combos_per_job)
                if ctx.emit_finding(finding):
                    new_findings += 1
                    ctx.log(
                        f"KRITISCH: Standard-Zugangsdaten für {job.label} gefunden – "
                        f"Benutzer „{outcome.username}“, Passwort „{outcome.password}“ "
                        f"(Versuch {outcome.attempts}).",
                        "error",
                    )
            elif outcome.status == "aborted":
                message = f"Authentifizierung {job.label} abgebrochen: {outcome.message}"
                result.warnings.append(message)
                ctx.log(message, "warn")
            else:
                extra = f" ({outcome.errors} Verbindungsfehler)" if outcome.errors else ""
                ctx.log(
                    f"Auth: {job.label} – keine Standard-Zugangsdaten gefunden "
                    f"({outcome.attempts} Versuche{extra}).",
                    "info",
                )
            already_done += combos_per_job
            self._auth_progress(
                already_done / total_all if total_all else 1.0,
                f"Authentifizierung: {position}/{len(jobs)} Dienste abgeschlossen",
            )

        self._auth_progress(1.0, "Authentifizierung abgeschlossen")
        ctx.log(
            f"Authentifizierung abgeschlossen: {len(jobs)} Dienst(e) geprüft, {new_findings} Fund(e).",
            "ok" if not new_findings else "error",
        )
        return result
