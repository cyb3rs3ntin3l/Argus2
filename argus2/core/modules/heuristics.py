"""Heuristic checks: HTTP headers, TLS, cookies, banners, misconfigurations.

All heuristic findings carry a transparent heuristic risk score (0.0 - 10.0)
because they have no CVE/CVSS of their own. The score basis stored on each
finding is "Heuristik"; it is never presented as an official CVSS score.
"""
from __future__ import annotations

import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests
import urllib3

from ..config import HTTP_TIMEOUT_SECONDS, USER_AGENT
from ..errors import ScanCancelled
from ..models import Finding, Service
from ..routing import RoutingPlan
from ..service_intel import is_banner_eligible, is_tls_service, is_web_service
from ..target import ScanTarget
from .base import ModuleResult, ScanContext

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HTTP_UA = USER_AGENT
TRACE_MARKER = "ARGUS-TRACE-CHECK"

_SECURITY_HEADERS = [
    ("content-security-policy", "Content-Security-Policy"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
]
_INFO_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-jenkins",
    "x-elastic-product",
]


@dataclass
class WebProbe:
    service_key: str = ""
    ok: bool = False
    scheme: str = ""
    base_url: str = ""
    final_url: str = ""
    final_scheme: str = ""
    status_code: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    set_cookies: List[str] = field(default_factory=list)
    error: str = ""


def _bracket_host(target: ScanTarget) -> str:
    return target.url_host()


def base_url_for(scheme: str, target: ScanTarget, port: int) -> str:
    host = _bracket_host(target)
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def probe_web(
    service: Service,
    target: ScanTarget,
    prefer_https: Optional[bool] = None,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    cancel_event: Optional[threading.Event] = None,
    max_body: int = 131072,
) -> WebProbe:
    """Fetch the web root, trying HTTP/HTTPS in the most likely order."""
    if prefer_https is None:
        prefer_https = is_tls_service(service, target.scheme)
    schemes = ["https", "http"] if prefer_https else ["http", "https"]
    errors: List[str] = []
    headers_out = {
        "User-Agent": HTTP_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Connection": "close",
    }
    for scheme in schemes:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Scan wurde abgebrochen.")
        base = base_url_for(scheme, target, service.port)
        session = requests.Session()
        session.max_redirects = 5
        try:
            response = session.get(
                base + "/",
                headers=headers_out,
                timeout=(4.0, timeout),
                verify=False,
                allow_redirects=True,
                stream=True,
            )
            chunks: List[bytes] = []
            size = 0
            try:
                for chunk in response.iter_content(chunk_size=8192):
                    if cancel_event is not None and cancel_event.is_set():
                        response.close()
                        raise ScanCancelled("Scan wurde abgebrochen.")
                    if not chunk:
                        continue
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= max_body:
                        break
            finally:
                response.close()
            raw = b"".join(chunks)
            encoding = response.encoding or "utf-8"
            try:
                body = raw.decode(encoding, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")

            header_map = {str(k).lower(): str(v) for k, v in response.headers.items()}
            cookies: List[str] = []
            for item in [*response.history, response]:
                collected: List[str] = []
                raw_headers = getattr(getattr(item, "raw", None), "headers", None)
                if raw_headers is not None and hasattr(raw_headers, "getlist"):
                    try:
                        collected = list(raw_headers.getlist("Set-Cookie") or [])
                    except Exception:
                        collected = []
                if not collected:
                    single = item.headers.get("Set-Cookie") if item.headers else None
                    if single:
                        collected = [single]
                for cookie in collected:
                    text = str(cookie).strip()
                    if text and text not in cookies:
                        cookies.append(text)
            final_url = str(response.url or (base + "/"))
            final_scheme = urlsplit(final_url).scheme.lower() or scheme
            return WebProbe(
                service_key=service.key,
                ok=True,
                scheme=scheme,
                base_url=base,
                final_url=final_url,
                final_scheme=final_scheme,
                status_code=int(response.status_code),
                headers=header_map,
                body=body,
                set_cookies=cookies,
            )
        except ScanCancelled:
            raise
        except requests.RequestException as exc:
            errors.append(f"{scheme}: {exc.__class__.__name__}")
        except (OSError, ValueError) as exc:
            errors.append(f"{scheme}: {exc.__class__.__name__}")
        finally:
            session.close()
    return WebProbe(service_key=service.key, ok=False, error="; ".join(errors) or "keine HTTP-Antwort")


def sanitize_banner(data: bytes, max_len: int = 300) -> str:
    if not data:
        return ""
    text = data.decode("latin-1", errors="replace")
    cleaned = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else " " for ch in text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def grab_banner(
    service: Service,
    target: ScanTarget,
    timeout: float = 2.5,
    max_bytes: int = 1024,
) -> str:
    """Read the initial service banner for non-web TCP services."""
    if service.protocol != "tcp":
        return ""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((target.host, service.port), timeout=timeout)
        sock.settimeout(timeout)
        if is_tls_service(service, target.scheme):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                sock = context.wrap_socket(sock, server_hostname=target.host)
            except (ssl.SSLError, OSError):
                return ""
            sock.settimeout(timeout)
        try:
            data = sock.recv(max_bytes)
        except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
            return ""
        return sanitize_banner(data)
    except OSError:
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _name_to_string(name: Any) -> str:
    parts: List[str] = []
    if isinstance(name, (list, tuple)):
        for rdn in name:
            if isinstance(rdn, (list, tuple)):
                for pair in rdn:
                    if isinstance(pair, (list, tuple)) and len(pair) == 2:
                        parts.append(f"{pair[0]}={pair[1]}")
    return ", ".join(parts)


def inspect_tls(host: str, port: int, server_hostname: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """Inspect certificate/TLS version and try a verified handshake."""
    unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    version = ""
    cipher = ""
    cert: Dict[str, Any] = {}
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with unverified.wrap_socket(raw, server_hostname=server_hostname) as tls_sock:
                version = tls_sock.version() or ""
                cipher_obj = tls_sock.cipher()
                cipher = f"{cipher_obj[0]} ({cipher_obj[1]})" if cipher_obj else ""
                cert = tls_sock.getpeercert() or {}
    except (ssl.SSLError, OSError, ValueError):
        return None

    verified_error: Optional[Dict[str, Any]] = None
    try:
        verified = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with verified.wrap_socket(raw, server_hostname=server_hostname):
                pass
    except ssl.SSLCertVerificationError as exc:
        verified_error = {
            "code": getattr(exc, "verify_code", None),
            "message": getattr(exc, "verify_message", None) or str(exc),
        }
    except (ssl.SSLError, OSError) as exc:
        verified_error = {"code": None, "message": str(exc)}

    return {
        "version": version,
        "cipher": cipher,
        "cert": cert,
        "verified_error": verified_error,
    }


def _cert_time(cert: Dict[str, Any], key: str) -> Optional[float]:
    raw = cert.get(key)
    if not raw:
        return None
    try:
        return float(ssl.cert_time_to_seconds(raw))
    except (ValueError, TypeError, OverflowError):
        return None


class HeuristicsModule:
    key = "heuristics"
    # Fraction of the combined "Heuristik & Auth" progress band used here.
    PROGRESS_SHARE = 0.30

    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self._web_total = 0
        self._web_done = 0
        self._banner_total = 0
        self._banner_done = 0
        self._step_total = 1

    # -- helpers ------------------------------------------------------------
    def _progress(self, detail: str) -> None:
        done = self._web_done + self._banner_done
        fraction = (done / self._step_total) if self._step_total else 0.0
        self.ctx.progress("heuristics", fraction * self.PROGRESS_SHARE, detail)

    def _emit(
        self,
        service: Service,
        identifier: str,
        title: str,
        score: float,
        description: str,
        evidence: str,
        details: Optional[Dict[str, Any]] = None,
        references: Optional[List[str]] = None,
    ) -> None:
        finding = Finding(
            source="Heuristik",
            category="Fehlkonfiguration",
            title=title,
            score=score,
            score_basis="Heuristik",
            identifier=identifier,
            service=service.label,
            port=service.port,
            protocol=service.protocol,
            description=description,
            evidence=evidence,
            references=references or [],
            details={"score_type": "heuristisch", **(details or {})},
        )
        if self.ctx.emit_finding(finding):
            self.ctx.log(f"Heuristik: {title} ({service.label}).", "ok")

    # -- web analysis -------------------------------------------------------
    def _analyze_headers(self, service: Service, probe: WebProbe) -> None:
        headers = probe.headers
        is_https = probe.final_scheme == "https"
        missing: List[str] = []
        csp = headers.get("content-security-policy", "")
        xfo_present = "x-frame-options" in headers or "frame-ancestors" in csp.lower()
        for key, label in _SECURITY_HEADERS:
            if key == "x-frame-options":
                if not xfo_present:
                    missing.append(key)
                continue
            if key not in headers or not headers.get(key, "").strip():
                missing.append(key)
        if is_https and "strict-transport-security" not in headers:
            missing.append("strict-transport-security")
        if missing:
            labels_map = dict(_SECURITY_HEADERS)
            labels_map["strict-transport-security"] = "Strict-Transport-Security"
            names = [labels_map[key] for key in missing]
            high_impact = any(
                key in missing
                for key in ("content-security-policy", "x-frame-options", "strict-transport-security")
            )
            score = 4.3 if high_impact else 3.1
            self._emit(
                service,
                f"HTTP-HEADER-{service.protocol}-{service.port}",
                f"Fehlende HTTP-Sicherheitsheader ({len(missing)})",
                score,
                "In der HTTP-Antwort fehlen Sicherheitsheader. Fehlende Header erleichtern "
                "Cross-Site-Scripting, Clickjacking, MIME-Sniffing und unerwünschte "
                "Browser-Funktionen. Fehlend: " + ", ".join(names) + ".",
                "Fehlend: " + ", ".join(names) + f" · URL: {probe.final_url}",
                details={"missing_headers": names, "url": probe.final_url, "scheme": probe.final_scheme},
            )

        disclosed: Dict[str, str] = {}
        for key in _INFO_HEADERS:
            value = (headers.get(key) or "").strip()
            if value:
                disclosed[key] = value[:200]
        if disclosed:
            evidence = " · ".join(f"{k}: {v}" for k, v in disclosed.items())[:400]
            self._emit(
                service,
                f"HTTP-INFO-{service.protocol}-{service.port}",
                "Informationsoffenlegung in HTTP-Headern",
                3.7,
                "Die HTTP-Antwort gibt Software, Versionen oder Technologie-Stack über "
                "Informationsheader preis. Angreifer können diese Angaben für gezielte "
                "Exploit-Suchen nutzen. Gefunden: " + evidence + ".",
                evidence + f" · URL: {probe.final_url}",
                details={"headers": disclosed, "url": probe.final_url},
            )

        # Cookies: evaluate flags without storing cookie values.
        cookie_reports: List[Dict[str, Any]] = []
        for raw_cookie in probe.set_cookies:
            name = raw_cookie.split("=", 1)[0].strip()[:50] or "cookie"
            lower = raw_cookie.lower()
            issues: List[str] = []
            if is_https and not re.search(r"(?:^|;)\s*secure(?:\s*;|\s*$)", lower):
                issues.append("Secure")
            if "httponly" not in lower:
                issues.append("HttpOnly")
            if "samesite=" not in lower:
                issues.append("SameSite")
            if issues:
                cookie_reports.append({"name": name, "issues": issues})
        if cookie_reports:
            names = []
            for report in cookie_reports:
                if report["name"] not in names:
                    names.append(report["name"])
            evidence = " · ".join(
                f"{report['name']}: fehlend {', '.join(report['issues'])}" for report in cookie_reports[:6]
            )
            high_cookie_issue = any(
                issue in ("Secure", "HttpOnly") for report in cookie_reports for issue in report["issues"]
            )
            self._emit(
                service,
                f"HTTP-COOKIE-{service.protocol}-{service.port}",
                f"Unzureichend geschützte Cookies ({len(names)})",
                4.3 if high_cookie_issue else 3.1,
                "Set-Cookie-Header setzen Cookies ohne vollständige Schutzattribute. Ohne "
                "HttpOnly können Skripte Cookies auslesen, ohne SameSite besteht erhöhte "
                "CSRF-Gefahr, ohne Secure kann ein Cookie über HTTP übertragen werden. "
                "Betroffen: " + evidence + ".",
                evidence + f" · URL: {probe.final_url}",
                details={"cookies": cookie_reports, "url": probe.final_url},
            )

    def _analyze_web(self, service: Service, probe: WebProbe) -> List[str]:
        warnings: List[str] = []
        headers = probe.headers
        if not service.banner:
            server = (headers.get("server") or "").strip()
            powered = (headers.get("x-powered-by") or "").strip()
            bits = [f"HTTP {probe.status_code}"]
            if server:
                bits.append(f"Server: {server}")
            if powered:
                bits.append(f"X-Powered-By: {powered}")
            service.banner = " · ".join(bits)[:300]

        self._analyze_headers(service, probe)

        if probe.final_scheme == "http":
            self._emit(
                service,
                f"HTTP-CLEARTEXT-{service.protocol}-{service.port}",
                "Unverschlüsselte HTTP-Kommunikation",
                5.3,
                "Die Webanwendung ist per HTTP erreichbar. Zugangsdaten, Cookies und "
                "Inhalte werden unverschlüsselt übertragen und können mitgelesen oder "
                "manipuliert werden.",
                f"HTTP {probe.status_code} · Endpunkt: {probe.final_url}",
                details={"url": probe.final_url, "status": probe.status_code, "scheme": probe.final_scheme},
            )

        if re.search(r"(?is)<title>\s*index of\s*/", probe.body) or re.search(
            r"(?is)<h1>\s*index of\s*/", probe.body
        ):
            self._emit(
                service,
                f"HTTP-DIRLIST-{service.protocol}-{service.port}",
                "Verzeichnislisting aktiviert",
                5.3,
                "Der Webserver listet Dateien und Unterverzeichnisse automatisch auf. "
                "Dadurch können sensible Dateien, Backups oder interne Strukturen "
                "offengelegt werden.",
                f"Antwort enthält 'Index of /' · URL: {probe.final_url}",
                details={"url": probe.final_url, "indicator": "Index of /"},
            )

        trace_ok, trace_detail = self._check_trace(probe.base_url)
        if trace_ok:
            self._emit(
                service,
                f"HTTP-TRACE-{service.protocol}-{service.port}",
                "HTTP TRACE-Methode aktiviert",
                5.3,
                "Der Webserver beantwortet TRACE-Anfragen und spiegelt die Anfrage zurück. "
                "Dies kann in Kombination mit anderen Schwächen für Cross-Site Tracing "
                "genutzt werden.",
                f"TRACE {probe.base_url}/ → {trace_detail}",
                details={"url": probe.base_url, "response": trace_detail},
            )
        return warnings

    def _check_trace(self, base_url: str) -> Tuple[bool, str]:
        try:
            response = requests.request(
                "TRACE",
                base_url + "/",
                headers={"User-Agent": HTTP_UA, "X-Argus-Trace": TRACE_MARKER, "Connection": "close"},
                timeout=(3.0, 5.0),
                verify=False,
                allow_redirects=False,
            )
            body = ""
            try:
                body = response.text[:4000]
            except Exception:
                body = ""
            reflected = TRACE_MARKER in body or "TRACE /" in body
            if response.status_code == 200 and reflected:
                return True, "HTTP 200, Markierung reflektiert"
        except requests.RequestException:
            pass
        return False, ""

    def _analyze_tls(self, service: Service) -> None:
        info = inspect_tls(self.ctx.target.host, service.port, self.ctx.target.host)
        if not info:
            return
        version = info.get("version") or ""
        cipher = info.get("cipher") or ""
        cert: Dict[str, Any] = info.get("cert") or {}
        verified_error = info.get("verified_error")
        cert_facts = {
            "tls_version": version,
            "cipher": cipher,
            "subject": _name_to_string(cert.get("subject")),
            "issuer": _name_to_string(cert.get("issuer")),
            "not_before": str(cert.get("notBefore") or ""),
            "not_after": str(cert.get("notAfter") or ""),
            "url": f"https://{self.ctx.target.url_host()}:{service.port}/",
        }
        if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            self._emit(
                service,
                f"TLS-VERSION-{service.protocol}-{service.port}",
                f"Veraltete TLS-Version ({version})",
                7.4,
                f"Der Dienst akzeptiert die veraltete TLS-Version {version}. Diese Version "
                "gilt als unsicher und sollte durch TLS 1.2 oder TLS 1.3 ersetzt werden.",
                f"TLS-Version: {version} · Cipher: {cipher}",
                details=cert_facts,
            )

        now = time.time()
        not_before = _cert_time(cert, "notBefore")
        not_after = _cert_time(cert, "notAfter")
        expiry_noted = False
        if not_after is not None and not_after < now:
            expiry_noted = True
            self._emit(
                service,
                f"TLS-EXPIRED-{service.protocol}-{service.port}",
                "TLS-Zertifikat abgelaufen",
                5.3,
                "Das vom Dienst präsentierte TLS-Zertifikat ist abgelaufen. Benutzer "
                "erhalten Zertifikatswarnungen; die Vertrauenskette ist nicht mehr gültig.",
                f"Gültig bis: {cert.get('notAfter', 'unbekannt')} · Version: {version}",
                details=cert_facts,
            )
        if not_before is not None and not_before > now + 300:
            self._emit(
                service,
                f"TLS-NOTYET-{service.protocol}-{service.port}",
                "TLS-Zertifikat noch nicht gültig",
                5.3,
                "Das TLS-Zertifikat ist erst in der Zukunft gültig und wird von Clients "
                "daher nicht akzeptiert.",
                f"Gültig ab: {cert.get('notBefore', 'unbekannt')}",
                details=cert_facts,
            )

        if isinstance(verified_error, dict):
            code = verified_error.get("code")
            message = verified_error.get("message") or ""
            if code == 62:
                self._emit(
                    service,
                    f"TLS-HOSTNAME-{service.protocol}-{service.port}",
                    "TLS-Zertifikat passt nicht zum Hostnamen",
                    5.3,
                    f"Das Zertifikat ist nicht für den Hostnamen {self.ctx.target.host} "
                    "ausgestellt. Angreifer könnten eine Man-in-the-Middle-Position "
                    "ausnutzen, weil die Identität nicht zweifelsfrei geprüft werden kann.",
                    f"Zertifikat passt nicht zu {self.ctx.target.host} · {message}",
                    details=cert_facts,
                )
            elif code not in (10, 9):
                # Self-signed, unknown CA or other chain error.
                untrusted = code in (18, 19, 20, 21, 24, 26, 27) or "self" in message.lower() or "issuer" in message.lower()
                title = (
                    "TLS-Zertifikat nicht vertrauenswürdig (selbst signiert)"
                    if untrusted
                    else "TLS-Zertifikat nicht vertrauenswürdig"
                )
                self._emit(
                    service,
                    f"TLS-UNTRUSTED-{service.protocol}-{service.port}",
                    title,
                    3.7,
                    "Die Zertifikatskette konnte nicht gegen die vertrauenswürdigen "
                    "Stellen geprüft werden. Bei internen Diensten kann dies beabsichtigt "
                    "sein; für öffentliche Dienste sollte ein gültiges Zertifikat "
                    "eingesetzt werden.",
                    f"Prüfung: {message or 'Zertifikatsprüfung fehlgeschlagen'} · Aussteller: {cert_facts['issuer'] or 'unbekannt'}",
                    details=cert_facts,
                )
        _ = expiry_noted

    # -- non-web checks -----------------------------------------------------
    def _analyze_banner(self, service: Service) -> List[str]:
        warnings: List[str] = []
        banner = grab_banner(service, self.ctx.target)
        self.ctx.check_cancel()
        if not banner:
            return warnings
        service.banner = banner
        self.ctx.log(f"Banner {service.label}: {banner[:140]}", "info")
        if re.search(r"\d+\.\d+", banner):
            self._emit(
                service,
                f"BANNER-{service.protocol}-{service.port}",
                f"Software-Banner offengelegt ({service.name or 'Dienst'})",
                3.7,
                "Der Dienst sendet beim Verbindungsaufbau einen Banner, der Produkt- "
                "und/oder Versionsinformationen enthält. Diese Angaben erleichtern "
                "Angreifern die Auswahl passender Exploits.",
                banner,
                details={
                    "banner": banner,
                    "nmap_product": service.product,
                    "nmap_version": service.version,
                    "version_detected": True,
                },
            )
        return warnings

    def _check_cleartext_protocol(self, service: Service) -> None:
        name = (service.name or "").strip().lower()
        if service.protocol != "tcp":
            return
        if name == "telnet":
            self._emit(
                service,
                f"CLEARTEXT-TELNET-{service.port}",
                "Unverschlüsselte Telnet-Kommunikation",
                5.9,
                "Telnet überträgt Zugangsdaten und Sitzungsinhalte im Klartext. Ein "
                "Angreifer im Netzwerkpfad kann diese mitlesen oder die Sitzung "
                "übernehmen. Stattdessen sollte SSH verwendet werden.",
                f"Telnet-Dienst auf {service.key.upper()} erkannt.",
                details={"protocol": "telnet", "service": service.label},
            )
        elif name in ("ftp", "ftps") and not is_tls_service(service, self.ctx.target.scheme):
            self._emit(
                service,
                f"CLEARTEXT-FTP-{service.port}",
                "Unverschlüsselte FTP-Kommunikation",
                5.3,
                "FTP überträgt Benutzername, Passwort und Dateiinhalte im Klartext. "
                "Angreifer im Netzwerkpfad können Zugangsdaten mitlesen. Stattdessen "
                "sollten SFTP, FTPS oder VPN-geschützte Übertragung genutzt werden.",
                f"FTP-Dienst auf {service.key.upper()} erkannt.",
                details={"protocol": "ftp", "service": service.label},
            )

    # -- main entry ---------------------------------------------------------
    def run(self, plan: RoutingPlan) -> ModuleResult:
        result = ModuleResult()
        ctx = self.ctx
        web_services = [s for s in plan.web_services if is_web_service(s)]
        banner_services = [
            s for s in plan.heuristic_services
            if s not in web_services and is_banner_eligible(s)
        ]
        self._step_total = max(1, len(web_services) + len(banner_services))
        self._web_done = 0
        self._banner_done = 0

        if not web_services and not banner_services:
            ctx.log("Heuristik: keine passenden Dienste geroutet – übersprungen.", "info")
            ctx.progress("heuristics", 0.0, "Keine Heuristik-Ziele")
            return result

        ctx.log(
            f"Heuristik: {len(web_services)} Web-Dienst(e), {len(banner_services)} Banner-Dienst(e).",
            "module",
        )

        for service in web_services:
            ctx.check_cancel()
            self._progress(f"HTTP-Analyse: {service.label} ({self._web_done + 1}/{len(web_services)})")
            prefer_https = is_tls_service(service, ctx.target.scheme)
            try:
                probe = probe_web(service, ctx.target, prefer_https=prefer_https, cancel_event=ctx.cancel_event)
                ctx.shared.setdefault("web_probes", {})[service.key] = {
                    "scheme": probe.scheme if probe.ok else "",
                    "final_scheme": probe.final_scheme if probe.ok else "",
                    "base_url": probe.base_url if probe.ok else "",
                }
                if not probe.ok:
                    message = f"HTTP-Prüfung für {service.label} fehlgeschlagen: {probe.error}"
                    result.warnings.append(message)
                    ctx.log(f"Heuristik: {message}", "warn")
                else:
                    ctx.log(
                        f"Heuristik: {service.label} antwortet mit HTTP {probe.status_code} "
                        f"({probe.final_url}).",
                        "module",
                    )
                    for warning in self._analyze_web(service, probe):
                        result.warnings.append(warning)
                    if probe.scheme == "https" or probe.final_scheme == "https" or prefer_https:
                        self._analyze_tls(service)
            except ScanCancelled:
                raise
            except Exception as exc:
                message = f"Heuristik-Fehler bei {service.label}: {exc}"
                result.errors.append(message)
                ctx.log(message, "error")
            self._web_done += 1
            self._progress(f"HTTP-Analyse: {self._web_done}/{len(web_services)} Dienste geprüft")

        for service in banner_services:
            ctx.check_cancel()
            self._progress(f"Banner-Analyse: {service.label} ({self._banner_done + 1}/{len(banner_services)})")
            try:
                self._check_cleartext_protocol(service)
                for warning in self._analyze_banner(service):
                    result.warnings.append(warning)
            except ScanCancelled:
                raise
            except Exception as exc:
                message = f"Banner-Fehler bei {service.label}: {exc}"
                result.errors.append(message)
                ctx.log(message, "error")
            self._banner_done += 1
            self._progress(f"Banner-Analyse: {self._banner_done}/{len(banner_services)} Dienste geprüft")

        # Cleartext check for web services that were not reachable via HTTP probe.
        for service in web_services:
            name = (service.name or "").strip().lower()
            if name in ("ftp", "ftps", "telnet"):
                self._check_cleartext_protocol(service)

        ctx.progress("heuristics", self.PROGRESS_SHARE, "Heuristik abgeschlossen")
        ctx.log("Heuristik-Prüfung abgeschlossen.", "ok")
        return result
