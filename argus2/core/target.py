"""Target parsing and validation.

The target is never passed to a shell. It is validated so that a hostname,
IP address or URL can be converted into a safe Nmap host argument.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from .errors import TargetError

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$"
)


@dataclass
class ScanTarget:
    raw: str
    host: str
    scheme: str = ""
    port: Optional[int] = None
    is_ipv6: bool = False

    @property
    def display(self) -> str:
        return self.host

    def url_host(self) -> str:
        """Host formatted for use in a URL (IPv6 in brackets)."""
        return f"[{self.host}]" if self.is_ipv6 else self.host

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "host": self.host,
            "scheme": self.scheme,
            "port": self.port,
            "is_ipv6": self.is_ipv6,
        }


def _parse_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _validate_host(host: str) -> tuple[str, bool]:
    host = host.strip().rstrip(".")
    if not host:
        raise TargetError("Das Ziel enthält keinen Hostnamen.")
    if "%" in host:
        raise TargetError("IPv6-Zonen-IDs werden nicht unterstützt.")
    ip = _parse_ip(host)
    if ip is not None:
        return ip.compressed, ip.version == 6
    # Internationalized domain names: convert to punycode first.
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise TargetError("Ungültiger internationaler Hostname.") from exc
    host = host.lower()
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        raise TargetError(
            "Ungültiges Ziel. Erwartet wird eine IP-Adresse oder ein Hostname "
            "(z. B. 192.168.1.10 oder https://example.com)."
        )
    return host, False


def normalize_target(raw: str) -> ScanTarget:
    """Parse a URL, hostname or IP address into a validated ScanTarget."""
    if not isinstance(raw, str):
        raise TargetError("Ungültiges Ziel.")
    value = raw.strip()
    if not value:
        raise TargetError("Bitte eine Webseite oder IP-Adresse angeben.")
    if len(value) > 2048:
        raise TargetError("Das Ziel ist zu lang.")
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise TargetError("Das Ziel darf keine Leer- oder Steuerzeichen enthalten.")

    scheme = ""
    port: Optional[int] = None
    host = ""

    # A bare IPv6 literal (e.g. "::1" or "2001:db8::1") contains colons and
    # would otherwise be misinterpreted as host:port by urlsplit.
    bare = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    if "://" not in value and _parse_ip(bare) is not None:
        host = bare
    else:
        candidate = value if "://" in value else "//" + value
        try:
            parsed = urlsplit(candidate)
        except ValueError as exc:
            raise TargetError("Ungültiges Zielformat.") from exc
        if parsed.scheme and "://" in value:
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                raise TargetError("Nur http:// und https:// werden als Webseiten-Ziel unterstützt.")
        if parsed.username is not None or parsed.password is not None:
            raise TargetError("Zugangsdaten in der Ziel-URL werden nicht unterstützt.")
        try:
            host = parsed.hostname or ""
            port = parsed.port
        except ValueError as exc:
            raise TargetError("Ungültiger Port im Ziel.") from exc
        if port is not None and not (1 <= port <= 65535):
            raise TargetError("Der Port muss zwischen 1 und 65535 liegen.")

    host, is_ipv6 = _validate_host(host)
    return ScanTarget(raw=value, host=host, scheme=scheme, port=port, is_ipv6=is_ipv6)
