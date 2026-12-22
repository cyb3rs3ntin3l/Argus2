"""Konfiguration, Ziel-Prüfung und Wordlist-Handling für ARGUS 2.0."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import APP_ID, LEGACY_APP_IDS
from .core.config import MODULE_ORDER, SCAN_PROFILES, default_modules

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
DEFAULT_WORDLIST = ROOT / "wordlists" / "top1000.txt"

_CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
CONFIG_DIR = _CONFIG_HOME / APP_ID
CONFIG_FILE = CONFIG_DIR / "settings.json"
LEGACY_CONFIG_FILES = [_CONFIG_HOME / legacy / "settings.json" for legacy in LEGACY_APP_IDS]

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA", "SRV", "PTR", "DS", "DNSKEY"]
DEFAULT_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA", "SRV", "PTR", "DS", "DNSKEY"]

RESOLVER_PRESETS: dict[str, list[str]] = {
    "System": [],
    "Cloudflare": ["1.1.1.1", "1.0.0.1"],
    "Google": ["8.8.8.8", "8.8.4.4"],
    "Quad9": ["9.9.9.9", "149.112.112.112"],
    "OpenDNS": ["208.67.222.222", "208.67.220.220"],
    "Benutzerdefiniert": [],
}

# Häufige Public-Suffixe mit zwei Ebenen (ohne externe Bibliothek).
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.mx", "org.mx", "gob.mx",
    "com.ar", "net.ar", "org.ar",
    "com.co", "net.co", "org.co",
    "com.pe", "org.pe", "gob.pe",
    "com.ve", "com.ec", "com.uy", "com.py",
    "co.za", "org.za", "net.za",
    "com.tr", "net.tr", "org.tr", "gov.tr",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk",
    "com.tw", "org.tw", "idv.tw",
    "com.sg", "net.sg", "org.sg", "edu.sg",
    "com.my", "net.my", "org.my",
    "com.ph", "net.ph", "org.ph",
    "co.id", "or.id", "web.id", "ac.id",
    "co.kr", "or.kr", "ne.kr",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
    "com.sa", "net.sa", "org.sa",
    "com.ae", "net.ae", "org.ae",
    "co.il", "org.il", "net.il", "ac.il",
    "com.ua", "net.ua", "org.ua",
    "com.pl", "net.pl", "org.pl",
    "com.ru", "net.ru", "org.ru",
    "co.at", "or.at",
    "com.ng", "org.ng", "co.ke", "co.tz", "co.ug",
    "com.pk", "com.bd", "com.np", "com.lk",
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


# ---------------------------------------------------------------------------
# Ziel und Domain
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class TargetInfo:
    """Ergebnis der URL-Prüfung."""

    host: str
    url: str
    scheme: str
    base: str


def normalize_domain(value: str) -> str:
    """Prüft und normalisiert einen Domainnamen (IDNA, Kleinbuchstaben)."""

    text = value.strip().strip(".").lower()
    if not text:
        raise ValueError("Bitte eine Domain angeben.")
    if "://" in text or "/" in text:
        raise ValueError("Ungültige Domain. Bitte nur den Hostnamen angeben.")
    try:
        if not text.isascii():
            text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Die Domain enthält ungültige Zeichen.") from exc
    if len(text) > 253:
        raise ValueError("Die Domain ist zu lang.")
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("Bitte eine vollständige Domain angeben, z. B. example.com.")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError(f"Ungültiges Domain-Label: {label!r}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    raise ValueError("IP-Adressen werden für die Subdomain-Suche nicht unterstützt.")


def parse_target(raw: str) -> TargetInfo:
    """Nimmt eine URL oder Domain und liefert Host, URL und Basis-Domain."""

    text = raw.strip()
    if not text:
        raise ValueError("Bitte eine URL oder Domain angeben.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "https://" + text
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValueError("Die URL ist ungültig.") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Nur http:// und https:// werden unterstützt.")
    if parts.hostname is None:
        raise ValueError("Die URL enthält keinen Hostnamen.")
    host = normalize_domain(parts.hostname)

    netloc = host
    try:
        if parts.port is not None:
            netloc = f"{host}:{parts.port}"
    except ValueError as exc:
        raise ValueError("Der Port in der URL ist ungültig.") from exc

    path = parts.path or "/"
    url = urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    return TargetInfo(host=host, url=url, scheme=parts.scheme.lower(), base=derive_base_domain(host))


def derive_base_domain(host: str, override: str = "") -> str:
    """Ermittelt die zu scannende Basis-Domain, optional per Override."""

    if override.strip():
        return normalize_domain(override)
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix = ".".join(labels[-2:])
    if suffix in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return suffix


def clean_base_override(value: str) -> str:
    """Prüft einen manuell gesetzten Basis-Domainnamen."""

    if not value.strip():
        return ""
    labels = value.strip().strip(".").lower().split(".")
    if len(labels) < 2:
        raise ValueError("Die Basis-Domain braucht mindestens zwei Ebenen (z. B. example.com).")
    return normalize_domain(value)


# ---------------------------------------------------------------------------
# Wordlist
# ---------------------------------------------------------------------------


def clean_wordlist_entry(raw: str) -> str | None:
    """Normalisiert einen Wordlist-Eintrag und verwirft ungültige Zeilen."""

    text = raw.strip().lower().lstrip("\ufeff")
    if not text or text.startswith("#") or text.startswith("//"):
        return None
    text = text.split()[0].strip(".")
    if text.startswith("*."):
        text = text[2:].strip(".")
    if not text or len(text) > 253:
        return None
    for label in text.split("."):
        if not label or len(label) > 63 or not _LABEL_RE.fullmatch(label):
            return None
    return text


def load_wordlist(path: str | Path | None = None) -> list[str]:
    """Lädt eine Wordlist, entfernt Kommentare, Duplikate und Leerzeilen."""

    file_path = Path(path) if path else DEFAULT_WORDLIST
    if not file_path.is_file():
        raise FileNotFoundError(f"Wordlist nicht gefunden: {file_path}")
    entries: list[str] = []
    seen: set[str] = set()
    with file_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line in handle:
            entry = clean_wordlist_entry(line)
            if entry and entry not in seen:
                seen.add(entry)
                entries.append(entry)
    return entries


def load_auth_wordlist(path: str | Path, kind: str = "usernames") -> list[str]:
    """Lädt eine Benutzer- oder Passwortliste für die Auth-Prüfung."""

    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise FileNotFoundError(f"Wortliste nicht gefunden: {file_path}")
    if file_path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Die Datei ist größer als 64 MB.")
    text = file_path.read_text(encoding="utf-8", errors="replace")
    words: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        if token in seen:
            continue
        seen.add(token)
        words.append(token)
    if not words:
        raise ValueError(f"Die {kind}-Wortliste enthält keine verwendbaren Einträge.")
    return words


def parse_name_list(raw: str) -> list[str]:
    """Wandelt ein mehrzeiliges Textfeld in bereinigte Namen um."""

    result: list[str] = []
    for line in raw.replace(",", "\n").replace(";", "\n").splitlines():
        entry = clean_wordlist_entry(line)
        if entry:
            result.append(entry)
    return result


# ---------------------------------------------------------------------------
# Einstellungen
# ---------------------------------------------------------------------------


@dataclass
class Config:
    """Alle gespeicherten Einstellungen der Anwendung."""

    target: str = ""
    last_target: str = ""
    history: list[str] | None = None

    # --- Recon (CSRecon) ---------------------------------------------------
    resolver_preset: str = "System"
    custom_resolvers: str = "1.1.1.1, 1.0.0.1"
    timeout: float = 4.0
    retries: int = 1
    record_types: list[str] | None = None
    service_discovery: bool = True
    axfr: bool = False

    concurrency: int = 150
    rate_limit: int = 0
    wildcard_check: bool = True
    wildcard_filter: bool = True
    ct_logs: bool = True
    ct_timeout: float = 10.0
    recursion_depth: int = 0
    permutations: bool = False
    base_override: str = ""
    extra_names: str = ""
    dkim_selectors: str = "default, google, selector1, selector2, k1, mail, dkim, s1, s2, smtp"

    http_probe: bool = True
    http_timeout: float = 5.0
    http_schemes: list[str] | None = None
    http_extra_ports: str = ""
    http_verify_tls: bool = False
    http_follow_redirects: bool = True
    probe_concurrency: int = 40

    wordlist_mode: str = "default"
    wordlist_path: str = ""
    export_dir: str = str(Path.home())
    auto_export: bool = False
    clear_log_on_start: bool = True

    # --- Vulnerability-Scan (ARGUS) ---------------------------------------
    recon_enabled: bool = True
    vuln_enabled: bool = True
    scan_profile: str = "regular"
    modules: dict | None = None
    username_path: str = ""
    password_path: str = ""

    window_geometry: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.history, list):
            self.history = []
        else:
            self.history = [str(item) for item in self.history if isinstance(item, str)][:8]
        if self.record_types is None:
            self.record_types = list(DEFAULT_RECORD_TYPES)
        else:
            self.record_types = [item for item in self.record_types if item in RECORD_TYPES]
            if not self.record_types:
                self.record_types = list(DEFAULT_RECORD_TYPES)
        if self.http_schemes is None:
            self.http_schemes = ["https", "http"]
        else:
            self.http_schemes = [item for item in self.http_schemes if item in ("http", "https")]
            if not self.http_schemes:
                self.http_schemes = ["https", "http"]
        defaults = default_modules()
        if not isinstance(self.modules, dict):
            self.modules = defaults
        else:
            self.modules = {key: bool(self.modules.get(key, defaults[key])) for key in MODULE_ORDER}
        self.sanitize()

    # -- Validierung -------------------------------------------------------

    def sanitize(self) -> None:
        self.timeout = _clamp_float(self.timeout, 0.5, 60.0, 4.0)
        self.ct_timeout = _clamp_float(self.ct_timeout, 3.0, 120.0, 20.0)
        self.http_timeout = _clamp_float(self.http_timeout, 1.0, 60.0, 5.0)
        self.retries = int(_clamp_float(self.retries, 0, 5, 1))
        self.concurrency = int(_clamp_float(self.concurrency, 5, 1000, 150))
        self.rate_limit = int(_clamp_float(self.rate_limit, 0, 2000, 0))
        self.recursion_depth = int(_clamp_float(self.recursion_depth, 0, 2, 0))
        self.probe_concurrency = int(_clamp_float(self.probe_concurrency, 1, 300, 40))
        self.wordlist_mode = "custom" if self.wordlist_mode == "custom" else "default"
        if self.resolver_preset not in RESOLVER_PRESETS:
            self.resolver_preset = "System"
        if self.scan_profile not in SCAN_PROFILES:
            self.scan_profile = "regular"
        defaults = default_modules()
        if not isinstance(self.modules, dict):
            self.modules = defaults
        else:
            self.modules = {key: bool(self.modules.get(key, defaults[key])) for key in MODULE_ORDER}
        if not isinstance(self.history, list):
            self.history = []
        self.history = [str(item) for item in self.history][:8]

    def resolver_ips(self) -> list[str]:
        """Liefert die Nameserver für den Scan; leer bedeutet System-Resolver."""

        if self.resolver_preset == "System":
            return []
        if self.resolver_preset != "Benutzerdefiniert":
            return list(RESOLVER_PRESETS.get(self.resolver_preset, []))
        raw = re.split(r"[\s,;]+", self.custom_resolvers.strip())
        servers: list[str] = []
        for item in raw:
            if not item:
                continue
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError(f"Ungültiger Nameserver: {item}") from exc
            servers.append(item)
        if not servers:
            raise ValueError("Bitte mindestens einen Nameserver angeben.")
        return servers

    def http_ports(self) -> list[int]:
        ports: list[int] = []
        for token in re.split(r"[\s,;]+", self.http_extra_ports.strip()):
            if not token:
                continue
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"Ungültiger Port: {token}") from exc
            if not 1 <= port <= 65535:
                raise ValueError(f"Port außerhalb des Bereichs: {port}")
            if port not in ports:
                ports.append(port)
        return ports[:6]

    def dkim_selector_list(self) -> list[str]:
        selectors: list[str] = []
        for token in re.split(r"[\s,;]+", self.dkim_selectors.strip()):
            if not token:
                continue
            label = token.lower().strip(".")
            if label and label.replace("-", "").isalnum() and label not in selectors:
                selectors.append(label)
        return selectors[:30]

    def remember_target(self, target: str) -> None:
        value = target.strip()
        if not value:
            return
        self.last_target = value
        items = [item for item in (self.history or []) if item != value]
        items.insert(0, value)
        self.history = items[:8]

    # -- Persistenz --------------------------------------------------------

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        file_path = path or CONFIG_FILE
        migrated = False
        if path is None and not file_path.is_file():
            for legacy in LEGACY_CONFIG_FILES:
                if legacy.is_file():
                    file_path = legacy
                    migrated = True
                    break
        data: dict = {}
        try:
            with file_path.open("r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError):
            data = {}

        valid_names = {item.name for item in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in valid_names}
        try:
            config = cls(**kwargs)
        except (TypeError, ValueError):
            config = cls()
        if migrated:
            config.save()
        return config

    def save(self, path: Path | None = None) -> None:
        file_path = path or CONFIG_FILE
        try:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {item.name: getattr(self, item.name) for item in fields(self)}
            temp = file_path.with_suffix(".tmp")
            with temp.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False)
            temp.replace(file_path)
        except OSError:
            pass


def _clamp_float(value: object, low: float, high: float, fallback: float) -> float:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return fallback
    if number != number:  # NaN
        return fallback
    return max(low, min(high, number))


def data_dir() -> Path:
    """Ordner für automatische Exporte und Berichte."""

    path = CONFIG_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_default_auth_words(kind: str) -> list[str]:
    """Lädt die integrierten Top-100-Benutzer bzw. -Passwörter."""

    from .core.config import load_default_wordlist

    return load_default_wordlist(kind)
