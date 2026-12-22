"""Central configuration for ARGUS.

Scan profiles are plain data, so the GUI, the routing logic and the Nmap
runner always use the same definitions.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

APP_NAME = "ARGUS 2.0"
APP_VENDOR = "Cyber Sentinel's"
APP_VERSION = "2.0.0"
APP_TAGLINE = "VULNERABILITY INTELLIGENCE"

USER_AGENT = "ARGUS-2.0-Vulnerability-Scanner/2.0 (Cyber Sentinels; authorized security testing)"

DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_USERNAMES_FILE = DATA_DIR / "top100_usernames.txt"
DEFAULT_PASSWORDS_FILE = DATA_DIR / "top100_passwords.txt"

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CACHE_TTL_HOURS = 24.0
NVD_TIMEOUT_SECONDS = 30.0
NVD_PAGE_SIZE = 2000
NVD_MAX_PAGES = 25
NVD_API_KEY_ENV = "NVD_API_KEY"

GITHUB_API_URL = "https://api.github.com/advisories"
GITHUB_API_VERSION = "2022-11-28"
GITHUB_TOKEN_ENV = "GITHUB_TOKEN"
GITHUB_TIMEOUT_SECONDS = 20.0
GITHUB_MAX_REQUESTS_PER_SCAN = 250

EXPLOITDB_CACHE_TTL_HOURS = 24.0
EXPLOITDB_DOWNLOAD_TIMEOUT = 45.0
EXPLOITDB_URLS: List[str] = [
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv",
]

AUTH_WORKERS = 10
AUTH_TIMEOUT_SECONDS = 5.0
HTTP_TIMEOUT_SECONDS = 6.0

# --- Scan profiles ---------------------------------------------------------
# "args" is the exact Nmap argument list from the specification.
# NmapScanner adds operational options (--stats-every, -oX -, optional
# --host-timeout for UDP scans) at runtime.
SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "fast": {
        "label": "Fast Scan",
        "short": "Top-100-Ports",
        "description": "Schneller Überblick",
        "args": ["-sV", "--version-intensity", "2", "-F", "-Pn"],
        "host_timeout": None,
        "process_timeout": 300,
        "udp": False,
    },
    "regular": {
        "label": "Regular Scan",
        "short": "Top-1000-Ports",
        "description": "Standard mit Versionen",
        "args": ["-sV", "--version-intensity", "5", "-Pn"],
        "host_timeout": None,
        "process_timeout": 900,
        "udp": False,
    },
    "intensive": {
        "label": "Intensiv Scan",
        "short": "Alle 65.535 TCP-Ports",
        "description": "Vollständiger TCP-Scan",
        "args": ["-sV", "--version-intensity", "9", "-Pn", "-p-"],
        "host_timeout": None,
        "process_timeout": 1800,
        "udp": False,
    },
    "max": {
        "label": "Max Scan",
        "short": "TCP + UDP, SYN-Stealth",
        "description": "Alle TCP-Ports + Top-100-UDP",
        "args": [
            "-sS",
            "-sU",
            "-p",
            "T:1-65535,U:1-100",
            "-sV",
            "--version-intensity",
            "7",
            "-Pn",
        ],
        # Mandatory timeout so unanswered UDP probes cannot stall the scan.
        "host_timeout": "300s",
        "process_timeout": 900,
        "udp": True,
    },
}

PROFILE_ORDER: List[str] = ["fast", "regular", "intensive", "max"]

# --- Modules ---------------------------------------------------------------
MODULES: Dict[str, Dict[str, Any]] = {
    "nvd": {
        "label": "NVD-Schwachstellen",
        "short": "NVD",
        "description": "CPE → CVE · 24h-Cache",
        "default": True,
    },
    "github": {
        "label": "GitHub Advisory",
        "short": "GitHub Advisory",
        "description": "Open-Source-CVEs",
        "default": True,
    },
    "exploitdb": {
        "label": "Exploit-DB",
        "short": "Exploit-DB",
        "description": "Öffentliche Exploits",
        "default": True,
    },
    "heuristics": {
        "label": "Heuristik & Auth",
        "short": "Heuristik & Auth",
        "description": "Header · Banner · Logins",
        "default": True,
    },
}
MODULE_ORDER: List[str] = ["nvd", "github", "exploitdb", "heuristics"]


def default_modules() -> Dict[str, bool]:
    return {key: bool(MODULES[key]["default"]) for key in MODULE_ORDER}


# --- GitHub package hints --------------------------------------------------
# GitHub Advisory Database covers open-source package ecosystems. Many
# network services are not published there; those are still covered through
# CVE-linked advisories (NVD CVE -> GitHub Advisory query by cve_id).
# Entries below map products that Nmap can identify to verified packages.
# Format: (regex on product/name, ecosystem, package name)
GITHUB_PACKAGE_HINTS: List[Tuple[str, str, str]] = [
    (r"apache\s+tomcat|\btomcat\b", "maven", "org.apache.tomcat:tomcat-catalina"),
    (r"\bjenkins\b", "maven", "org.jenkins-ci.main:jenkins-core"),
    (r"spring\s+boot", "maven", "org.springframework.boot:spring-boot"),
    (r"spring\s+framework|spring-core", "maven", "org.springframework:spring-core"),
    (r"struts", "maven", "org.apache.struts:struts2-core"),
    (r"log4j", "maven", "org.apache.logging.log4j:log4j-core"),
    (r"django", "pip", "Django"),
    (r"flask", "pip", "Flask"),
    (r"ruby\s+on\s+rails|\brails\b", "rubygems", "actionpack"),
    (r"\brack\b", "rubygems", "rack"),
    (r"\bexpress\b", "npm", "express"),
    (r"next\.?js", "npm", "next"),
    (r"grafana", "go", "github.com/grafana/grafana"),
    (r"drupal", "composer", "drupal/core"),
    (r"phpmyadmin", "composer", "phpmyadmin/phpmyadmin"),
]

# --- Nmap CPE fallback hints ------------------------------------------------
# Used only when Nmap reports a known product/version but no CPE.
# Format: (regex on product/name, CPE part, vendor, product)
CPE_HINTS: List[Tuple[str, str, str, str]] = [
    (r"apache\s+httpd|apache\s+http\s+server|\bhttpd\b", "a", "apache", "http_server"),
    (r"\bnginx\b", "a", "f5", "nginx"),
    (r"openssh|\bsshd\b", "a", "openbsd", "openssh"),
    (r"\bproftpd\b", "a", "proftpd", "proftpd"),
    (r"\bpure-ftpd\b|\bpureftpd\b", "a", "pureftpd", "pure-ftpd"),
    (r"mariadb", "a", "mariadb", "mariadb"),
    (r"\bmysql\b", "a", "oracle", "mysql"),
    (r"postgresql|\bpostgres\b", "a", "postgresql", "postgresql"),
    (r"\bsamba\b|\bsmbd\b", "a", "samba", "samba"),
    (r"microsoft\s+iis|internet\s+information\s+services", "a", "microsoft", "internet_information_services"),
    (r"apache\s+tomcat|\btomcat\b", "a", "apache", "tomcat"),
    (r"\blighttpd\b", "a", "lighttpd", "lighttpd"),
    (r"\bopenssl\b", "a", "openssl", "openssl"),
    (r"\bsquid\b", "a", "squid-cache", "squid"),
    (r"\bdovecot\b", "a", "dovecot", "dovecot"),
    (r"\bpostfix\b", "a", "postfix", "postfix"),
    (r"\bexim\b", "a", "exim", "exim"),
    (r"isc\s+bind|\bbind\s*9\b", "a", "isc", "bind"),
    (r"\bdropbear\b", "a", "dropbear_ssh_project", "dropbear_ssh"),
    (r"\bjenkins\b", "a", "jenkins", "jenkins"),
    (r"\bgrafana\b", "a", "grafana", "grafana"),
    (r"\belasticsearch\b", "a", "elastic", "elasticsearch"),
    (r"\bredis\b", "a", "redis", "redis"),
    (r"\bmongodb\b", "a", "mongodb", "mongodb"),
    (r"\bphpmyadmin\b", "a", "phpmyadmin", "phpmyadmin"),
    (r"\bdrupal\b", "a", "drupal", "drupal"),
    (r"\bwordpress\b", "a", "wordpress", "wordpress"),
]

# Common web ports that are probed when Nmap did not identify a service name.
WEB_PORTS = {
    80, 443, 3000, 5000, 8000, 8001, 8008, 8080, 8081, 8088, 8443,
    8888, 9000, 9090, 9443,
}
TLS_PORTS = {443, 8443, 9443, 4443, 6443, 10443}


def cache_dir() -> Path:
    """Return the cache directory (override with ARGUS_CACHE_DIR)."""
    env = os.environ.get("ARGUS_CACHE_DIR", "").strip()
    base = Path(env).expanduser() if env else Path.home() / ".cache" / "argus"
    return base


def nvd_cache_path() -> Path:
    return cache_dir() / "nvd_cache.json"


def exploitdb_cache_path() -> Path:
    return cache_dir() / "exploitdb.csv"


def profile_command_preview(profile_key: str, target: str = "{target}") -> str:
    """Return the Nmap command for display (without operational options)."""
    profile = SCAN_PROFILES[profile_key]
    return "nmap " + " ".join([*profile["args"], target])


def load_default_wordlist(kind: str) -> List[str]:
    """Load the built-in top-100 usernames or passwords."""
    path = DEFAULT_USERNAMES_FILE if kind == "usernames" else DEFAULT_PASSWORDS_FILE
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
