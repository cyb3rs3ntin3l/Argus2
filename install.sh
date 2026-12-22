#!/usr/bin/env bash
# ARGUS 2.0 — Recon & Vulnerability Scanner by Cyber Sentinel's
# Fully automated installer: system packages, virtualenv, Python packages,
# verification and desktop menu entry. No apt upgrade is executed.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
cd "$SCRIPT_DIR"
APPDIR="$SCRIPT_DIR"

# --- Design -----------------------------------------------------------------
if [[ -t 1 ]]; then
    R=$'\033[0m'; B=$'\033[1m'; D=$'\033[2m'
    RED=$'\033[38;5;196m'; BRED=$'\033[38;5;203m'; WHITE=$'\033[97m'
    GRAY=$'\033[38;5;245m'; GREEN=$'\033[38;5;114m'; YELLOW=$'\033[38;5;221m'; CYAN=$'\033[38;5;117m'
else
    R=""; B=""; D=""; RED=""; BRED=""; WHITE=""; GRAY=""; GREEN=""; YELLOW=""; CYAN=""
fi

bar()  { printf '%s\n' "${GRAY}──────────────────────────────────────────────────────────────────────${R}"; }
step() { printf '\n%s %s%s%s %s\n' "${RED}▌${R}" "${B}${WHITE}" "$1" "${R}" "${B}$2${R}"; }
info() { printf '  %s·%s %s\n' "${GRAY}" "${R}" "$*"; }
ok()   { printf '  %s✔%s %s\n' "${GREEN}" "${R}" "$*"; }
warn() { printf '  %s▲%s %s\n' "${YELLOW}" "${R}" "$*"; }
fail() { printf '  %s✖%s %s\n' "${RED}" "${R}" "$*" >&2; }

banner() {
    printf '\n'
    printf '%s\n' "${RED}  █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗    ██████╗    ██████╗ ${R}"
    printf '%s\n' "${BRED} ██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝   ██╔═████╗  ██╔═████╗${R}"
    printf '%s\n' "${WHITE} ███████║██████╔╝██║  ███╗██║   ██║███████╗   ██║██╔██║  ██║██╔██║${R}"
    printf '%s\n' "${GRAY} ██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║   ████╔╝██║  ████╔╝██║${R}"
    printf '%s\n' "${GRAY} ██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║██╗╚██████╔╝██╗╚██████╔╝${R}"
    printf '%s\n' "${GRAY} ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝╚═╝ ╚═════╝ ╚═╝ ╚═════╝ ${R}"
    printf '\n'
    printf '  %s%sRECON · SUBDOMAINS · VULNERABILITY INTELLIGENCE%s\n' "${B}" "${WHITE}" "${R}"
    printf '  %sCyber Sentinel'"'"'s  //  Automatischer Installer%s\n' "${GRAY}" "${R}"
    bar
}

SPIN_LOG=""
run_spin() {
    local label="$1"; shift
    SPIN_LOG="$(mktemp -t argus2-install.XXXXXX)"
    "$@" >"$SPIN_LOG" 2>&1 &
    local pid=$!
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0 start
    start="$(date +%s)"
    if [[ -t 1 ]]; then
        while kill -0 "$pid" 2>/dev/null; do
            printf '\r  %s%s%s %s %s(%ss)%s ' "${RED}" "${frames[$((i % 10))]}" "${R}" "$label" "${D}" "$(( $(date +%s) - start ))" "${R}"
            i=$((i + 1))
            sleep 0.1
        done
        printf '\r\033[K'
    else
        printf '  … %s\n' "$label"
    fi
    local status=0
    wait "$pid" || status=$?
    return "$status"
}

show_log_tail() {
    if [[ -n "$SPIN_LOG" && -s "$SPIN_LOG" ]]; then
        printf '  %s\n' "${D}--- letzte Ausgabe ---${R}"
        tail -n 20 "$SPIN_LOG" | sed 's/^/    /' >&2
        printf '  %s\n' "${D}----------------------${R}"
    fi
}

SUDO=()
if [[ "${EUID}" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO=(sudo)
    fi
fi

apt_install() {
    DEBIAN_FRONTEND=noninteractive ${SUDO[@]+"${SUDO[@]}"} apt-get install -y --no-install-recommends "$@"
}

pkg_present() {
    local pkg="$1"
    if command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"
    else
        return 1
    fi
}

banner

# --- 01: System prüfen ------------------------------------------------------
step "01" "System & Python prüfen"
if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 wurde nicht gefunden. Bitte Python 3.10 oder neuer installieren."
    exit 1
fi
PY_VERSION="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    fail "Python ${PY_VERSION} ist zu alt. Benötigt wird Python 3.10 oder neuer."
    exit 1
fi
ok "Python ${PY_VERSION} erkannt"
if command -v apt-get >/dev/null 2>&1; then
    ok "Paketmanager: apt-get"
    HAVE_APT=1
else
    warn "apt-get nicht gefunden – Systempakete müssen manuell vorhanden sein."
    HAVE_APT=0
fi

# --- 02: Systempakete -------------------------------------------------------
step "02" "Systempakete (nmap · Qt-Bibliotheken · venv)"
if [[ "$HAVE_APT" -eq 1 ]]; then
    MISSING_PKGS=()
    if ! command -v nmap >/dev/null 2>&1; then MISSING_PKGS+=(nmap); fi
    for pkg in python3-venv libxcb-cursor0 libxkbcommon-x11-0; do
        if ! pkg_present "$pkg"; then MISSING_PKGS+=("$pkg"); fi
    done
    if ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1 && [[ " ${MISSING_PKGS[*]-} " != *" python3-venv "* ]]; then
        MISSING_PKGS+=(python3-venv)
    fi
    if [[ "${#MISSING_PKGS[@]}" -eq 0 ]]; then
        ok "Alle Systempakete sind vorhanden"
    else
        info "Fehlende Pakete: ${MISSING_PKGS[*]}"
        if [[ "${EUID}" -ne 0 && "${#SUDO[@]}" -eq 0 ]]; then
            fail "Für die Installation der Systempakete werden sudo-Rechte benötigt."
            exit 1
        fi
        if run_spin "apt-Paketindex aktualisieren" ${SUDO[@]+"${SUDO[@]}"} env DEBIAN_FRONTEND=noninteractive apt-get update -qq; then
            ok "Paketindex aktualisiert"
        else
            warn "apt-get update fehlgeschlagen – versuche Installation mit vorhandenem Index."
        fi
        if run_spin "Systempakete installieren (${MISSING_PKGS[*]})" apt_install "${MISSING_PKGS[@]}"; then
            ok "Systempakete installiert"
        else
            fail "Systempakete konnten nicht installiert werden."
            show_log_tail
            info "Bitte manuell installieren: sudo apt install ${MISSING_PKGS[*]}"
            exit 1
        fi
    fi
else
    if command -v nmap >/dev/null 2>&1; then
        ok "nmap vorhanden"
    else
        warn "nmap fehlt – Vulnerability-Scans benötigen nmap."
    fi
fi
if command -v nmap >/dev/null 2>&1; then
    info "$(nmap --version 2>/dev/null | head -n 1 || echo nmap)"
fi

# --- 03: Virtuelle Umgebung -------------------------------------------------
step "03" "Virtuelle Umgebung (.venv)"
if [[ ! -x ".venv/bin/python" ]]; then
    if ! run_spin "Erstelle .venv" python3 -m venv ".venv"; then
        fail "Virtuelle Umgebung konnte nicht erstellt werden."
        show_log_tail
        info "Unter Ubuntu hilft: sudo apt install python3-venv"
        exit 1
    fi
    ok "Virtuelle Umgebung erstellt: ${APPDIR}/.venv"
else
    ok "Vorhandene virtuelle Umgebung wird verwendet"
fi
if run_spin "Aktualisiere pip" ".venv/bin/python" -m pip install --upgrade pip; then
    ok "pip ist aktuell"
else
    warn "pip-Aktualisierung übersprungen"
fi

# --- 04: Python-Pakete ------------------------------------------------------
step "04" "Python-Pakete installieren"
if [[ ! -f "requirements.txt" ]]; then
    fail "requirements.txt wurde nicht im Projektordner gefunden."
    exit 1
fi
info "PySide6 · dnspython · aiohttp · requests · paramiko · fpdf2"
if ! run_spin "Installiere Python-Pakete" ".venv/bin/python" -m pip install --disable-pip-version-check --quiet -r requirements.txt; then
    fail "Python-Pakete konnten nicht installiert werden."
    show_log_tail
    exit 1
fi
ok "Python-Pakete installiert"

# --- 05: Verifikation -------------------------------------------------------
step "05" "Installation prüfen"
if ! run_spin "Prüfe Importe" ".venv/bin/python" - <<'PY'
import importlib
import sys

checks = (
    ("PySide6", "PySide6", "PySide6.QtWidgets"),
    ("dnspython", "dns", "dns.resolver"),
    ("aiohttp", "aiohttp", "aiohttp"),
    ("requests", "requests", "requests"),
    ("paramiko", "paramiko", "paramiko"),
    ("fpdf2", "fpdf", "fpdf"),
)
versions = []
missing = []
for label, module, sub in checks:
    try:
        mod = importlib.import_module(sub)
        versions.append(f"{label} {getattr(mod, '__version__', '')}".strip())
    except Exception as exc:  # noqa: BLE001
        missing.append(f"{label} ({exc})")
if missing:
    print("Fehlende Pakete: " + ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
print(" · ".join(versions))
PY
then
    fail "Mindestens ein Python-Paket fehlt."
    show_log_tail
    exit 1
fi
ok "Alle Python-Pakete sind importierbar"
if ! run_spin "Prüfe Quellcode (compileall)" ".venv/bin/python" -m compileall -q "argus2" "argus2.py"; then
    fail "Quellcode enthält Syntaxfehler."
    show_log_tail
    exit 1
fi
ok "Quellcode kompiliert fehlerfrei"
chmod +x run.sh install.sh argus2.py 2>/dev/null || true

# --- 06: Desktop-Eintrag ----------------------------------------------------
step "06" "Anwendungsmenü & Starter"
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DESKTOP_DIR"
DESKTOP_FILE="$DESKTOP_DIR/argus2.desktop"
cat > "$DESKTOP_FILE" <<DESKTOP
[Desktop Entry]
Type=Application
Version=1.0
Name=ARGUS 2.0
GenericName=Recon & Vulnerability Scanner
Comment=DNS-/Subdomain-Recon und Vulnerability-Scanner von Cyber Sentinel's
Exec="$APPDIR/run.sh"
Icon=$APPDIR/assets/cs-icon.png
Terminal=false
Categories=Network;Security;
Keywords=dns;subdomain;recon;nmap;vulnerability;scanner;security;cybersentinel;argus;
StartupNotify=true
DESKTOP
chmod +x "$DESKTOP_FILE"
ok "Menüeintrag erstellt: ARGUS 2.0"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi

# --- Abschluss --------------------------------------------------------------
printf '\n'
bar
printf '  %s%s✔ INSTALLATION ABGESCHLOSSEN%s\n' "${B}" "${GREEN}" "${R}"
bar
printf '\n'
printf '  %sStart ohne Root (DNS- & Subdomain-Recon):%s\n' "${GRAY}" "${R}"
printf '    %s./run.sh%s\n\n' "${B}${WHITE}" "${R}"
printf '  %sStart mit Root (inkl. Vulnerability-Scan):%s\n' "${GRAY}" "${R}"
printf '    %ssudo ./run.sh%s\n\n' "${B}${WHITE}" "${R}"
printf '  %sCLI-Beispiele:%s\n' "${GRAY}" "${R}"
printf '    ./run.sh --cli example.com --json bericht.json\n'
printf '    sudo ./run.sh --cli 192.168.1.10 --no-recon --vuln --profile regular --txt bericht.txt\n\n'
printf '  %sHinweis: Scanne nur Systeme, für die eine ausdrückliche Erlaubnis vorliegt.%s\n' "${YELLOW}" "${R}"
printf '\n'
