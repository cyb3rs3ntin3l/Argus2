#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -x ".venv/bin/python" ]]; then
    echo "ARGUS 2.0 ist noch nicht eingerichtet."
    echo "Bitte zuerst ausführen: ./install.sh"
    exit 1
fi

if [[ "${EUID}" -ne 0 && "${1:-}" != "--cli" && "${1:-}" != "--help" && "${1:-}" != "-h" && "${1:-}" != "--version" ]]; then
    echo "Hinweis: DNS-Recon läuft ohne Root. Für Vulnerability-Scans mit sudo starten: sudo ./run.sh" >&2
fi

exec ".venv/bin/python" -m argus2 "$@"
