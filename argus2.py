#!/usr/bin/env python3
"""ARGUS 2.0 - Recon & Vulnerability Scanner by Cyber Sentinel's.

Launcher: startet die Anwendung mit der virtuellen Umgebung des Projekts,
falls vorhanden, sonst mit dem aktuellen Python-Interpreter.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_PYTHON = ROOT / ".venv" / "bin" / "python"


def _reexec_with_venv() -> None:
    if os.environ.get("ARGUS2_NO_REEXEC") == "1":
        return
    if VENV_PYTHON.is_file() and Path(sys.executable).resolve() != VENV_PYTHON.resolve():
        env = dict(os.environ)
        env["ARGUS2_NO_REEXEC"] = "1"
        os.execve(str(VENV_PYTHON), [str(VENV_PYTHON), *sys.argv], env)


def _dependency_error(exc: ImportError) -> int:
    missing = getattr(exc, "name", None) or str(exc)
    sys.stderr.write(
        "\n[ARGUS 2.0] Abhängigkeit fehlt: %s\n"
        "Bitte zuerst das Installationsskript ausführen:\n"
        "    ./install.sh\n\n" % missing
    )
    return 1


def main() -> int:
    _reexec_with_venv()
    try:
        from argus2.cli import main as cli_main
    except ImportError as exc:
        return _dependency_error(exc)
    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
