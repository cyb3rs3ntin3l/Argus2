"""Kommandozeile für headless Recon- und Vulnerability-Scans und GUI-Start."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import APP_NAME, APP_VENDOR, __version__
from .config import (
    DEFAULT_WORDLIST,
    RESOLVER_PRESETS,
    Config,
    clean_base_override,
    derive_base_domain,
    load_auth_wordlist,
    load_default_auth_words,
    load_wordlist,
    parse_name_list,
    parse_target,
)
from .core.config import MODULE_ORDER, PROFILE_ORDER, SCAN_PROFILES, default_modules
from .core.errors import ScanCancelled, ScanError, TargetError
from .core.exporters import ExportError, export_pdf, export_txt
from .core.models import ScanRequest
from .core.orchestrator import ScanOrchestrator
from .core.target import normalize_target
from .recon.engine import ScanControl, ScanEngine, ScanSettings


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus2",
        description=(
            f"{APP_NAME} – DNS-/Subdomain-Recon und Vulnerability-Scan von {APP_VENDOR} für Ubuntu."
        ),
    )
    parser.add_argument("target", nargs="?", help="URL, Domain oder IP, z. B. https://example.com")
    parser.add_argument("--gui", action="store_true", help="Oberfläche starten (Standard ohne --cli).")
    parser.add_argument("--cli", action="store_true", help="Scan ohne Oberfläche ausführen.")

    # Recon-Optionen (CSRecon)
    parser.add_argument("--no-recon", action="store_true", help="DNS-/Subdomain-Recon überspringen (mit --vuln).")
    parser.add_argument("--wordlist", "-w", metavar="DATEI", help="Eigene Subdomain-Wordlist (TXT).")
    parser.add_argument("--json", metavar="DATEI", help="Vollständiges Ergebnis als JSON speichern.")
    parser.add_argument("--csv", metavar="DATEI", help="Subdomains als CSV speichern.")
    parser.add_argument("--concurrency", type=int, metavar="N", help="Parallele DNS-Abfragen.")
    parser.add_argument("--timeout", type=float, metavar="SEK", help="Timeout pro DNS-Abfrage.")
    parser.add_argument("--base", metavar="DOMAIN", help="Basis-Domain überschreiben.")
    parser.add_argument(
        "--resolver",
        choices=list(RESOLVER_PRESETS.keys()) + ["custom"],
        help="DNS-Resolver wählen.",
    )
    parser.add_argument(
        "--nameserver",
        action="append",
        metavar="IP",
        help="Eigener Nameserver; mehrfach angebbar.",
    )
    parser.add_argument("--no-http", action="store_true", help="Keine HTTP-Prüfung.")
    parser.add_argument("--no-ct", action="store_true", help="Keine CT-Log-Abfrage.")
    parser.add_argument("--no-service", action="store_true", help="Keine DMARC/DKIM/SRV-Abfrage.")

    # Vulnerability-Optionen (ARGUS)
    parser.add_argument("--vuln", action="store_true", help="Vulnerability-Scan (Nmap + Module) ausführen; benötigt Root.")
    parser.add_argument(
        "--profile",
        choices=PROFILE_ORDER,
        help="Nmap-Scan-Profil (fast, regular, intensive, max).",
    )
    parser.add_argument(
        "--modules",
        metavar="LISTE",
        help=f"Kommagetrennte Prüfmodule ({', '.join(MODULE_ORDER)}) oder 'none'.",
    )
    parser.add_argument("--username-wordlist", metavar="DATEI", help="Eigene Benutzer-Wortliste für Auth-Prüfungen.")
    parser.add_argument("--password-wordlist", metavar="DATEI", help="Eigene Passwort-Wortliste für Auth-Prüfungen.")
    parser.add_argument("--txt", metavar="DATEI", help="Schwachstellen-Bericht als TXT speichern.")
    parser.add_argument("--pdf", metavar="DATEI", help="Schwachstellen-Bericht als PDF speichern.")

    parser.add_argument("--quiet", "-q", action="store_true", help="Weniger Ausgabe.")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__} · {APP_VENDOR}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cli and not args.target:
        parser.error("--cli benötigt ein Ziel, z. B. argus2 --cli example.com")
    if not args.cli:
        from .app import run_gui

        return run_gui([sys.argv[0]], target=args.target)

    if args.no_recon and not args.vuln:
        parser.error("--no-recon benötigt --vuln, damit mindestens ein Scan-Bereich aktiv ist.")
    return _run_cli(args)


def _parse_modules(raw: str | None, cfg: Config) -> dict[str, bool]:
    if not raw:
        defaults = default_modules()
        configured = cfg.modules or {}
        return {key: bool(configured.get(key, defaults[key])) for key in MODULE_ORDER}
    text = raw.strip().lower()
    if text in ("none", "keine", ""):
        return {key: False for key in MODULE_ORDER}
    selected = {part.strip() for part in text.replace(";", ",").split(",") if part.strip()}
    unknown = sorted(selected - set(MODULE_ORDER))
    if unknown:
        raise ValueError(f"Unbekannte Module: {', '.join(unknown)} (erlaubt: {', '.join(MODULE_ORDER)})")
    return {key: key in selected for key in MODULE_ORDER}


def _run_cli(args: argparse.Namespace) -> int:
    cfg = Config.load()
    verbose = not args.quiet
    do_recon = not args.no_recon
    do_vuln = bool(args.vuln)

    if do_vuln and os.geteuid() != 0:
        print(
            "Fehler: Der Vulnerability-Scan benötigt Root-Rechte (Nmap SYN/UDP, geschützte Rohsockets).\n"
            "Bitte mit sudo starten, z. B.: sudo ./run.sh --cli example.com --vuln",
            file=sys.stderr,
        )
        return 2

    # --- Ziel prüfen -------------------------------------------------------
    info = None
    base = ""
    if do_recon:
        try:
            info = parse_target(args.target)
        except ValueError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2
    vuln_target = None
    if do_vuln:
        try:
            vuln_target = normalize_target(args.target)
        except TargetError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2

    # --- Konfiguration überschreiben --------------------------------------
    if args.resolver:
        cfg.resolver_preset = "Benutzerdefiniert" if args.resolver == "custom" else args.resolver
    if args.nameserver:
        cfg.resolver_preset = "Benutzerdefiniert"
        cfg.custom_resolvers = ", ".join(args.nameserver)
    if args.concurrency:
        cfg.concurrency = args.concurrency
    if args.timeout:
        cfg.timeout = args.timeout
    if args.profile:
        cfg.scan_profile = args.profile
    cfg.sanitize()

    # --- Recon-Settings ----------------------------------------------------
    settings: ScanSettings | None = None
    if do_recon and info is not None:
        try:
            nameservers = cfg.resolver_ips()
            http_ports = cfg.http_ports()
        except ValueError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2
        base = derive_base_domain(info.host)
        override = args.base or cfg.base_override
        if override:
            try:
                base = clean_base_override(override)
            except ValueError as exc:
                print(f"Fehler: {exc}", file=sys.stderr)
                return 2
        try:
            wordlist = load_wordlist(args.wordlist or DEFAULT_WORDLIST)
        except (OSError, ValueError) as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2
        if not wordlist:
            print("Fehler: Die Wordlist enthält keine gültigen Namen.", file=sys.stderr)
            return 2
        settings = ScanSettings(
            host=info.host,
            base=base,
            record_types=cfg.record_types or [],
            wordlist=wordlist,
            nameservers=nameservers,
            custom_names=parse_name_list(cfg.extra_names),
            timeout=cfg.timeout,
            retries=cfg.retries,
            concurrency=cfg.concurrency,
            rate_limit=cfg.rate_limit,
            service_discovery=cfg.service_discovery and not args.no_service,
            dkim_selectors=cfg.dkim_selector_list(),
            axfr=cfg.axfr,
            wildcard_check=cfg.wildcard_check,
            wildcard_filter=cfg.wildcard_filter,
            ct_logs=cfg.ct_logs and not args.no_ct,
            ct_timeout=cfg.ct_timeout,
            recursion_depth=cfg.recursion_depth,
            permutations=cfg.permutations,
            http_probe=cfg.http_probe and not args.no_http,
            http_schemes=cfg.http_schemes or ["https", "http"],
            http_ports=http_ports,
            http_timeout=cfg.http_timeout,
            http_verify=cfg.http_verify_tls,
            follow_redirects=cfg.http_follow_redirects,
            probe_concurrency=cfg.probe_concurrency,
        )

    # --- Vulnerability-Request --------------------------------------------
    request: ScanRequest | None = None
    if do_vuln and vuln_target is not None:
        try:
            modules = _parse_modules(args.modules, cfg)
        except ValueError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2

        def load_words(kind: str, path: str | None, configured: str) -> tuple[list[str], str]:
            chosen = path or configured
            if chosen:
                try:
                    words = load_auth_wordlist(chosen, kind)
                except (OSError, ValueError) as exc:
                    raise ValueError(str(exc)) from exc
                return words, f"Eigene Liste ({Path(chosen).name})"
            return load_default_auth_words(kind), "Standard (Top 100)"

        try:
            usernames, username_source = load_words("usernames", args.username_wordlist, cfg.username_path)
            passwords, password_source = load_words("passwords", args.password_wordlist, cfg.password_path)
        except ValueError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2
        if not usernames or not passwords:
            print("Fehler: Benutzer- und Passwortliste dürfen nicht leer sein.", file=sys.stderr)
            return 2
        request = ScanRequest(
            target=vuln_target,
            profile_key=cfg.scan_profile,
            modules=modules,
            usernames=usernames,
            passwords=passwords,
            username_source=username_source,
            password_source=password_source,
        )

    # --- Recon ausführen ---------------------------------------------------
    recon_result = None
    if settings is not None:
        def emit(kind: str, payload: object) -> None:
            if not verbose:
                return
            if kind == "log":
                data = payload if isinstance(payload, dict) else {}
                level = str(data.get("level", "info")).upper()
                print(f"[{level:<7}] {data.get('message', '')}", file=sys.stderr)
            elif kind == "record":
                data = payload if isinstance(payload, dict) else {}
                print(
                    f"[REC] {data.get('type', ''):<6} {data.get('name', ''):<40} {data.get('value', '')}",
                    file=sys.stderr,
                )
            elif kind == "subdomain":
                data = payload if isinstance(payload, dict) else {}
                ips = ", ".join((data.get("ipv4") or []) + (data.get("ipv6") or [])) or "—"
                print(f"[SUB] {data.get('host', ''):<48} {ips}", file=sys.stderr)

        print(f"{APP_NAME} {__version__} · {APP_VENDOR}", file=sys.stderr)
        print(
            f"Recon-Ziel: {info.host if info else ''} · Basis: {base} · {len(settings.wordlist)} Namen",
            file=sys.stderr,
        )
        control = ScanControl()
        engine = ScanEngine(settings, control, emit)
        try:
            recon_result = asyncio.run(engine.run())
        except KeyboardInterrupt:
            control.stop()
            print("\nAbgebrochen.", file=sys.stderr)
            return 130

    # --- Vulnerability-Scan ausführen --------------------------------------
    vuln_result = None
    if request is not None:
        print(
            f"Vulnerability-Ziel: {request.target.host} · Profil: {SCAN_PROFILES[request.profile_key]['label']} · "
            f"Module: {', '.join(k for k, v in request.modules.items() if v) or 'keine'}",
            file=sys.stderr,
        )

        def vlog(message: str, level: str = "info") -> None:
            if verbose:
                print(f"[{str(level).upper():<7}] {message}", file=sys.stderr)

        orchestrator = ScanOrchestrator(request, log_cb=vlog, require_root=True)
        try:
            vuln_result = orchestrator.run()
        except ScanCancelled:
            print("Vulnerability-Scan abgebrochen.", file=sys.stderr)
        except ScanError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 1

    # --- Exporte -----------------------------------------------------------
    if args.json:
        path = Path(args.json).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "tool": APP_NAME,
            "vendor": APP_VENDOR,
            "version": __version__,
            "target": (info.host if info else (vuln_target.host if vuln_target else args.target)),
            "base": base,
        }
        if recon_result is not None:
            recon_payload = recon_result.to_dict()
            payload.update(
                {
                    "summary": recon_result.summary(),
                    "subdomains": recon_result.subdomains,
                    "records": recon_result.records,
                    "recon": recon_payload,
                }
            )
        if vuln_result is not None:
            payload.update(
                {
                    "vulnerability_summary": vuln_result.stats(),
                    "findings": [f.to_dict() for f in vuln_result.findings],
                    "services": [s.to_dict() for s in vuln_result.services],
                    "vulnerability": vuln_result.to_dict(),
                }
            )
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        print(f"JSON gespeichert: {path}", file=sys.stderr)

    if args.csv:
        if recon_result is None:
            print("Hinweis: --csv wird ohne Recon-Scan übersprungen.", file=sys.stderr)
        else:
            path = Path(args.csv).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow([
                    "host", "ipv4", "ipv6", "cname", "http_status", "http_url",
                    "http_server", "http_title", "source", "wildcard", "ttl",
                ])
                for row in recon_result.subdomains:
                    http = row.get("http") or {}
                    writer.writerow([
                        row.get("host", ""),
                        "; ".join(row.get("ipv4") or []),
                        "; ".join(row.get("ipv6") or []),
                        "; ".join(row.get("cname") or []),
                        http.get("status", ""),
                        http.get("url", ""),
                        http.get("server", ""),
                        http.get("title", ""),
                        row.get("source", ""),
                        "ja" if row.get("wildcard") else "nein",
                        row.get("ttl", ""),
                    ])
            print(f"CSV gespeichert: {path}", file=sys.stderr)

    if args.txt:
        if vuln_result is None:
            print("Hinweis: --txt benötigt --vuln und wird übersprungen.", file=sys.stderr)
        else:
            path = Path(args.txt).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                export_txt(vuln_result, path)
                print(f"TXT-Bericht gespeichert: {path}", file=sys.stderr)
            except ExportError as exc:
                print(f"Fehler beim TXT-Export: {exc}", file=sys.stderr)

    if args.pdf:
        if vuln_result is None:
            print("Hinweis: --pdf benötigt --vuln und wird übersprungen.", file=sys.stderr)
        else:
            path = Path(args.pdf).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                export_pdf(vuln_result, path)
                print(f"PDF-Bericht gespeichert: {path}", file=sys.stderr)
            except ExportError as exc:
                print(f"Fehler beim PDF-Export: {exc}", file=sys.stderr)

    # --- Ausgabe -----------------------------------------------------------
    if recon_result is not None:
        summary = recon_result.summary()
        print()
        print("== Recon ==")
        print(f"Subdomains : {summary['subdomains']}")
        print(f"Web live   : {summary['live']}")
        print(f"Records    : {summary['records']}")
        print(f"Gefiltert  : {summary['filtered']}")
        print(f"Fehler     : {summary['errors']}")
        print(f"Dauer      : {summary['duration']:.1f}s")
        if summary["wildcard"].get("found"):
            print(
                f"Wildcard   : *.{base} → "
                f"{', '.join(summary['wildcard'].get('addresses', []))}"
            )
        print()
        print("Subdomains:")
        for row in sorted(recon_result.subdomains, key=lambda item: item.get("host", "")):
            http = row.get("http") or {}
            status = f"HTTP {http['status']}" if http.get("status") else "DNS"
            ips = ", ".join((row.get("ipv4") or []) + (row.get("ipv6") or [])) or "—"
            print(f"  {row.get('host', ''):<48} {status:<9} {ips}")
        if recon_result.records:
            print("\nDNS-Records:")
            order = {
                name: index
                for index, name in enumerate(
                    ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV", "PTR", "DS", "DNSKEY"]
                )
            }
            for row in sorted(
                recon_result.records,
                key=lambda item: (
                    order.get(item.get("type", ""), 99),
                    item.get("name", ""),
                    item.get("value", ""),
                ),
            ):
                print(f"  {row.get('type', ''):<6} {row.get('name', ''):<40} {row.get('value', '')}")

    if vuln_result is not None:
        stats = vuln_result.stats()
        print()
        print("== Vulnerability-Scan ==")
        print(f"Dienste    : {stats['total_services']}")
        print(f"Funde      : {stats['total_findings']}")
        print(
            f"Schwere    : {stats['critical']} kritisch · {stats['high']} hoch · "
            f"{stats['medium']} mittel · {stats['low']} niedrig · {stats['info']} info"
        )
        print(f"Max. Score : {stats['max_score']:.1f}")
        print(f"Dauer      : {vuln_result.duration_seconds:.1f}s")
        print()
        print("Dienste:")
        for service in vuln_result.services:
            print(
                f"  {service.key.upper():<9} {service.name or 'unbekannt':<14} "
                f"{service.product or '–'} {service.version or ''}".rstrip()
            )
        if vuln_result.findings:
            print("\nFunde:")
            for finding in vuln_result.findings:
                ident = finding.identifier or finding.category
                print(
                    f"  {finding.score_text:>4} {finding.severity_label:<8} "
                    f"{finding.source_label:<10} {ident:<16} {finding.title}"
                )
    return 0
