"""Report exporters: plain text and PDF (fpdf2)."""
from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .config import APP_NAME, APP_TAGLINE, APP_VENDOR, APP_VERSION, MODULES, SCAN_PROFILES
from .models import Finding, ScanResult, Service, SEVERITY_LABELS, severity_for_score


class ExportError(Exception):
    """Report export failed."""


DETAIL_LABELS: Dict[str, str] = {
    "published": "Veröffentlicht",
    "last_modified": "Letzte Änderung",
    "vuln_status": "NVD-Status",
    "source_identifier": "NVD-Quelle",
    "nvd_severity": "NVD-Schweregrad",
    "cwe": "CWE",
    "affected_criteria": "NVD-CPE-Kriterien",
    "query_cpe": "Abfrage-CPE",
    "ghsa_id": "GHSA-ID",
    "cve_id": "CVE",
    "github_severity": "GitHub-Schweregrad",
    "match_type": "Zuordnung",
    "ecosystem": "Ökosystem",
    "package": "Paket",
    "version": "Version",
    "affected_packages": "Betroffene Pakete",
    "vulnerable_version_ranges": "Betroffene Versionen",
    "first_patched_versions": "Behobene Versionen",
    "published_at": "Veröffentlicht",
    "updated_at": "Aktualisiert",
    "advisory_url": "Advisory-URL",
    "edb_id": "Exploit-DB-ID",
    "platform": "Plattform",
    "type": "Typ",
    "date_published": "Veröffentlicht",
    "author": "Autor",
    "verified": "Verifiziert",
    "codes": "Codes",
    "cves": "CVEs",
    "path": "Pfad",
    "url": "URL",
    "version_matched": "Version bestätigt",
    "matched_version": "Erkannte Version",
    "linked_cves": "Verknüpfte CVEs",
    "missing_headers": "Fehlende Header",
    "headers": "Header",
    "cookies": "Cookies",
    "banner": "Banner",
    "nmap_product": "Nmap-Produkt",
    "nmap_version": "Nmap-Version",
    "version_detected": "Version erkannt",
    "username": "Benutzername",
    "password": "Passwort",
    "handler": "Handler",
    "protocol": "Protokoll",
    "endpoint": "Endpunkt",
    "attempts": "Versuche",
    "username_source": "Benutzer-Wortliste",
    "password_source": "Passwort-Wortliste",
    "username_count": "Benutzeranzahl",
    "password_count": "Passwortanzahl",
    "response": "Antwort",
    "indicator": "Indikator",
    "tls_version": "TLS-Version",
    "cipher": "Cipher",
    "subject": "Zertifikat-Subjekt",
    "issuer": "Aussteller",
    "not_before": "Gültig ab",
    "not_after": "Gültig bis",
    "scheme": "Schema",
    "status": "HTTP-Status",
    "service": "Dienst",
    "score_type": "Bewertungsart",
}
_INTERNAL_DETAIL_KEYS = {"has_cvss", "score_type", "query_cpe"}


def severity_color(severity: str) -> Tuple[int, int, int]:
    return {
        "critical": (225, 29, 46),
        "high": (255, 90, 54),
        "medium": (240, 160, 32),
        "low": (142, 152, 168),
        "info": (93, 102, 115),
    }.get(severity, (93, 102, 115))


def _format_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Ja" if value else "Nein"
    if isinstance(value, (list, tuple)):
        return "; ".join(_format_value(v) for v in value if _format_value(v) != "")
    if isinstance(value, dict):
        return "; ".join(f"{k}={_format_value(v)}" for k, v in value.items())
    return str(value)


def detail_lines(finding: Finding) -> List[Tuple[str, str]]:
    lines: List[Tuple[str, str]] = []
    for key, value in (finding.details or {}).items():
        if key in _INTERNAL_DETAIL_KEYS:
            continue
        formatted = _format_value(value)
        if not formatted:
            continue
        lines.append((DETAIL_LABELS.get(key, key), formatted))
    return lines


def _module_labels(result: ScanResult) -> str:
    if not result.modules_enabled:
        return "keine"
    return ", ".join(MODULES.get(key, {}).get("label", key) for key in result.modules_enabled)


def _source_summary(result: ScanResult) -> str:
    sources = result.stats().get("sources", {})
    if not sources:
        return "–"
    return " · ".join(f"{name}: {count}" for name, count in sorted(sources.items()))


def _wrap_line(text: str, indent: str = "      ", width: int = 112) -> List[str]:
    text = " ".join(str(text).split())
    if not text:
        return []
    pieces = textwrap.wrap(text, width=max(20, width - len(indent)), break_long_words=True, break_on_hyphens=False)
    return [indent + piece for piece in pieces]


def build_txt(result: ScanResult) -> str:
    stats = result.stats()
    line = "=" * 96
    thin = "-" * 96
    out: List[str] = []
    out.append(line)
    out.append(f" {APP_NAME} · Schwachstellen-Scanbericht")
    out.append(f" {APP_VENDOR} · {APP_TAGLINE}")
    out.append(line)
    out.append("")
    out.append(f"Ziel:              {result.target.raw}")
    out.append(f"Host:              {result.target.host}")
    out.append(f"Host-Adresse:      {result.host_address or result.target.host}")
    if result.hostnames:
        out.append(f"Hostnamen:         {', '.join(result.hostnames)}")
    profile = SCAN_PROFILES.get(result.profile_key, {})
    out.append(f"Scan-Profil:       {result.profile_label} ({result.profile_key})")
    out.append(f"Nmap-Befehl:       {result.command_display}")
    if profile.get("host_timeout"):
        out.append(f"UDP-Timeout:       --host-timeout {profile['host_timeout']}")
    out.append(f"Prüfmodule:        {_module_labels(result)}")
    out.append(
        f"Wortlisten:        Benutzer = {result.username_source} ({result.username_count}) · "
        f"Passwörter = {result.password_source} ({result.password_count})"
    )
    out.append(f"Startzeit:         {result.started_at}")
    out.append(f"Endzeit:           {result.finished_at}")
    out.append(f"Dauer:             {result.duration_seconds:.1f} s")
    out.append(f"Status:            {'ABGEBROCHEN' if result.cancelled else 'ABGESCHLOSSEN'}")
    out.append(f"ARGUS-Version:     {APP_VERSION}")
    out.append("")
    out.append(thin)
    out.append(" ZUSAMMENFASSUNG")
    out.append(thin)
    out.append(f"Funde gesamt:            {stats['total_findings']}")
    out.append(f"  Kritisch (9.0–10.0):   {stats['critical']}")
    out.append(f"  Hoch (7.0–8.9):        {stats['high']}")
    out.append(f"  Mittel (4.0–6.9):      {stats['medium']}")
    out.append(f"  Niedrig (0.1–3.9):     {stats['low']}")
    out.append(f"  Info (0.0 / ohne CVSS): {stats['info']}")
    out.append(f"Maximaler Risikowert:    {stats['max_score']:.1f} / 10.0")
    out.append(f"Erkannte Dienste:        {stats['total_services']}")
    out.append(f"Quellen:                 {_source_summary(result)}")
    out.append("")
    out.append("Hinweis: CVSS-Werte stammen aus NVD bzw. GitHub Advisory. Exploit-DB-Einträge")
    out.append("ohne verknüpfte CVE werden mit 7,5 als öffentlicher Exploit gewichtet. Heuristische")
    out.append("Funde tragen einen ausdrücklich heuristischen Risikowert (keine offiziellen CVSS).")
    out.append("")
    out.append(thin)
    out.append(f" ERKANNTE DIENSTE ({len(result.services)})")
    out.append(thin)
    if not result.services:
        out.append("Keine offenen Dienste erkannt.")
    for index, service in enumerate(result.services, start=1):
        out.append(
            f"[{index:03d}] {service.key.upper():9s} {service.state:6s} "
            f"{service.name or 'unbekannt':14s} {service.product or '–'} {service.version or ''}".rstrip()
        )
        extras: List[str] = []
        if service.extrainfo:
            extras.append(f"Extrainfo: {service.extrainfo}")
        if service.tunnel:
            extras.append(f"Tunnel: {service.tunnel}")
        if service.method:
            extras.append(f"Methode: {service.method}")
        if service.conf:
            extras.append(f"Konfidenz: {service.conf}/10")
        if extras:
            out.append("      " + " · ".join(extras))
        if service.cpes:
            out.append(f"      CPE: {', '.join(service.cpes)}")
        if service.banner:
            out.extend(_wrap_line(f"Banner: {service.banner}", indent="      "))
        if service.scripts:
            for script_id, output in service.scripts.items():
                short = " ".join(output.split())[:240]
                out.append(f"      NSE {script_id}: {short}")
        out.append("")
    out.append(thin)
    out.append(f" GEFUNDENE SCHWACHSTELLEN ({len(result.findings)}) – VOLLSTÄNDIGE AUFLISTUNG")
    out.append(thin)
    if not result.findings:
        out.append("Keine Schwachstellen gefunden.")
        out.append("")
    for index, finding in enumerate(result.findings, start=1):
        out.append("")
        out.append(
            f"[{index:03d}] {finding.score_text} {finding.severity_label:<8s} | {finding.source_label:<10s} | "
            f"{finding.identifier or finding.category}"
        )
        out.append(f"      Titel: {finding.title}")
        if finding.service:
            out.append(f"      Dienst: {finding.service}")
        basis = finding.score_basis
        if finding.cvss_vector:
            basis += f" · {finding.cvss_vector}"
        out.append(f"      Bewertung: {basis}")
        if finding.cpe:
            out.append(f"      CPE: {finding.cpe}")
        if finding.description:
            out.append("      Beschreibung:")
            out.extend(_wrap_line(finding.description, indent="        "))
        if finding.evidence:
            out.append("      Nachweis:")
            out.extend(_wrap_line(finding.evidence, indent="        "))
        details = detail_lines(finding)
        if details:
            out.append("      Details:")
            for label, value in details:
                out.extend(_wrap_line(f"{label}: {value}", indent="        - "))
        if finding.references:
            out.append("      Referenzen:")
            for ref in finding.references:
                out.append(f"        - {ref}")
        out.append("")
    out.append("")
    out.append(thin)
    out.append(" ROUTING-ENTSCHEIDUNGEN")
    out.append(thin)
    notes = result.routing_plan.get("notes") or []
    if notes:
        for note in notes:
            out.extend(_wrap_line(f"• {note}", indent=""))
    else:
        out.append("Keine Routing-Informationen.")
    out.append("")
    if result.warnings:
        out.append(thin)
        out.append(f" HINWEISE / WARNUNGEN ({len(result.warnings)})")
        out.append(thin)
        for warning in result.warnings:
            out.extend(_wrap_line(f"! {warning}", indent=""))
        out.append("")
    if result.errors:
        out.append(thin)
        out.append(f" FEHLER ({len(result.errors)})")
        out.append(thin)
        for error in result.errors:
            out.extend(_wrap_line(f"x {error}", indent=""))
        out.append("")
    if result.logs:
        out.append(thin)
        out.append(f" SCANPROTOKOLL ({len(result.logs)} Einträge)")
        out.append(thin)
        for entry in result.logs:
            stamp = entry.get("time", "")
            level = entry.get("level", "info").upper()
            message = " ".join(entry.get("message", "").split())
            out.append(f"[{stamp}] {level:8s} {message}")
        out.append("")
    out.append(thin)
    out.append(f" Erstellt mit {APP_NAME} v{APP_VERSION} · {APP_VENDOR}")
    out.append(" Nur für autorisierte Sicherheitsprüfungen. Alle Angaben ohne Gewähr.")
    out.append(thin)
    return "\n".join(out) + "\n"


def export_txt(result: ScanResult, path: Path) -> Path:
    path = Path(path)
    try:
        path.write_text(build_txt(result), encoding="utf-8")
    except OSError as exc:
        raise ExportError(f"TXT-Export fehlgeschlagen: {exc}") from exc
    return path


# ---------------------------------------------------------------------------
# PDF export (fpdf2)
# ---------------------------------------------------------------------------
_FONT_CACHE: Optional[Dict[str, Optional[Path]]] = None


def _find_font_file(names: Iterable[str]) -> Optional[Path]:
    bases = [
        Path("/usr/share/fonts"),
        Path("/usr/local/share/fonts"),
        Path.home() / ".local" / "share" / "fonts",
        Path.home() / ".fonts",
    ]
    wanted = [name.lower() for name in names]
    for base in bases:
        if not base.exists():
            continue
        try:
            for candidate in base.rglob("*"):
                if candidate.is_file() and candidate.name.lower() in wanted:
                    return candidate
        except OSError:
            continue
    return None


def _font_paths() -> Dict[str, Optional[Path]]:
    global _FONT_CACHE
    if _FONT_CACHE is not None:
        return _FONT_CACHE
    regular = _find_font_file(["DejaVuSans.ttf", "LiberationSans-Regular.ttf", "NotoSans-Regular.ttf", "FreeSans.ttf"])
    bold = _find_font_file(["DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf", "NotoSans-Bold.ttf", "FreeSansBold.ttf"])
    mono = _find_font_file(["DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "FreeMono.ttf"])
    _FONT_CACHE = {"regular": regular, "bold": bold, "mono": mono}
    return _FONT_CACHE


def _latin1_safe(text: str) -> str:
    replacements = {
        "→": "->", "←": "<-", "•": "-", "·": "-", "…": "...", "–": "-", "—": "-",
        "„": '"', "“": '"', "”": '"', "‚": "'", "‘": "'", "’": "'", "€": "EUR",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _make_pdf_class():
    try:
        from fpdf import FPDF
    except ImportError as exc:
        raise ExportError(
            "PDF-Export nicht verfügbar: Das Paket fpdf2 ist nicht installiert. "
            "Bitte install.sh ausführen oder 'pip3 install --break-system-packages fpdf2' ausführen."
        ) from exc

    fonts = _font_paths()
    unicode_fonts = bool(fonts.get("regular") and fonts.get("bold"))

    class ArgusPDF(FPDF):
        def __init__(self) -> None:
            super().__init__(orientation="P", unit="mm", format="A4")
            self.doc_target = ""
            self.body_family = "Helvetica"
            self.bold_family = "Helvetica"
            self.mono_family = "Courier"
            self.unicode_fonts = unicode_fonts
            if unicode_fonts:
                self.body_family = "ArgusSans"
                self.bold_family = "ArgusSansBold" if fonts.get("bold") else "ArgusSans"
                self.mono_family = "ArgusMono" if fonts.get("mono") else "ArgusSans"
                self.add_font("ArgusSans", "", str(fonts["regular"]))
                if fonts.get("bold"):
                    self.add_font("ArgusSansBold", "", str(fonts["bold"]))
                if fonts.get("mono"):
                    self.add_font("ArgusMono", "", str(fonts["mono"]))
                # Allow fpdf2 to substitute missing glyphs if another font is available.
                try:
                    self.set_fallback_fonts(["ArgusSans", "ArgusSansBold"])
                except Exception:
                    pass
            self.set_margins(14, 14, 14)
            self.set_auto_page_break(auto=True, margin=17)
            self.set_title("ARGUS Schwachstellen-Scanbericht")
            self.set_author(APP_VENDOR)
            self.set_creator(f"{APP_NAME} v{APP_VERSION}")
            self.set_subject("Schwachstellen-Scanbericht")
            self.set_compression(True)

        # -- text helpers ---------------------------------------------------
        def clean(self, text: Any) -> str:
            value = str(text if text is not None else "")
            if not self.unicode_fonts:
                return _latin1_safe(value)
            return value

        def body(self, size: float = 8.5) -> None:
            self.set_font(self.body_family, "", size)

        def bold(self, size: float = 8.5) -> None:
            style = "" if self.unicode_fonts else "B"
            self.set_font(self.bold_family, style, size)

        def mono(self, size: float = 7.5) -> None:
            self.set_font(self.mono_family, "", size)

        # -- page chrome ----------------------------------------------------
        def header(self) -> None:
            if self.page_no() == 1:
                return
            self.set_y(6)
            self.body(7)
            self.set_text_color(104, 112, 124)
            self.cell(120, 4, self.clean(f"{APP_NAME} // SCHWACHSTELLEN-SCANBERICHT // {APP_VENDOR}"), align="L")
            self.cell(0, 4, self.clean(self.doc_target), align="R")
            self.set_draw_color(225, 29, 46)
            self.set_line_width(0.35)
            self.line(self.l_margin, 11.0, self.w - self.r_margin, 11.0)
            self.set_y(15)

        def footer(self) -> None:
            self.set_y(-11.5)
            self.set_draw_color(214, 218, 224)
            self.set_line_width(0.2)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.body(6.8)
            self.set_text_color(110, 118, 130)
            self.cell(120, 4, self.clean("Vertraulich · Nur für autorisierte Sicherheitsprüfungen · Alle Angaben ohne Gewähr"), align="L")
            self.cell(0, 4, f"Seite {self.page_no()}", align="R")

        # -- layout helpers -------------------------------------------------
        def section_title(self, title: str, subtitle: str = "") -> None:
            if self.get_y() > self.h - self.b_margin - 24:
                self.add_page()
            self.ln(2.0)
            y = self.get_y()
            self.set_fill_color(225, 29, 46)
            self.rect(self.l_margin, y, 1.6, 6.2, style="F")
            self.set_xy(self.l_margin + 3.2, y - 0.2)
            self.bold(11.5)
            self.set_text_color(13, 15, 18)
            self.cell(0, 6.5, self.clean(title), align="L")
            if subtitle:
                self.body(7.2)
                self.set_text_color(110, 118, 130)
                self.set_xy(self.l_margin + 3.2, y + 5.2)
                self.cell(0, 4, self.clean(subtitle), align="L")
                self.set_y(y + 10.2)
            else:
                self.set_y(y + 8.0)
            self.set_draw_color(226, 229, 233)
            self.set_line_width(0.25)
            self.line(self.l_margin, self.get_y() - 1.0, self.w - self.r_margin, self.get_y() - 1.0)
            self.ln(1.2)

        def paragraph(self, text: str, size: float = 8.4, color: Tuple[int, int, int] = (34, 38, 44),
                      style: str = "body", line_h: float = 4.2, char_wrap: bool = False) -> None:
            if style == "bold":
                self.bold(size)
            elif style == "mono":
                self.mono(size)
            else:
                self.body(size)
            self.set_text_color(*color)
            wrap = "CHAR" if char_wrap else "WORD"
            try:
                self.multi_cell(0, line_h, self.clean(text), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode=wrap)
            except TypeError:
                self.multi_cell(0, line_h, self.clean(text), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    return ArgusPDF


def _kv_row(pdf: Any, label: str, value: str, mono: bool = False, width_label: float = 31.0) -> None:
    if pdf.get_y() > pdf.h - pdf.b_margin - 16:
        pdf.add_page()
    x = pdf.l_margin
    y = pdf.get_y()
    pdf.set_xy(x, y)
    pdf.bold(7.4)
    pdf.set_text_color(108, 116, 128)
    pdf.cell(width_label, 4.6, pdf.clean(label))
    pdf.set_xy(x + width_label, y)
    if mono:
        pdf.mono(7.2)
        line_h = 3.7
    else:
        pdf.body(8.2)
        line_h = 4.3
    pdf.set_text_color(24, 27, 31)
    avail = pdf.w - pdf.r_margin - (x + width_label)
    try:
        pdf.multi_cell(avail, line_h, pdf.clean(value), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
    except TypeError:
        pdf.multi_cell(avail, line_h, pdf.clean(value), border=0, align="L", new_x="LMARGIN", new_y="NEXT")
    pdf.set_y(max(pdf.get_y(), y + 5.0))


def _summary_boxes(pdf: Any, result: ScanResult) -> None:
    stats = result.stats()
    labels = [
        ("MAX. RISIKO", f"{stats['max_score']:.1f}", None, True),
        ("KRITISCH", str(stats["critical"]), "critical", False),
        ("HOCH", str(stats["high"]), "high", False),
        ("MITTEL", str(stats["medium"]), "medium", False),
        ("NIEDRIG", str(stats["low"]), "low", False),
        ("INFO", str(stats["info"]), "info", False),
    ]
    gap = 2.4
    available = pdf.w - pdf.l_margin - pdf.r_margin
    box_w = (available - gap * (len(labels) - 1)) / len(labels)
    box_h = 19.0
    y = pdf.get_y() + 1.0
    if y + box_h + 12 > pdf.h - pdf.b_margin:
        pdf.add_page()
        y = pdf.get_y()
    for index, (label, value, severity, is_risk) in enumerate(labels):
        x = pdf.l_margin + index * (box_w + gap)
        if is_risk:
            pdf.set_fill_color(14, 16, 19)
            pdf.rect(x, y, box_w, box_h, style="F")
            pdf.set_fill_color(225, 29, 46)
            pdf.rect(x, y, box_w, 1.3, style="F")
            pdf.set_xy(x + 2.0, y + 4.2)
            pdf.bold(6.3)
            pdf.set_text_color(196, 202, 210)
            pdf.cell(box_w - 4, 3.4, pdf.clean(label), align="L")
            pdf.set_xy(x + 2.0, y + 8.2)
            pdf.bold(15.5)
            pdf.set_text_color(255, 255, 255)
            pdf.cell(box_w - 4, 8.0, pdf.clean(value), align="L")
        else:
            color = severity_color(severity or "info")
            count = int(stats[severity or "info"])
            if count > 0 and severity == "critical":
                pdf.set_fill_color(253, 238, 240)
            elif count > 0:
                pdf.set_fill_color(245, 246, 248)
            else:
                pdf.set_fill_color(249, 250, 251)
            pdf.rect(x, y, box_w, box_h, style="F")
            pdf.set_fill_color(*color)
            pdf.rect(x, y, 1.4, box_h, style="F")
            pdf.set_xy(x + 3.6, y + 4.2)
            pdf.bold(6.3)
            pdf.set_text_color(100, 108, 120)
            pdf.cell(box_w - 5, 3.4, pdf.clean(label), align="L")
            pdf.set_xy(x + 3.6, y + 8.2)
            pdf.bold(15.5)
            pdf.set_text_color(*(color if count > 0 else (150, 157, 168)))
            pdf.cell(box_w - 5, 8.0, pdf.clean(value), align="L")
    pdf.set_y(y + box_h + 3.2)
    pdf.body(7.8)
    pdf.set_text_color(90, 98, 110)
    pdf.multi_cell(
        0, 4.0,
        pdf.clean(
            f"Funde gesamt: {stats['total_findings']} · Dienste: {stats['total_services']} · "
            f"Quellen: {_source_summary(result)}"
        ),
        new_x="LMARGIN", new_y="NEXT",
    )
    pdf.ln(1.0)


def _draw_cover(pdf: Any, result: ScanResult) -> None:
    pdf.add_page()
    pdf.set_fill_color(8, 9, 11)
    pdf.rect(0, 0, pdf.w, 38, style="F")
    pdf.set_fill_color(225, 29, 46)
    pdf.rect(0, 38, pdf.w, 1.4, style="F")
    pdf.set_xy(14, 8.5)
    pdf.bold(25)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(50, 11, "ARGUS", align="L")
    pdf.set_xy(14, 20.5)
    pdf.body(7.2)
    pdf.set_text_color(188, 194, 203)
    pdf.cell(120, 4, pdf.clean(f"{APP_VENDOR.upper()} · {APP_TAGLINE}"), align="L")
    pdf.set_xy(pdf.w - 98, 11.5)
    pdf.bold(8.0)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(84, 4.5, pdf.clean("SCHWACHSTELLEN-SCANBERICHT"), align="R")
    pdf.set_xy(pdf.w - 98, 17.5)
    pdf.body(7.2)
    pdf.set_text_color(255, 92, 76)
    pdf.cell(84, 4, pdf.clean(f"ARGUS v{APP_VERSION} · {result.profile_label}"), align="R")
    pdf.set_y(46)
    pdf.set_x(pdf.l_margin)
    pdf.bold(15.5)
    pdf.set_text_color(15, 17, 20)
    pdf.multi_cell(pdf.w - pdf.l_margin - pdf.r_margin, 7.0, pdf.clean(f"Scanbericht: {result.target.host}"), new_x="LMARGIN", new_y="NEXT")
    pdf.body(8.2)
    pdf.set_text_color(104, 112, 124)
    status = "ABGEBROCHEN" if result.cancelled else "ABGESCHLOSSEN"
    pdf.cell(0, 4.5, pdf.clean(f"Status: {status} · Erstellt am {result.finished_at or result.started_at}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3.0)


def _write_meta(pdf: Any, result: ScanResult) -> None:
    pdf.section_title("EINSATZÜBERSICHT")
    _kv_row(pdf, "Ziel", result.target.raw)
    _kv_row(pdf, "Host / Adresse", f"{result.target.host} ({result.host_address or result.target.host})")
    if result.hostnames and result.hostnames != [result.target.host]:
        _kv_row(pdf, "Hostnamen", ", ".join(result.hostnames))
    _kv_row(pdf, "Scan-Profil", f"{result.profile_label} ({result.profile_key})")
    _kv_row(pdf, "Nmap-Befehl", result.command_display, mono=True)
    profile = SCAN_PROFILES.get(result.profile_key, {})
    if profile.get("host_timeout"):
        _kv_row(pdf, "UDP-Timeout", f"--host-timeout {profile['host_timeout']} (aktiv)")
    _kv_row(pdf, "Prüfmodule", _module_labels(result))
    _kv_row(
        pdf, "Wortlisten",
        f"Benutzer: {result.username_source} ({result.username_count}) · "
        f"Passwörter: {result.password_source} ({result.password_count})",
    )
    _kv_row(pdf, "Zeitraum", f"{result.started_at} → {result.finished_at} · Dauer {result.duration_seconds:.1f} s")


def _write_services_table(pdf: Any, services: List[Service]) -> None:
    available = pdf.w - pdf.l_margin - pdf.r_margin
    widths = [24.0, 28.0, 54.0, available - 106.0]

    def header_row() -> None:
        y = pdf.get_y()
        pdf.set_fill_color(18, 20, 24)
        pdf.rect(pdf.l_margin, y, available, 6.2, style="F")
        titles = ["PORT / PROTO", "DIENST", "PRODUKT / VERSION", "CPE / BANNER"]
        x = pdf.l_margin
        pdf.bold(6.8)
        pdf.set_text_color(255, 255, 255)
        for width, title in zip(widths, titles):
            pdf.set_xy(x + 1.5, y + 1.5)
            pdf.cell(width - 3, 3.4, pdf.clean(title), align="L")
            x += width
        pdf.set_y(y + 7.0)

    if not services:
        pdf.body(8.4)
        pdf.set_text_color(104, 112, 124)
        pdf.cell(0, 6, pdf.clean("Keine offenen Dienste erkannt."), new_x="LMARGIN", new_y="NEXT")
        return
    header_row()
    for index, service in enumerate(services):
        if pdf.get_y() > pdf.h - pdf.b_margin - 18:
            pdf.add_page()
            header_row()
        y = pdf.get_y()
        x = pdf.l_margin
        product = service.display_name[:180]
        cpe_banner_parts: List[str] = []
        if service.cpes:
            cpe_banner_parts.append("CPE: " + ", ".join(service.cpes[:2]))
        if service.banner:
            cpe_banner_parts.append("Banner: " + service.banner)
        cpe_banner = " · ".join(cpe_banner_parts)[:320] or "–"
        values = [service.key.upper(), service.name or "unbekannt", product, cpe_banner]
        fonts = [("bold", 7.6), ("body", 7.8), ("body", 7.8), ("body", 7.3)]
        max_y = y
        for width, value, (style_name, size) in zip(widths, values, fonts):
            pdf.set_xy(x + 1.5, y + 1.3)
            if style_name == "bold":
                pdf.bold(size)
            else:
                pdf.body(size)
            pdf.set_text_color(26, 29, 34)
            try:
                pdf.multi_cell(width - 3.0, 3.9, pdf.clean(value), border=0, align="L", new_x="LEFT", new_y="NEXT", wrapmode="WORD")
            except TypeError:
                pdf.multi_cell(width - 3.0, 3.9, pdf.clean(value), border=0, align="L", new_x="LEFT", new_y="NEXT")
            max_y = max(max_y, pdf.get_y())
            x += width
        pdf.set_draw_color(230, 233, 237)
        pdf.set_line_width(0.2)
        pdf.line(pdf.l_margin, max_y + 1.1, pdf.w - pdf.r_margin, max_y + 1.1)
        pdf.set_y(max_y + 2.0)
        if index % 2 == 1:
            pass


def _write_finding_block(pdf: Any, finding: Finding, index: int) -> None:
    severity = severity_for_score(finding.score)
    color = severity_color(severity)
    available = pdf.w - pdf.l_margin - pdf.r_margin
    # Avoid orphaned headers at the bottom of a page.
    if pdf.get_y() > pdf.h - pdf.b_margin - 38:
        pdf.add_page()
    y = pdf.get_y()
    pdf.set_draw_color(*color)
    pdf.set_line_width(0.55)
    pdf.line(pdf.l_margin, y, pdf.l_margin + 22, y)
    pdf.set_y(y + 2.2)

    # Badge row: score + severity, source, identifier
    badge_w = 29.0
    y = pdf.get_y()
    pdf.set_fill_color(*color)
    pdf.rect(pdf.l_margin, y, badge_w, 6.2, style="F")
    pdf.bold(8.2)
    light_text = severity in ("critical", "high", "low", "info")
    pdf.set_text_color(255, 255, 255) if light_text else (22, 22, 22)
    pdf.set_xy(pdf.l_margin, y + 1.1)
    pdf.cell(badge_w, 4.0, pdf.clean(f"{finding.score:.1f} {SEVERITY_LABELS[severity]}"), align="C")
    pdf.set_xy(pdf.l_margin + badge_w + 2.4, y + 1.1)
    pdf.bold(7.2)
    pdf.set_text_color(96, 104, 116)
    source_text = f"{finding.source_label}"
    pdf.cell(34, 4.0, pdf.clean(source_text), align="L")
    pdf.body(7.5)
    pdf.set_text_color(40, 44, 50)
    ident_text = finding.identifier or f"FUND-{index:03d}"
    pdf.set_xy(pdf.l_margin + badge_w + 2.4 + 34, y + 1.1)
    pdf.cell(available - badge_w - 2.4 - 34, 4.0, pdf.clean(ident_text[:70]), align="L")
    pdf.set_y(y + 8.0)

    # Title
    pdf.bold(9.8)
    pdf.set_text_color(15, 17, 20)
    try:
        pdf.multi_cell(available, 4.8, pdf.clean(finding.title), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
    except TypeError:
        pdf.multi_cell(available, 4.8, pdf.clean(finding.title), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    # Meta line
    meta_bits: List[str] = []
    if finding.service:
        meta_bits.append(f"Dienst: {finding.service}")
    basis = f"Bewertung: {finding.score_basis}"
    if finding.cvss_vector:
        basis += f" · {finding.cvss_vector}"
    meta_bits.append(basis)
    pdf.ln(0.6)
    pdf.body(7.5)
    pdf.set_text_color(84, 92, 104)
    try:
        pdf.multi_cell(available, 3.9, pdf.clean(" · ".join(meta_bits)), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
    except TypeError:
        pdf.multi_cell(available, 3.9, pdf.clean(" · ".join(meta_bits)), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    if finding.cpe:
        pdf.mono(6.9)
        pdf.set_text_color(96, 104, 116)
        try:
            pdf.multi_cell(available, 3.5, pdf.clean(f"CPE: {finding.cpe}"), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
        except TypeError:
            pdf.multi_cell(available, 3.5, pdf.clean(f"CPE: {finding.cpe}"), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    pdf.ln(1.4)
    if finding.description:
        pdf.body(8.2)
        pdf.set_text_color(34, 38, 44)
        try:
            pdf.multi_cell(available, 4.2, pdf.clean(finding.description), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
        except TypeError:
            pdf.multi_cell(available, 4.2, pdf.clean(finding.description), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    if finding.evidence:
        pdf.ln(1.2)
        pdf.set_fill_color(246, 247, 249)
        y_ev = pdf.get_y()
        pdf.body(7.6)
        pdf.set_text_color(62, 70, 82)
        text_ev = f"Nachweis: {finding.evidence}"
        # Draw a single-cell-like block without knowing height; keep background minimal.
        try:
            pdf.multi_cell(available, 3.9, pdf.clean(text_ev), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
        except TypeError:
            pdf.multi_cell(available, 3.9, pdf.clean(text_ev), border=0, align="L", new_x="LMARGIN", new_y="NEXT")
        _ = y_ev

    details = detail_lines(finding)
    if details:
        pdf.ln(0.8)
        pdf.body(7.2)
        pdf.set_text_color(84, 92, 104)
        detail_parts = [f"{label}: {value}" for label, value in details]
        detail_text = " · ".join(detail_parts)
        if len(detail_text) > 900:
            detail_text = detail_text[:897].rstrip() + "…"
        try:
            pdf.multi_cell(available, 3.7, pdf.clean("Details: " + detail_text), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="WORD")
        except TypeError:
            pdf.multi_cell(available, 3.7, pdf.clean("Details: " + detail_text), border=0, align="L", new_x="LMARGIN", new_y="NEXT")

    if finding.references:
        pdf.ln(0.6)
        pdf.mono(6.7)
        pdf.set_text_color(96, 104, 118)
        refs = finding.references[:4]
        for ref in refs:
            try:
                pdf.multi_cell(available, 3.4, pdf.clean(f"↗ {ref}"), border=0, align="L", new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
            except TypeError:
                pdf.multi_cell(available, 3.4, pdf.clean(f"-> {ref}"), border=0, align="L", new_x="LMARGIN", new_y="NEXT")
        if len(finding.references) > len(refs):
            pdf.body(6.8)
            pdf.cell(0, 3.4, pdf.clean(f"... und {len(finding.references) - len(refs)} weitere Referenz(en) im TXT-Export"), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(1.0)
    pdf.set_draw_color(228, 231, 235)
    pdf.set_line_width(0.2)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3.4)


def build_pdf(result: ScanResult, path: Path) -> Path:
    """Render a complete PDF report. Raises ExportError on failure."""
    path = Path(path)
    ArgusPDF = _make_pdf_class()
    try:
        pdf = ArgusPDF()
        pdf.doc_target = result.target.host
        _draw_cover(pdf, result)
        _write_meta(pdf, result)
        pdf.section_title("RISIKOBEWERTUNG & ZUSAMMENFASSUNG")
        _summary_boxes(pdf, result)
        pdf.body(7.7)
        pdf.set_text_color(84, 92, 104)
        pdf.multi_cell(
            0, 3.9,
            pdf.clean(
                "CVSS-Werte stammen aus NVD bzw. GitHub Advisory. Exploit-DB-Einträge ohne verknüpfte CVE "
                "werden als öffentlicher Exploit mit 7,5 gewichtet. Heuristische Funde tragen einen "
                "ausdrücklich heuristischen Risikowert und sind kein offizieller CVSS-Score."
            ),
            new_x="LMARGIN", new_y="NEXT",
        )

        if result.warnings or result.errors:
            pdf.section_title("HINWEISE & FEHLER")
            for warning in result.warnings[:30]:
                pdf.paragraph(f"! {warning}", size=7.7, color=(120, 76, 18), line_h=3.9)
            for error in result.errors[:30]:
                pdf.paragraph(f"x {error}", size=7.7, color=(170, 28, 40), line_h=3.9)
            if len(result.warnings) > 30 or len(result.errors) > 30:
                pdf.paragraph("Weitere Hinweise/Fehler siehe TXT-Bericht.", size=7.2, color=(104, 112, 124))

        pdf.section_title(f"ERKANNTE DIENSTE ({len(result.services)})", "Offene Ports und erkannte Dienste aus dem Nmap-Scan")
        _write_services_table(pdf, result.services)

        pdf.section_title(
            f"GEFUNDENE SCHWACHSTELLEN ({len(result.findings)})",
            "Vollständige Auflistung aller Funde, sortiert nach Risikowert",
        )
        if not result.findings:
            pdf.paragraph("Keine Schwachstellen gefunden.", size=8.6, color=(104, 112, 124))
        else:
            for index, finding in enumerate(result.findings, start=1):
                _write_finding_block(pdf, finding, index)

        notes = result.routing_plan.get("notes") or []
        if notes:
            pdf.section_title("ROUTING-ENTSCHEIDUNGEN", "Dynamische Zuordnung der entdeckten Dienste zu den Prüfmodulen")
            for note in notes:
                pdf.paragraph(f"• {note}", size=7.7, color=(52, 59, 68), line_h=3.9, char_wrap=False)

        pdf.ln(2.0)
        pdf.set_draw_color(225, 29, 46)
        pdf.set_line_width(0.35)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(2.0)
        pdf.body(6.9)
        pdf.set_text_color(108, 116, 128)
        pdf.multi_cell(
            0, 3.6,
            pdf.clean(
                f"Berichtet mit {APP_NAME} v{APP_VERSION} · {APP_VENDOR}. Dieser Bericht unterstützt "
                "autorisierte Sicherheitsprüfungen, ersetzt aber keine vollständige Risikoanalyse. "
                "Ergebnisse können falsch-positive oder unvollständige Einträge enthalten."
            ),
            new_x="LMARGIN", new_y="NEXT",
        )
        pdf.output(str(path))
    except ExportError:
        raise
    except Exception as exc:
        raise ExportError(f"PDF-Export fehlgeschlagen: {exc}") from exc
    return path


def export_pdf(result: ScanResult, path: Path) -> Path:
    return build_pdf(result, path)


def suggest_export_name(result: ScanResult, extension: str) -> str:
    host = result.target.host.replace(":", "_").replace("/", "_")
    stamp = (result.started_at or "").replace("-", "").replace(":", "").replace("T", "-")
    stamp = stamp[:15] if stamp else "scan"
    return f"ARGUS_Report_{host}_{stamp}.{extension.lstrip('.')}"
