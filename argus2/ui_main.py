"""Hauptfenster von ARGUS 2.0: Recon + Vulnerability-Scan in einer Oberfläche."""

from __future__ import annotations

import base64
import csv
import json
import os
import queue
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QByteArray, QPoint, Qt, QTimer
from PySide6.QtGui import (
    QAction,
    QGuiApplication,
    QIcon,
    QKeySequence,
    QShortcut,
)
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QCompleter,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QSlider,
    QStackedWidget,
    QTabWidget,
    QTableView,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, APP_VENDOR, __version__
from .config import (
    DEFAULT_WORDLIST,
    RECORD_TYPES,
    Config,
    clean_base_override,
    derive_base_domain,
    load_auth_wordlist,
    load_default_auth_words,
    load_wordlist,
    parse_name_list,
    parse_target,
)
from .core.config import (
    MODULE_ORDER,
    MODULES,
    PROFILE_ORDER,
    SCAN_PROFILES,
    profile_command_preview,
)
from .core.errors import TargetError
from .core.exporters import (
    ExportError,
    export_pdf,
    export_txt,
    suggest_export_name,
)
from .core.models import Finding, ScanRequest, ScanResult, Service
from .core.target import normalize_target
from .models import (
    FilterProxy,
    FindingModel,
    FindingProxy,
    RecordModel,
    RecordProxy,
    ServiceModel,
    SubdomainModel,
)
from .recon.engine import ScanControl, ScanSettings
from .recon.runner import ScanRunner
from .theme import Palette, asset
from .ui_dialog_finding import FindingDetailDialog
from .ui_settings import SettingsDialog
from .vuln_runner import VulnRunner
from .widgets import (
    Badge,
    CopyTable,
    DetailsPanel,
    EmptyState,
    LogoMark,
    SelectCard,
    StatCard,
    TechBackdrop,
    TechFrame,
    WordlistRow,
)

RECORD_TOOLTIPS = {
    "A": "IPv4-Adressen",
    "AAAA": "IPv6-Adressen",
    "MX": "Mailserver",
    "NS": "Nameserver",
    "TXT": "Textrecords, SPF, Verifikationen",
    "SOA": "Start of Authority",
    "CNAME": "Alias-Ziel",
    "CAA": "Zertifizierungsstellen",
    "SRV": "Dienste",
    "PTR": "Reverse-Lookups",
    "DS": "DNSSEC-Delegation",
    "DNSKEY": "DNSSEC-Schlüssel",
}

PROFILE_META = {
    "fast": "TOP100",
    "regular": "TOP1000",
    "intensive": "ALLES",
    "max": "SYN+UDP",
}

PROFILE_DESC = {
    "fast": "Top-100-Ports · Intensität 2",
    "regular": "Top-1000-Ports · Intensität 5",
    "intensive": "Alle 65.535 TCP-Ports · Int. 9",
    "max": "TCP + UDP · SYN-Stealth",
}

CARD_LABELS = {
    "nvd": "NVD-Schwachstellen",
    "github": "GitHub Advisory",
    "exploitdb": "Exploit-DB",
    "heuristics": "Heuristik & Auth",
}

MODULE_META = {
    "nvd": "NVD",
    "github": "GHSA",
    "exploitdb": "EDB",
    "heuristics": "AUTH",
}

MODULE_TOOLTIPS = {
    "nvd": (
        "NVD CVE-Abgleich: erkannte CPEs werden gegen die offizielle NVD-API 2.0 geprüft.\n"
        "Lokaler JSON-Cache mit 24-h-Aktualisierung im Hintergrund."
    ),
    "github": (
        "GitHub Advisory Database: direkte Paket+Versions-Abfragen für passende Open-Source-Dienste "
        "sowie CVE-Verknüpfung über NVD-Funde.\nOhne GITHUB_TOKEN gilt das API-Limit von 60 Anfragen/Stunde."
    ),
    "exploitdb": (
        "Exploit-DB: Abgleich erkannter Produkte/Versionen und CVEs gegen den offiziellen "
        "Exploit-DB-Index (24-h-Cache)."
    ),
    "heuristics": (
        "Heuristik & Authentifizierung: HTTP-Header, TLS-Zertifikat, Cookies, Banner, "
        "Fehlkonfigurationen sowie Standard-Zugangsdaten für SSH, FTP, Telnet und HTTP Basic Auth."
    ),
}

FILTER_LABELS = {
    "all": "Alle",
    "critical": "Kritisch",
    "high": "Hoch",
    "medium": "Mittel",
    "low": "Niedrig",
    "info": "Info",
}


def _fmt(value: int | str) -> str:
    if isinstance(value, int):
        return f"{value:,}".replace(",", ".")
    return str(value)


def _color_label(label: QLabel, color: str = "") -> None:
    label.setStyleSheet(f"color: {color};" if color else "")


class MainWindow(QMainWindow):
    """Fenster mit Sidebar, Live-Ergebnissen (Recon + Schwachstellen) und Statusleiste."""

    def __init__(self, config: Config | None = None) -> None:
        super().__init__()
        self.cfg = config or Config.load()
        self.setAcceptDrops(True)
        self.setWindowTitle(f"{APP_NAME} · DNS, Subdomains & Vulnerability Scanner")
        self.setWindowIcon(QIcon(asset("cs-icon.png")))
        self.setMinimumSize(1160, 720)

        # --- Zustand: Recon ------------------------------------------------
        self._state = "idle"
        self._events: queue.Queue[tuple[str, Any]] | None = None
        self._runner: ScanRunner | None = None
        self._control: ScanControl | None = None
        self._pending_summary: dict[str, Any] | None = None
        self._pending_vuln_result: ScanResult | None = None
        self._vuln_result: ScanResult | None = None
        self._last_summary: dict[str, Any] | None = None
        self._last_stats: dict[str, Any] = {}
        self._current_target = ""
        self._base = ""
        self._had_error = False
        self._custom_wordlist_path = self.cfg.wordlist_path
        self._custom_words: list[str] | None = None
        self._custom_words_error = ""
        self._default_words: list[str] = []
        self._default_error = ""
        self._shortcuts: list[QShortcut] = []

        # --- Zustand: Vulnerability ----------------------------------------
        self._vuln_runner: VulnRunner | None = None
        self._vuln_error = ""
        self._vuln_percent = 0
        self._vuln_stage = "BEREIT"
        self._vuln_detail = ""
        self._recon_frac = 0.0
        self._recon_counts = "—"
        self._active_parts: set[str] = set()
        self._do_recon = False
        self._do_vuln = False
        self._find_key = "all"
        self._findings_all: list[Finding] = []
        self._services: list[Service] = []
        self._profile_key = self.cfg.scan_profile
        if self._profile_key not in SCAN_PROFILES:
            self._profile_key = "regular"
        self._usernames: list[str] = []
        self._passwords: list[str] = []
        self._username_source = "Standard (Top 100)"
        self._password_source = "Standard (Top 100)"
        self._username_file = ""
        self._password_file = ""
        self._username_path = self.cfg.username_path
        self._password_path = self.cfg.password_path

        self._recon_widgets: list[QWidget] = []
        self._vuln_widgets: list[QWidget] = []

        try:
            self._default_words = load_wordlist(DEFAULT_WORDLIST)
        except (OSError, ValueError) as exc:
            self._default_words = []
            self._default_error = str(exc)
        self._load_auth_defaults(announce=False)

        self.sub_model = SubdomainModel()
        self.rec_model = RecordModel()
        self.svc_model = ServiceModel()
        self.find_model = FindingModel()
        self.sub_proxy = FilterProxy()
        self.sub_proxy.setSourceModel(self.sub_model)
        self.rec_proxy = RecordProxy()
        self.rec_proxy.setSourceModel(self.rec_model)
        self.svc_proxy = FilterProxy()
        self.svc_proxy.setSourceModel(self.svc_model)
        self.find_proxy = FindingProxy()
        self.find_proxy.setSourceModel(self.find_model)

        self._timer = QTimer(self)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self._drain_events)

        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.setInterval(4000)
        self._toast_timer.timeout.connect(lambda: self.toast.hide())

        self._build_ui()
        self._build_shortcuts()
        self._apply_config_to_controls(self.cfg)
        self._restore_geometry()
        self._apply_scope_state()
        self._set_state("idle")
        self._refresh_counts()
        self._update_command_preview()

        if self._default_error:
            self._append_log("error", f"Standard-Wordlist fehlt: {self._default_error}")
        else:
            self._append_log(
                "info",
                f"Bereit · Standard-Wordlist mit {_fmt(len(self._default_words))} Namen geladen.",
            )
        nmap_ok = shutil.which("nmap") is not None
        self._append_log(
            "info",
            f"System: {'Root-Rechte aktiv' if os.geteuid() == 0 else 'Benutzer-Modus (Vulnerability-Scan benötigt sudo)'}"
            f" · nmap: {'gefunden' if nmap_ok else 'nicht gefunden (install.sh ausführen)'}",
        )

    # ==================================================================
    # Oberfläche
    # ==================================================================

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_sidebar())
        root.addWidget(self._build_content(), 1)

    def _build_sidebar(self) -> QWidget:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(358)
        outer = QVBoxLayout(sidebar)
        outer.setContentsMargins(22, 22, 22, 18)
        outer.setSpacing(0)

        brand = QHBoxLayout()
        brand.setSpacing(12)
        logo = LogoMark(52, glow=True)
        brand.addWidget(logo)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        title = QLabel(f'<span style="color:{Palette.RED_BRIGHT};">ARGUS</span> 2.0')
        title.setTextFormat(Qt.TextFormat.RichText)
        title.setObjectName("BrandTitle")
        subtitle = QLabel(APP_VENDOR.upper())
        subtitle.setObjectName("BrandSub")
        brand_text.addWidget(title)
        brand_text.addWidget(subtitle)
        brand_center = QVBoxLayout()
        brand_center.setContentsMargins(0, 0, 0, 0)
        brand_center.addStretch(1)
        brand_center.addLayout(brand_text)
        brand_center.addStretch(1)
        brand.addLayout(brand_center)
        brand.addStretch(1)
        outer.addLayout(brand)
        outer.addSpacing(20)
        outer.addWidget(self._divider())
        outer.addSpacing(14)

        scroll = QScrollArea()
        scroll.setObjectName("SideScroll")
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        inner.setObjectName("SideInner")
        side = QVBoxLayout(inner)
        side.setContentsMargins(0, 2, 4, 8)
        side.setSpacing(9)

        # --- Ziel ---------------------------------------------------------
        side.addWidget(self._side_label("ZIEL-URL / HOST"))
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("https://example.com oder 192.168.1.10")
        self.target_edit.setText(self.cfg.last_target or "")
        self.target_edit.setClearButtonEnabled(False)
        self.target_edit.textChanged.connect(self._on_target_changed)
        self.target_edit.returnPressed.connect(self.start_scan)
        self._completer = QCompleter(self.cfg.history or [])
        self._completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self.target_edit.setCompleter(self._completer)
        side.addWidget(self.target_edit)
        self.base_hint = QLabel("Basis: —")
        self.base_hint.setObjectName("SideHint")
        self.base_hint.setToolTip("Automatisch erkannte Basis-Domain für den Subdomain-Scan.")
        side.addWidget(self.base_hint)
        side.addSpacing(6)

        # --- Bereiche -----------------------------------------------------
        side.addWidget(self._side_label("SCAN-BEREICHE"))
        self.toggle_recon = QCheckBox("DNS- & Subdomain-Recon")
        self.toggle_recon.setToolTip(
            "CSRecon-Funktionen: DNS-Records, Service-Records, Subdomain-Enumeration, CT-Logs und HTTP-Prüfung."
        )
        self.toggle_vuln = QCheckBox("Vulnerability-Scan (Nmap)")
        self.toggle_vuln.setToolTip(
            "ARGUS-Funktionen: Nmap-Discovery, NVD, GitHub Advisory, Exploit-DB, Heuristik und Standard-Zugangsdaten. Benötigt Root-Rechte."
        )
        self.toggle_recon.toggled.connect(self._on_scope_changed)
        self.toggle_vuln.toggled.connect(self._on_scope_changed)
        side.addWidget(self.toggle_recon)
        side.addWidget(self.toggle_vuln)
        side.addSpacing(8)

        # --- Wordlist (Recon) ---------------------------------------------
        wordlist_header = QHBoxLayout()
        wordlist_header.setSpacing(6)
        self.recon_wordlist_label = self._side_label("WORDLIST")
        wordlist_header.addWidget(self.recon_wordlist_label)
        wordlist_header.addStretch(1)
        self.wordlist_count = QLabel("—")
        self.wordlist_count.setObjectName("SideHint")
        self.wordlist_count.setAlignment(Qt.AlignmentFlag.AlignRight)
        wordlist_header.addWidget(self.wordlist_count)
        side.addLayout(wordlist_header)

        self.default_radio = QRadioButton("Top 1000 (Standard)")
        self.custom_radio = QRadioButton("Eigene Wordlist")
        self.default_radio.setToolTip("Mitgelieferte Liste der 1.000 häufigsten Subdomain-Namen.")
        self.custom_radio.setToolTip("Eine TXT-Datei mit einem Namen pro Zeile.")
        self.default_radio.toggled.connect(self._on_wordlist_mode_changed)
        side.addWidget(self.default_radio)
        side.addWidget(self.custom_radio)

        file_row = QHBoxLayout()
        file_row.setSpacing(6)
        self.wordlist_path_edit = QLineEdit()
        self.wordlist_path_edit.setReadOnly(True)
        self.wordlist_path_edit.setPlaceholderText("Keine Datei gewählt")
        self.wordlist_path_edit.setToolTip("Pfad der eigenen Wordlist. Datei kann auch hierher gezogen werden.")
        self.wordlist_browse = QPushButton("…")
        self.wordlist_browse.setObjectName("DarkGhost")
        self.wordlist_browse.setFixedSize(38, 36)
        self.wordlist_browse.setToolTip("Wordlist auswählen")
        self.wordlist_browse.clicked.connect(self._choose_wordlist)
        file_row.addWidget(self.wordlist_path_edit, 1)
        file_row.addWidget(self.wordlist_browse)
        side.addLayout(file_row)
        self.recon_wordlist_hint = self._hint("TXT · ein Name pro Zeile · Drag & Drop")
        side.addWidget(self.recon_wordlist_hint)
        side.addSpacing(8)

        # --- Parallelität (Recon) -----------------------------------------
        conc_header = QHBoxLayout()
        conc_header.setSpacing(6)
        self.recon_conc_label = self._side_label("PARALLELITÄT")
        conc_header.addWidget(self.recon_conc_label)
        conc_header.addStretch(1)
        self.concurrency_label = QLabel(str(self.cfg.concurrency))
        self.concurrency_label.setObjectName("SideValue")
        conc_header.addWidget(self.concurrency_label)
        side.addLayout(conc_header)
        self.concurrency_slider = QSlider(Qt.Orientation.Horizontal)
        self.concurrency_slider.setRange(5, 1000)
        self.concurrency_slider.setSingleStep(5)
        self.concurrency_slider.setPageStep(50)
        self.concurrency_slider.setValue(max(5, min(1000, self.cfg.concurrency)))
        self.concurrency_slider.valueChanged.connect(self._on_concurrency_changed)
        self.concurrency_slider.setToolTip(
            "Gleichzeitige DNS-Abfragen. Höher ist schneller, belastet den Resolver aber stärker."
        )
        side.addWidget(self.concurrency_slider)
        side.addWidget(self._hint("Gleichzeitige DNS-Abfragen"))
        side.addSpacing(8)

        # --- Record-Typen -------------------------------------------------
        types_header = QHBoxLayout()
        types_header.setSpacing(2)
        self.recon_types_label = self._side_label("DNS-TYPEN")
        types_header.addWidget(self.recon_types_label)
        types_header.addStretch(1)
        select_all = QPushButton("Alle")
        select_all.setObjectName("SideLink")
        select_none = QPushButton("Keine")
        select_none.setObjectName("SideLink")
        select_all.clicked.connect(lambda: self._set_all_types(True))
        select_none.clicked.connect(lambda: self._set_all_types(False))
        types_header.addWidget(select_all)
        types_header.addWidget(select_none)
        side.addLayout(types_header)
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(5)
        grid.setVerticalSpacing(5)
        self.type_chips: dict[str, QCheckBox] = {}
        for index, rtype in enumerate(RECORD_TYPES):
            chip = QCheckBox(rtype)
            chip.setObjectName("Chip")
            chip.setToolTip(RECORD_TOOLTIPS.get(rtype, rtype))
            chip.setChecked(rtype in (self.cfg.record_types or []))
            chip.setMinimumHeight(25)
            self.type_chips[rtype] = chip
            grid.addWidget(chip, index // 3, index % 3)
        side.addLayout(grid)
        side.addSpacing(8)

        # --- Schnelloptionen (Recon) --------------------------------------
        self.toggle_wildcard = QCheckBox("Wildcard-Treffer filtern")
        self.toggle_wildcard.setChecked(self.cfg.wildcard_filter)
        self.toggle_wildcard.setToolTip("Erkennt Wildcard-DNS und blendet reine Wildcard-Treffer aus.")
        self.toggle_http = QCheckBox("HTTP-Status prüfen")
        self.toggle_http.setChecked(self.cfg.http_probe)
        self.toggle_http.setToolTip("Prüft jeden gefundenen Host auf HTTP/HTTPS und liest Titel und Server-Header.")
        self.toggle_ct = QCheckBox("CT-Logs (crt.sh)")
        self.toggle_ct.setChecked(self.cfg.ct_logs)
        self.toggle_ct.setToolTip("Ergänzt Hostnamen aus Certificate Transparency Logs.")
        self.toggle_services = QCheckBox("Service- & E-Mail-Records")
        self.toggle_services.setChecked(self.cfg.service_discovery)
        self.toggle_services.setToolTip("Prüft DMARC, DKIM, MTA-STS, BIMI und typische SRV-Dienste.")
        for widget in (self.toggle_wildcard, self.toggle_http, self.toggle_ct, self.toggle_services):
            side.addWidget(widget)
        side.addSpacing(10)

        # --- Scan-Profil (Vulnerability) ----------------------------------
        profile_header = QHBoxLayout()
        profile_header.setSpacing(6)
        profile_header.addWidget(self._side_label("SCAN-PROFIL"))
        profile_header.addStretch(1)
        profile_header.addWidget(self._hint("Nmap · Versionen"))
        side.addLayout(profile_header)
        profile_grid = QGridLayout()
        profile_grid.setContentsMargins(0, 0, 0, 0)
        profile_grid.setHorizontalSpacing(6)
        profile_grid.setVerticalSpacing(6)
        self.profile_group = QButtonGroup(self)
        self.profile_group.setExclusive(True)
        self.profile_buttons: dict[str, SelectCard] = {}
        for index, key in enumerate(PROFILE_ORDER):
            profile = SCAN_PROFILES[key]
            tooltip = (
                f"{profile['label']}: {profile_command_preview(key)}\n"
                "Ausführung über subprocess (Argumentliste, kein shell=True), XML via -oX -"
                + (
                    f" · --host-timeout {profile['host_timeout']} für UDP-Schutz"
                    if profile.get("host_timeout")
                    else ""
                )
                + " · --stats-every 5s."
            )
            card = SelectCard(
                profile["label"],
                PROFILE_DESC[key],
                PROFILE_META[key],
                tooltip,
                height=54,
            )
            if key == self._profile_key:
                card.setChecked(True)
            self.profile_group.addButton(card, index)
            self.profile_buttons[key] = card
            card.toggled.connect(lambda checked, k=key: self._on_profile_toggled(k, checked))
            profile_grid.addWidget(card, index // 2, index % 2)
        side.addLayout(profile_grid)
        self.command_preview = QLabel("")
        self.command_preview.setWordWrap(True)
        self.command_preview.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self.command_preview.setStyleSheet(
            f"background: #101216; border: 1px solid #242830; border-radius: 5px; "
            f"padding: 5px 8px; color: #8C919A; font-family: '{self._mono_family()}'; font-size: 9px;"
        )
        side.addWidget(self.command_preview)
        side.addSpacing(10)

        # --- Prüfmodule ---------------------------------------------------
        modules_header = QHBoxLayout()
        modules_header.setSpacing(6)
        modules_header.addWidget(self._side_label("PRÜFMODULE"))
        modules_header.addStretch(1)
        modules_header.addWidget(self._hint("einzeln aktivierbar"))
        side.addLayout(modules_header)
        module_grid = QGridLayout()
        module_grid.setContentsMargins(0, 0, 0, 0)
        module_grid.setHorizontalSpacing(6)
        module_grid.setVerticalSpacing(6)
        self.module_buttons: dict[str, SelectCard] = {}
        modules_cfg = self.cfg.modules or {}
        for index, key in enumerate(MODULE_ORDER):
            module = MODULES[key]
            card = SelectCard(
                CARD_LABELS[key],
                module["description"],
                MODULE_META[key],
                MODULE_TOOLTIPS[key],
                height=50,
            )
            card.setChecked(bool(modules_cfg.get(key, module["default"])))
            self.module_buttons[key] = card
            module_grid.addWidget(card, index // 2, index % 2)
        side.addLayout(module_grid)
        side.addSpacing(10)

        # --- Auth-Wortlisten (ARGUS) --------------------------------------
        auth_header = QHBoxLayout()
        auth_header.setSpacing(6)
        auth_header.addWidget(self._side_label("AUTH-WORTLISTEN"))
        auth_header.addStretch(1)
        auth_header.addWidget(self._hint("Standard aktiv · eigene optional"))
        side.addLayout(auth_header)
        self.username_row = WordlistRow("Benutzernamen")
        self.password_row = WordlistRow("Passwörter")
        self.username_row.loadRequested.connect(lambda: self._load_auth_wordlist("usernames"))
        self.username_row.resetRequested.connect(lambda: self._reset_auth_wordlist("usernames"))
        self.password_row.loadRequested.connect(lambda: self._load_auth_wordlist("passwords"))
        self.password_row.resetRequested.connect(lambda: self._reset_auth_wordlist("passwords"))
        side.addWidget(self.username_row)
        side.addWidget(self.password_row)

        side.addStretch(1)
        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)
        outer.addSpacing(12)
        outer.addWidget(self._divider())
        outer.addSpacing(12)

        # --- Aktionen -----------------------------------------------------
        self.start_button = QPushButton("SCAN STARTEN")
        self.start_button.setObjectName("DarkPrimary")
        self.start_button.setMinimumHeight(47)
        self.start_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_button.clicked.connect(self.start_scan)
        outer.addWidget(self.start_button)
        controls = QHBoxLayout()
        controls.setSpacing(6)
        self.pause_button = QPushButton("Pause")
        self.pause_button.setObjectName("DarkGhost")
        self.pause_button.setMinimumHeight(34)
        self.pause_button.setToolTip("Pausiert den DNS-Recon-Scan. Der Vulnerability-Scan läuft weiter.")
        self.pause_button.clicked.connect(self._toggle_pause)
        self.stop_button = QPushButton("STOP")
        self.stop_button.setObjectName("DarkDanger")
        self.stop_button.setMinimumHeight(34)
        self.stop_button.clicked.connect(self._stop_scan)
        controls.addWidget(self.pause_button, 1)
        controls.addWidget(self.stop_button, 1)
        outer.addLayout(controls)
        outer.addSpacing(9)
        hint = QLabel("STRG + ENTER STARTET  ·  ESC STOPPT")
        hint.setObjectName("SideHintSmall")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(hint)
        outer.addSpacing(3)
        version = QLabel(f"v{__version__}  ·  LOKAL & TRANSPARENT")
        version.setObjectName("SideHintSmall")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(version)

        # Bereichszuordnung für Enable/Disable
        self._recon_widgets = [
            self.default_radio,
            self.custom_radio,
            self.wordlist_browse,
            self.concurrency_slider,
            *self.type_chips.values(),
            self.toggle_wildcard,
            self.toggle_http,
            self.toggle_ct,
            self.toggle_services,
        ]
        self._vuln_widgets = [
            *self.profile_buttons.values(),
            *self.module_buttons.values(),
            self.username_row,
            self.password_row,
        ]
        return sidebar

    @staticmethod
    def _mono_family() -> str:
        from .theme import mono_family

        return mono_family()

    def _build_content(self) -> QWidget:
        content = TechBackdrop()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_header())

        stats = QWidget()
        stats_layout = QHBoxLayout(stats)
        stats_layout.setContentsMargins(26, 16, 26, 0)
        stats_layout.setSpacing(10)
        self.stat_subs = StatCard("Subdomains", accent=True, index="01")
        self.stat_live = StatCard("Web live", index="02")
        self.stat_records = StatCard("DNS-Records", index="03")
        self.stat_services = StatCard("Dienste", index="04")
        self.stat_findings = StatCard("Funde", accent=True, index="05")
        self.stat_critical = StatCard("Kritisch", index="06")
        for card in (
            self.stat_subs,
            self.stat_live,
            self.stat_records,
            self.stat_services,
            self.stat_findings,
            self.stat_critical,
        ):
            stats_layout.addWidget(card, 1)
        layout.addWidget(stats)

        results_wrap = QWidget()
        results_layout = QVBoxLayout(results_wrap)
        results_layout.setContentsMargins(26, 14, 26, 6)
        results_layout.setSpacing(0)
        results_layout.addWidget(self._build_results_card(), 1)
        layout.addWidget(results_wrap, 1)
        layout.addWidget(self._build_status())
        return content

    def _build_header(self) -> QWidget:
        header = QFrame()
        header.setObjectName("Header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(26, 15, 26, 15)
        header_layout.setSpacing(10)

        titles = QVBoxLayout()
        titles.setSpacing(2)
        self.header_kicker = QLabel(
            f'<span style="color:{Palette.RED}; font-weight:800;">{APP_VENDOR.upper()}</span>'
            ' <span style="color:#8A8F98;">// RECON &amp; VULNERABILITY</span>'
        )
        self.header_kicker.setTextFormat(Qt.TextFormat.RichText)
        self.header_kicker.setObjectName("HeaderKicker")
        titles.addWidget(self.header_kicker)
        title_row = QHBoxLayout()
        title_row.setSpacing(10)
        self.host_title = QLabel("ARGUS 2.0")
        self.host_title.setObjectName("HeaderTitle")
        self.host_title.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.host_title.setMaximumWidth(560)
        self.host_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.badge = Badge()
        self.root_badge = Badge()
        if os.geteuid() == 0:
            self.root_badge.set_state("done", "ROOT · AKTIV")
            self.root_badge.setToolTip("Root-Rechte aktiv: Vulnerability-Scan mit SYN/UDP und Auth-Prüfung verfügbar.")
        else:
            self.root_badge.set_state("idle", "OHNE ROOT")
            self.root_badge.setToolTip(
                "Keine Root-Rechte: DNS-Recon läuft ohne Einschränkung. Für den Vulnerability-Scan mit sudo starten."
            )
        title_row.addWidget(self.host_title)
        title_row.addWidget(self.badge)
        title_row.addWidget(self.root_badge)
        title_row.addStretch(1)
        self.header_sub = QLabel("DNS-Records, Subdomains und Schwachstellen in einer Oberfläche")
        self.header_sub.setObjectName("HeaderSub")
        titles.addLayout(title_row)
        titles.addWidget(self.header_sub)
        header_layout.addLayout(titles, 1)

        self.settings_button = QPushButton("Einstellungen")
        self.settings_button.setObjectName("SecondaryButton")
        self.settings_button.setMinimumHeight(34)
        self.settings_button.clicked.connect(self._open_settings)
        header_layout.addWidget(self.settings_button)

        self.export_button = QPushButton("Export")
        self.export_button.setObjectName("SecondaryButton")
        self.export_button.setMinimumHeight(34)
        self.export_button.setMenu(self._build_export_menu())
        header_layout.addWidget(self.export_button)
        return header

    def _build_results_card(self) -> QWidget:
        card = TechFrame(accent=True)
        card.setObjectName("ResultsCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 5, 18, 0)
        layout.setSpacing(0)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("ResultsTabs")
        self.tabs.setDocumentMode(True)
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)
        self.tabs.currentChanged.connect(self._on_tab_changed)

        # --- Tab 0: Subdomains --------------------------------------------
        self.sub_empty = EmptyState(
            "Noch keine Subdomains",
            "Starte einen Scan. Treffer erscheinen live mit Status, Adressen, HTTP-Informationen und Quelle.",
        )
        self.sub_stack = QStackedWidget()
        self.sub_stack.addWidget(self.sub_empty)
        self.sub_table = self._make_table(self.sub_proxy)
        self.sub_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.sub_table.customContextMenuRequested.connect(self._sub_context_menu)
        self.sub_table.selectionModel().currentRowChanged.connect(self._refresh_selection_details)
        self.sub_stack.addWidget(self.sub_table)
        self._configure_sub_columns()
        self.tabs.addTab(self.sub_stack, "Subdomains")

        # --- Tab 1: DNS-Records -------------------------------------------
        self.rec_empty = EmptyState(
            "Noch keine DNS-Records",
            "Alle ausgewählten Record-Typen werden während des Scans sortiert nach Typ und Name angezeigt.",
        )
        self.rec_stack = QStackedWidget()
        self.rec_stack.addWidget(self.rec_empty)
        self.rec_table = self._make_table(self.rec_proxy)
        self.rec_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.rec_table.customContextMenuRequested.connect(self._rec_context_menu)
        self.rec_table.selectionModel().currentRowChanged.connect(self._refresh_selection_details)
        self.rec_stack.addWidget(self.rec_table)
        self._configure_rec_columns()
        self.tabs.addTab(self.rec_stack, "DNS-Records")

        # --- Tab 2: Dienste -----------------------------------------------
        self.svc_empty = EmptyState(
            "Noch keine Dienste erkannt",
            "Die Nmap-Discovery zeigt offene Ports, Protokolle, Produkte, Versionen und CPEs nach dem Vulnerability-Scan.",
        )
        self.svc_stack = QStackedWidget()
        self.svc_stack.addWidget(self.svc_empty)
        self.svc_table = self._make_table(self.svc_proxy)
        self.svc_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.svc_table.customContextMenuRequested.connect(self._svc_context_menu)
        self.svc_table.selectionModel().currentRowChanged.connect(self._refresh_selection_details)
        self.svc_stack.addWidget(self.svc_table)
        self._configure_svc_columns()
        self.tabs.addTab(self.svc_stack, "Dienste")

        # --- Tab 3: Funde -------------------------------------------------
        self.tabs.addTab(self._build_findings_page(), "Funde")

        # --- Tab 4: Protokoll ---------------------------------------------
        self.log_view = QTextEdit()
        self.log_view.setObjectName("LogView")
        self.log_view.setReadOnly(True)
        self.log_view.setAcceptRichText(True)
        self.log_view.document().setMaximumBlockCount(4000)
        self.tabs.addTab(self.log_view, "Protokoll")

        corner = QWidget()
        corner.setObjectName("TabCorner")
        corner_layout = QHBoxLayout(corner)
        corner_layout.setContentsMargins(4, 5, 0, 8)
        corner_layout.setSpacing(6)
        self.filter_edit = QLineEdit()
        self.filter_edit.setObjectName("FilterEdit")
        self.filter_edit.setPlaceholderText("Filtern…")
        self.filter_edit.setFixedWidth(206)
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.addAction(QIcon(asset("search.svg")), QLineEdit.ActionPosition.LeadingPosition)
        self.filter_edit.textChanged.connect(self._apply_filter)
        self.filter_edit.setToolTip("Filtert alle Ergebnistabellen. Mehrere Begriffe werden UND-verknüpft.")
        corner_layout.addWidget(self.filter_edit)
        self.tabs.setCornerWidget(corner, Qt.Corner.TopRightCorner)

        layout.addWidget(self.tabs, 1)
        self.details = DetailsPanel()
        layout.addWidget(self.details)
        return card

    def _build_findings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        head = QHBoxLayout()
        head.setContentsMargins(4, 8, 4, 0)
        head.setSpacing(6)
        title = QLabel("GEFUNDENE SCHWACHSTELLEN")
        title.setObjectName("FindingsHead")
        head.addWidget(title)
        self.findings_count_label = QLabel("0 Fund(e)")
        self.findings_count_label.setObjectName("FindingsCount")
        head.addWidget(self.findings_count_label)
        head.addStretch(1)
        self.filter_group = QButtonGroup(self)
        self.filter_group.setExclusive(True)
        self.find_chips: dict[str, QPushButton] = {}
        for key in ("all", "critical", "high", "medium", "low", "info"):
            chip = QPushButton(FILTER_LABELS[key])
            chip.setObjectName("FilterChip")
            chip.setCheckable(True)
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setToolTip(
                "Alle Funde anzeigen"
                if key == "all"
                else f"Nur Funde der Stufe {FILTER_LABELS[key]} anzeigen (alle Funde bleiben über „Alle“ sichtbar)"
            )
            self.filter_group.addButton(chip)
            self.find_chips[key] = chip
            chip.clicked.connect(lambda checked, k=key: self._set_finding_filter(k))
            head.addWidget(chip)
        self.find_chips["all"].setChecked(True)
        layout.addLayout(head)

        self.find_empty = EmptyState(
            "Noch keine Schwachstellen",
            "Konfiguriere das Ziel links, wähle Profil und Module und starte den Scan.",
        )
        self.find_stack = QStackedWidget()
        self.find_stack.addWidget(self.find_empty)
        self.find_table = self._make_table(self.find_proxy)
        self.find_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.find_table.customContextMenuRequested.connect(self._find_context_menu)
        self.find_table.selectionModel().currentRowChanged.connect(self._refresh_selection_details)
        self.find_table.doubleClicked.connect(self._on_finding_double_clicked)
        self.find_stack.addWidget(self.find_table)
        self._configure_find_columns()
        layout.addWidget(self.find_stack, 1)
        return page

    def _make_table(self, proxy: Any) -> CopyTable:
        view = CopyTable()
        view.setObjectName("ResultTable")
        view.setModel(proxy)
        view.setSortingEnabled(True)
        view.setAlternatingRowColors(True)
        view.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        view.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        view.setShowGrid(False)
        view.setWordWrap(False)
        view.setTextElideMode(Qt.TextElideMode.ElideRight)
        view.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        view.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setDefaultSectionSize(33)
        view.verticalHeader().setMinimumSectionSize(28)
        view.horizontalHeader().setHighlightSections(False)
        view.horizontalHeader().setSectionsClickable(True)
        view.horizontalHeader().setSortIndicatorShown(True)
        view.horizontalHeader().setStretchLastSection(False)
        view.setHorizontalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        view.setVerticalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        return view

    def _configure_sub_columns(self) -> None:
        header = self.sub_table.horizontalHeader()
        widths = {0: 200, 1: 70, 2: 160, 3: 115, 4: 120, 5: 55, 7: 95}
        for column, width in widths.items():
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
            self.sub_table.setColumnWidth(column, width)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        header.setMinimumSectionSize(50)
        self.sub_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def _configure_rec_columns(self) -> None:
        header = self.rec_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.rec_table.setColumnWidth(0, 78)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.rec_table.setColumnWidth(1, 250)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.rec_table.setColumnWidth(2, 64)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.rec_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def _configure_svc_columns(self) -> None:
        header = self.svc_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.svc_table.setColumnWidth(0, 64)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.svc_table.setColumnWidth(1, 62)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.svc_table.setColumnWidth(2, 140)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.svc_table.setColumnWidth(3, 170)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.svc_table.setColumnWidth(4, 100)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.svc_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def _configure_find_columns(self) -> None:
        header = self.find_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.find_table.setColumnWidth(0, 88)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.find_table.setColumnWidth(1, 56)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.find_table.setColumnWidth(2, 128)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.find_table.setColumnWidth(3, 130)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.find_table.setColumnWidth(5, 125)
        self.find_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def _build_status(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(26, 8, 26, 13)
        layout.setSpacing(7)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.status_dot = QLabel()
        self.status_dot.setObjectName("StatusDot")
        self.status_dot.setFixedSize(8, 8)
        self.status_label = QLabel("BEREIT")
        self.status_label.setObjectName("StatusText")
        self.current_label = QLabel("Bereit für den nächsten Scan")
        self.current_label.setObjectName("StatusMeta")
        self.current_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.current_label.setToolTip("")
        self.toast = QLabel("")
        self.toast.setObjectName("StatusMeta")
        self.toast.setStyleSheet(f"color: {Palette.RED}; font-size: 10px;")
        self.toast.hide()
        self.counts_label = QLabel("—")
        self.counts_label.setObjectName("CountsLabel")
        self.counts_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        row.addWidget(self.status_dot)
        row.addWidget(self.status_label)
        row.addSpacing(4)
        row.addWidget(self.current_label, 1)
        row.addWidget(self.toast)
        row.addWidget(self.counts_label)
        layout.addLayout(row)

        self.progress = QProgressBar()
        self.progress.setObjectName("Progress")
        self.progress.setRange(0, 1000)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        layout.addWidget(self.progress)
        return container

    def _build_export_menu(self) -> QMenu:
        menu = QMenu(self)
        menu.addAction("Subdomains als CSV", lambda: self._export("subs_csv"))
        menu.addAction("Subdomains als JSON", lambda: self._export("subs_json"))
        menu.addSeparator()
        menu.addAction("DNS-Records als CSV", lambda: self._export("rec_csv"))
        menu.addAction("DNS-Records als JSON", lambda: self._export("rec_json"))
        menu.addSeparator()
        menu.addAction("Dienste als CSV", lambda: self._export("svc_csv"))
        menu.addAction("Funde als CSV", lambda: self._export("find_csv"))
        menu.addAction("Funde als JSON", lambda: self._export("find_json"))
        menu.addSeparator()
        menu.addAction("Alles als JSON", lambda: self._export("all_json"))
        menu.addSeparator()
        self.act_txt = menu.addAction("TXT-Bericht (Schwachstellen)", self._export_vuln_txt)
        self.act_pdf = menu.addAction("PDF-Bericht (Schwachstellen)", self._export_vuln_pdf)
        self.act_txt.setEnabled(False)
        self.act_pdf.setEnabled(False)
        return menu

    # ==================================================================
    # Helfer
    # ==================================================================

    @staticmethod
    def _divider() -> QFrame:
        divider = QFrame()
        divider.setObjectName("SideDivider")
        divider.setFixedHeight(1)
        return divider

    @staticmethod
    def _side_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("SideLabel")
        return label

    @staticmethod
    def _hint(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("SideHintSmall")
        label.setWordWrap(True)
        return label

    def _build_shortcuts(self) -> None:
        for sequence, callback in (
            ("Ctrl+Return", self.start_scan),
            ("Ctrl+Enter", self.start_scan),
            ("Ctrl+F", self._focus_filter),
            ("Ctrl+,", self._open_settings),
            ("Escape", self._stop_scan),
        ):
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.activated.connect(callback)
            self._shortcuts.append(shortcut)

    def _restore_geometry(self) -> None:
        restored = False
        if self.cfg.window_geometry:
            try:
                data = base64.b64decode(self.cfg.window_geometry.encode("ascii"))
                restored = self.restoreGeometry(QByteArray(data))
            except Exception:
                restored = False
        if not restored:
            screen = QGuiApplication.primaryScreen()
            available = screen.availableGeometry() if screen else None
            if available:
                width = max(1160, min(1480, available.width() - 90))
                height = max(720, min(920, available.height() - 90))
            else:
                width, height = 1420, 880
            self.resize(width, height)

    # ==================================================================
    # Config ↔ Oberfläche
    # ==================================================================

    def _apply_config_to_controls(self, cfg: Config) -> None:
        self.toggle_recon.setChecked(bool(cfg.recon_enabled))
        self.toggle_vuln.setChecked(bool(cfg.vuln_enabled))
        self.concurrency_slider.setValue(max(5, min(1000, cfg.concurrency)))
        self.concurrency_label.setText(str(self.concurrency_slider.value()))
        for rtype, chip in self.type_chips.items():
            chip.setChecked(rtype in (cfg.record_types or []))
        self.toggle_wildcard.setChecked(cfg.wildcard_filter)
        self.toggle_http.setChecked(cfg.http_probe)
        self.toggle_ct.setChecked(cfg.ct_logs)
        self.toggle_services.setChecked(cfg.service_discovery)
        self._custom_wordlist_path = cfg.wordlist_path
        if cfg.wordlist_mode == "custom":
            self.custom_radio.setChecked(True)
        else:
            self.default_radio.setChecked(True)
        if cfg.wordlist_mode == "custom" and self._custom_wordlist_path:
            self._load_custom_wordlist(self._custom_wordlist_path, announce=False)

        # Vulnerability-Einstellungen
        self._profile_key = cfg.scan_profile if cfg.scan_profile in SCAN_PROFILES else "regular"
        for key, card in self.profile_buttons.items():
            card.blockSignals(True)
            card.setChecked(key == self._profile_key)
            card.blockSignals(False)
        modules = cfg.modules or {}
        for key, card in self.module_buttons.items():
            card.setChecked(bool(modules.get(key, MODULES[key]["default"])))
        self._username_path = cfg.username_path
        self._password_path = cfg.password_path
        self._load_auth_defaults(announce=False)

        self._refresh_wordlist_ui()
        self._update_auth_rows()
        self._update_base_hint()
        if not self.sub_model.rows:
            self._update_header_preview()
        self._update_command_preview()

    def _load_auth_defaults(self, announce: bool = False) -> None:
        defaults = load_default_auth_words("usernames")
        self._usernames = defaults
        self._username_source = "Standard (Top 100)"
        self._username_file = ""
        if self._username_path:
            try:
                words = load_auth_wordlist(self._username_path, "usernames")
                self._usernames = words
                name = Path(self._username_path).name
                self._username_source = f"Eigene Liste ({name})"
                self._username_file = name
            except (OSError, ValueError) as exc:
                if announce:
                    self._append_log("warn", f"Benutzer-Wortliste nicht lesbar: {exc}")
                self._username_path = ""
        defaults_pw = load_default_auth_words("passwords")
        self._passwords = defaults_pw
        self._password_source = "Standard (Top 100)"
        self._password_file = ""
        if self._password_path:
            try:
                words = load_auth_wordlist(self._password_path, "passwords")
                self._passwords = words
                name = Path(self._password_path).name
                self._password_source = f"Eigene Liste ({name})"
                self._password_file = name
            except (OSError, ValueError) as exc:
                if announce:
                    self._append_log("warn", f"Passwort-Wortliste nicht lesbar: {exc}")
                self._password_path = ""

    def _sync_config_from_ui(self) -> None:
        self.cfg.target = self.target_edit.text().strip()
        if self.cfg.target:
            self.cfg.last_target = self.cfg.target
        self.cfg.recon_enabled = self.toggle_recon.isChecked()
        self.cfg.vuln_enabled = self.toggle_vuln.isChecked()
        self.cfg.concurrency = self.concurrency_slider.value()
        self.cfg.record_types = [
            rtype for rtype, chip in self.type_chips.items() if chip.isChecked()
        ]
        self.cfg.wildcard_filter = self.toggle_wildcard.isChecked()
        if self.cfg.wildcard_filter:
            self.cfg.wildcard_check = True
        self.cfg.http_probe = self.toggle_http.isChecked()
        self.cfg.ct_logs = self.toggle_ct.isChecked()
        self.cfg.service_discovery = self.toggle_services.isChecked()
        self.cfg.wordlist_mode = "custom" if self.custom_radio.isChecked() else "default"
        self.cfg.wordlist_path = self._custom_wordlist_path
        self.cfg.scan_profile = self._profile_key
        self.cfg.modules = {key: card.isChecked() for key, card in self.module_buttons.items()}
        self.cfg.username_path = self._username_path
        self.cfg.password_path = self._password_path
        self.cfg.sanitize()

    def _save_config(self) -> None:
        self._sync_config_from_ui()
        try:
            self.cfg.window_geometry = self.saveGeometry().toBase64().data().decode("ascii")
        except Exception:
            pass
        self.cfg.save()

    def _open_settings(self) -> None:
        if self._state in ("running", "paused", "stopping"):
            return
        self._sync_config_from_ui()
        dialog = SettingsDialog(self.cfg, self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.result_config is not None:
            self.cfg = dialog.result_config
            self._apply_config_to_controls(self.cfg)
            self.cfg.save()
            self._append_log("info", "Erweiterte Einstellungen übernommen.")

    # ==================================================================
    # Sidebar-Ereignisse
    # ==================================================================

    def _on_scope_changed(self, checked: bool = False) -> None:
        _ = checked
        self._apply_scope_state()
        if self._state == "idle" and not self.sub_model.rows and not self.rec_model.rows and not self.find_model.rows:
            self._update_header_preview()
        self._update_base_hint()

    def _apply_scope_state(self) -> None:
        if not hasattr(self, "toggle_recon"):
            return
        idle = self._state not in ("running", "paused", "stopping")
        recon_on = idle and self.toggle_recon.isChecked()
        vuln_on = idle and self.toggle_vuln.isChecked()
        self.toggle_recon.setEnabled(idle)
        self.toggle_vuln.setEnabled(idle)
        self.target_edit.setEnabled(idle)
        for widget in self._recon_widgets:
            widget.setEnabled(recon_on)
        for widget in self._vuln_widgets:
            widget.setEnabled(vuln_on)
        self.command_preview.setEnabled(vuln_on)

    def _on_target_changed(self, text: str) -> None:
        _ = text
        self._update_base_hint()
        self._update_command_preview()
        if (
            self._state == "idle"
            and not self.sub_model.rows
            and not self.rec_model.rows
            and not self.find_model.rows
        ):
            self._update_header_preview()

    def _update_header_preview(self) -> None:
        if self.sub_model.rows or self.rec_model.rows or self.find_model.rows:
            return
        raw = self.target_edit.text().strip()
        if raw:
            try:
                info = parse_target(raw)
            except ValueError:
                try:
                    target = normalize_target(raw)
                except TargetError:
                    self.host_title.setText("ARGUS 2.0")
                    self.host_title.setToolTip("")
                    self.header_sub.setText("DNS-Records, Subdomains und Schwachstellen in einer Oberfläche")
                    return
                self.host_title.setText(target.host)
                self.host_title.setToolTip(target.raw)
                profile = SCAN_PROFILES[self._profile_key]["label"]
                modules = sum(1 for card in self.module_buttons.values() if card.isChecked())
                self.header_sub.setText(
                    f"Vulnerability-Scan · Profil: {profile} · {modules} Modul(e)"
                )
                return
            base = self._safe_base(info)
            if self.toggle_vuln.isChecked():
                profile = SCAN_PROFILES[self._profile_key]["label"]
                self.header_sub.setText(
                    f"Basis-Domain: {base} · Wordlist: {self._wordlist_count_for_header()} · Nmap: {profile}"
                )
            else:
                self.header_sub.setText(
                    f"Basis-Domain: {base} · Wordlist: {self._wordlist_count_for_header()}"
                )
            self.host_title.setText(info.host)
            self.host_title.setToolTip(info.url)
        else:
            self.host_title.setText("ARGUS 2.0")
            self.host_title.setToolTip("")
            self.header_sub.setText("DNS-Records, Subdomains und Schwachstellen in einer Oberfläche")

    def _safe_base(self, info: Any) -> str:
        try:
            return derive_base_domain(info.host, clean_base_override(self.cfg.base_override))
        except ValueError:
            return derive_base_domain(info.host)

    def _update_base_hint(self) -> None:
        raw = self.target_edit.text().strip()
        if not raw:
            self.base_hint.setText("Basis: —")
            _color_label(self.base_hint)
            return
        try:
            info = parse_target(raw)
        except ValueError:
            try:
                normalize_target(raw)
            except TargetError:
                self.base_hint.setText("Basis: ungültige URL")
                _color_label(self.base_hint, Palette.RED)
                return
            self.base_hint.setText("Basis: — (keine Domain)")
            self.base_hint.setToolTip("Für DNS-Recon wird eine Domain benötigt (z. B. example.com).")
            _color_label(self.base_hint, Palette.MUTED)
            return
        base = self._safe_base(info)
        suffix = " · Override" if self.cfg.base_override.strip() else ""
        self.base_hint.setText(f"Basis: {base}{suffix}")
        self.base_hint.setToolTip(f"Subdomains werden unter {base} gesucht.")
        _color_label(self.base_hint)

    def _on_profile_toggled(self, key: str, checked: bool) -> None:
        if not checked:
            return
        self._profile_key = key
        self._update_command_preview()
        if (
            self._state == "idle"
            and not self.sub_model.rows
            and not self.rec_model.rows
            and not self.find_model.rows
        ):
            self._update_header_preview()

    def _update_command_preview(self) -> None:
        if not hasattr(self, "command_preview"):
            return
        raw = self.target_edit.text().strip() if hasattr(self, "target_edit") else ""
        target_display = "{target}"
        if raw:
            try:
                target_display = normalize_target(raw).host
            except TargetError:
                target_display = raw if len(raw) <= 44 else raw[:41] + "…"
        self.command_preview.setText(profile_command_preview(self._profile_key, target_display))
        profile = SCAN_PROFILES[self._profile_key]
        operational = ["--stats-every 5s", "-oX -"]
        if profile.get("host_timeout"):
            operational.insert(0, f"--host-timeout {profile['host_timeout']} (UDP-Schutz)")
        self.command_preview.setToolTip(
            "Nmap-Basisbefehl des Profils (Argumentliste, kein shell=True): " + " ".join(operational)
        )

    def _on_concurrency_changed(self, value: int) -> None:
        self.concurrency_label.setText(str(value))
        self.cfg.concurrency = value

    def _set_all_types(self, checked: bool) -> None:
        for chip in self.type_chips.values():
            chip.setChecked(checked)

    def _on_wordlist_mode_changed(self) -> None:
        if not hasattr(self, "default_radio"):
            return
        self.cfg.wordlist_mode = "custom" if self.custom_radio.isChecked() else "default"
        self._refresh_wordlist_ui()
        self._update_header_preview()

    def _choose_wordlist(self) -> None:
        start_dir = (
            str(Path(self._custom_wordlist_path).expanduser().parent)
            if self._custom_wordlist_path
            else str(Path.home())
        )
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Wordlist auswählen",
            start_dir,
            "Wordlists (*.txt *.lst *.csv *.wordlist);;Alle Dateien (*)",
        )
        if not path:
            return
        self._custom_wordlist_path = path
        self.custom_radio.setChecked(True)
        self.cfg.wordlist_path = path
        if self._load_custom_wordlist(path, announce=True):
            self._append_log(
                "info",
                f"Eigene Wordlist geladen: {Path(path).name} ({_fmt(len(self._custom_words or []))} Namen).",
            )
        self._refresh_wordlist_ui()
        self._update_header_preview()

    def _load_custom_wordlist(self, path: str, announce: bool = False) -> bool:
        try:
            words = load_wordlist(path)
        except (OSError, ValueError) as exc:
            self._custom_words = None
            self._custom_words_error = str(exc)
            if announce:
                QMessageBox.warning(self, "Wordlist nicht lesbar", str(exc))
            return False
        if not words:
            self._custom_words = None
            self._custom_words_error = "Keine gültigen Einträge gefunden."
            if announce:
                QMessageBox.warning(self, "Wordlist leer", "Die Datei enthält keine gültigen Subdomain-Namen.")
            return False
        self._custom_words = words
        self._custom_words_error = ""
        return True

    def _refresh_wordlist_ui(self) -> None:
        if not hasattr(self, "wordlist_path_edit"):
            return
        custom = self.custom_radio.isChecked()
        running = self._state in ("running", "paused", "stopping")
        recon_on = (not running) and self.toggle_recon.isChecked()
        self.wordlist_browse.setEnabled(custom and recon_on)
        self.wordlist_path_edit.setEnabled(recon_on)
        self.default_radio.setEnabled(recon_on)
        self.custom_radio.setEnabled(recon_on)
        self.wordlist_count.setEnabled(recon_on)
        if custom:
            path = self._custom_wordlist_path
            self.wordlist_path_edit.setText(self._short_path(path) if path else "")
            self.wordlist_path_edit.setToolTip(path or "Keine Wordlist gewählt.")
            if not path:
                self.wordlist_count.setText("Keine Datei")
                _color_label(self.wordlist_count, Palette.RED)
            elif self._custom_words is not None:
                self.wordlist_count.setText(f"{_fmt(len(self._custom_words))} Namen")
                _color_label(self.wordlist_count)
            else:
                self.wordlist_count.setText("Datei fehlt")
                _color_label(self.wordlist_count, Palette.RED)
        else:
            self.wordlist_path_edit.setText("wordlists/top1000.txt")
            self.wordlist_path_edit.setToolTip(str(DEFAULT_WORDLIST))
            if self._default_words:
                self.wordlist_count.setText(f"{_fmt(len(self._default_words))} Namen")
                _color_label(self.wordlist_count)
            else:
                self.wordlist_count.setText("fehlt")
                _color_label(self.wordlist_count, Palette.RED)

    @staticmethod
    def _short_path(path: str) -> str:
        parts = Path(path).parts
        if len(parts) <= 3:
            return path
        return "…/" + "/".join(parts[-2:])

    def _wordlist_count_for_header(self) -> str:
        if self.custom_radio.isChecked():
            if self._custom_words:
                return f"{_fmt(len(self._custom_words))} (eigene)"
            return "eigene Wordlist"
        return _fmt(len(self._default_words)) if self._default_words else "—"

    # ------------------------------------------------------------------
    # Auth-Wortlisten (ARGUS)
    # ------------------------------------------------------------------

    def _update_auth_rows(self) -> None:
        if not hasattr(self, "username_row"):
            return
        self.username_row.set_state(
            f"{'Eigene Liste' if self._username_file else 'Standard'} · {len(self._usernames)}",
            (
                f"{self._username_file} · {len(self._usernames)} Einträge · überschreibt Standard"
                if self._username_file
                else "Top 100 · integrierte Standardliste"
            ),
            bool(self._username_file),
        )
        self.password_row.set_state(
            f"{'Eigene Liste' if self._password_file else 'Standard'} · {len(self._passwords)}",
            (
                f"{self._password_file} · {len(self._passwords)} Einträge · überschreibt Standard"
                if self._password_file
                else "Top 100 · integrierte Standardliste"
            ),
            bool(self._password_file),
        )

    def _load_auth_wordlist(self, kind: str) -> None:
        title = "Benutzer-Wortliste laden" if kind == "usernames" else "Passwort-Wortliste laden"
        filename, _ = QFileDialog.getOpenFileName(
            self,
            title,
            str(Path.home()),
            "Wortlisten (*.txt *.lst *.dic *.wordlist);;Alle Dateien (*)",
        )
        if not filename:
            return
        path = Path(filename)
        try:
            words = load_auth_wordlist(path, kind)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Wortliste nicht lesbar", f"Die Datei konnte nicht geladen werden:\n{exc}")
            return
        if kind == "usernames":
            self._usernames = words
            self._username_source = f"Eigene Liste ({path.name})"
            self._username_file = path.name
            self._username_path = str(path)
        else:
            self._passwords = words
            self._password_source = f"Eigene Liste ({path.name})"
            self._password_file = path.name
            self._password_path = str(path)
        self._update_auth_rows()
        self._append_log("info", f"{title}: {path.name} ({_fmt(len(words))} Einträge).")

    def _reset_auth_wordlist(self, kind: str) -> None:
        defaults = load_default_auth_words("usernames" if kind == "usernames" else "passwords")
        if not defaults:
            QMessageBox.warning(
                self,
                "Standardliste fehlt",
                "Die integrierte Top-100-Standardliste konnte nicht geladen werden.",
            )
            return
        if kind == "usernames":
            self._usernames = defaults
            self._username_source = "Standard (Top 100)"
            self._username_file = ""
            self._username_path = ""
        else:
            self._passwords = defaults
            self._password_source = "Standard (Top 100)"
            self._password_file = ""
            self._password_path = ""
        self._update_auth_rows()

    # ==================================================================
    # Scan-Steuerung
    # ==================================================================

    def _collect_record_types(self) -> list[str]:
        return [rtype for rtype, chip in self.type_chips.items() if chip.isChecked()]

    def _wordlist_for_start(self) -> list[str] | None:
        if self.custom_radio.isChecked():
            if not self._custom_wordlist_path:
                QMessageBox.warning(
                    self,
                    "Keine Wordlist",
                    "Bitte eine eigene Wordlist auswählen oder die Top-1000-Liste aktivieren.",
                )
                self._choose_wordlist()
                return None
            if not self._load_custom_wordlist(self._custom_wordlist_path, announce=True):
                return None
            return list(self._custom_words or [])
        if not self._default_words:
            QMessageBox.warning(
                self,
                "Standard-Wordlist fehlt",
                f"Die Datei\n{DEFAULT_WORDLIST}\nkonnte nicht geladen werden.",
            )
            return None
        return list(self._default_words)

    def start_scan(self) -> None:
        if self._state in ("running", "paused", "stopping"):
            return
        raw = self.target_edit.text().strip()
        self._sync_config_from_ui()
        do_recon = self.toggle_recon.isChecked()
        do_vuln = self.toggle_vuln.isChecked()
        if not do_recon and not do_vuln:
            QMessageBox.warning(
                self,
                "Kein Scan-Bereich",
                "Bitte mindestens einen Bereich aktivieren: „DNS- & Subdomain-Recon“ oder „Vulnerability-Scan (Nmap)“.",
            )
            return
        if not raw:
            QMessageBox.warning(self, "Ziel prüfen", "Bitte eine URL, einen Hostnamen oder eine IP-Adresse angeben.")
            self.target_edit.setFocus()
            return

        # --- Ziel prüfen ---------------------------------------------------
        vuln_target = None
        if do_vuln:
            try:
                vuln_target = normalize_target(raw)
            except TargetError as exc:
                QMessageBox.warning(self, "Ziel prüfen", str(exc))
                self.target_edit.setFocus()
                self.target_edit.selectAll()
                return

        info = None
        base = ""
        record_types: list[str] = []
        wordlist: list[str] = []
        nameservers: list[str] = []
        http_ports: list[int] = []
        if do_recon:
            try:
                info = parse_target(raw)
            except ValueError as exc:
                if do_vuln:
                    message = (
                        f"{exc}\n\nDer DNS-Recon benötigt eine Domain (z. B. example.com). "
                        "Deaktiviere „DNS- & Subdomain-Recon“, um nur den Vulnerability-Scan "
                        "für diese Adresse auszuführen."
                    )
                else:
                    message = str(exc)
                QMessageBox.warning(self, "Ziel prüfen", message)
                self.target_edit.setFocus()
                self.target_edit.selectAll()
                return
            record_types = self._collect_record_types()
            if not record_types:
                QMessageBox.warning(self, "Keine Record-Typen", "Bitte mindestens einen DNS-Typ auswählen.")
                return
            base = derive_base_domain(info.host)
            if self.cfg.base_override.strip():
                try:
                    base = clean_base_override(self.cfg.base_override)
                except ValueError as exc:
                    QMessageBox.warning(
                        self,
                        "Basis-Domain prüfen",
                        f"{exc}\n\nEs wird die automatisch erkannte Basis verwendet.",
                    )
                    base = derive_base_domain(info.host)
            wordlist = self._wordlist_for_start()
            if wordlist is None:
                return
            try:
                nameservers = self.cfg.resolver_ips()
                http_ports = self.cfg.http_ports()
            except ValueError as exc:
                QMessageBox.warning(self, "Einstellungen prüfen", str(exc))
                return

        # --- Root-Prüfung für den Vulnerability-Scan ------------------------
        vuln_skipped = False
        if do_vuln and os.geteuid() != 0:
            if do_recon:
                box = QMessageBox(self)
                box.setIcon(QMessageBox.Icon.Warning)
                box.setWindowTitle("Root-Rechte erforderlich")
                box.setText("Der Vulnerability-Scan benötigt Root-Rechte.")
                box.setInformativeText(
                    "Nmap nutzt für SYN- und UDP-Scans geschützte Rohsockets. Starte ARGUS 2.0 "
                    "für den Vulnerability-Scan mit sudo (z. B. sudo ./run.sh).\n\n"
                    "Du kannst jetzt nur den DNS-Recon starten."
                )
                recon_only_button = box.addButton("Nur DNS-Recon starten", QMessageBox.ButtonRole.AcceptRole)
                box.addButton("Abbrechen", QMessageBox.ButtonRole.RejectRole)
                box.setDefaultButton(recon_only_button)
                box.exec()
                if box.clickedButton() is not recon_only_button:
                    return
                do_vuln = False
                vuln_skipped = True
            else:
                QMessageBox.warning(
                    self,
                    "Root-Rechte erforderlich",
                    "Der Vulnerability-Scan benötigt Root-Rechte (Nmap SYN/UDP, geschützte Rohsockets).\n\n"
                    "Bitte ARGUS 2.0 mit sudo starten:\n\n    sudo ./run.sh",
                )
                return

        if do_vuln and (not self._usernames or not self._passwords):
            QMessageBox.warning(
                self,
                "Wortlisten fehlen",
                "Benutzer- und Passwortliste dürfen nicht leer sein. Bitte eigene Listen prüfen "
                "oder Standardlisten wiederherstellen.",
            )
            return

        # --- Einstellungen bauen -------------------------------------------
        settings: ScanSettings | None = None
        if do_recon and info is not None:
            try:
                settings = ScanSettings(
                    host=info.host,
                    base=base,
                    record_types=record_types,
                    wordlist=wordlist,
                    nameservers=nameservers,
                    custom_names=parse_name_list(self.cfg.extra_names),
                    timeout=self.cfg.timeout,
                    retries=self.cfg.retries,
                    concurrency=self.cfg.concurrency,
                    rate_limit=self.cfg.rate_limit,
                    service_discovery=self.cfg.service_discovery,
                    dkim_selectors=self.cfg.dkim_selector_list(),
                    axfr=self.cfg.axfr,
                    wildcard_check=self.cfg.wildcard_check or self.cfg.wildcard_filter,
                    wildcard_filter=self.cfg.wildcard_filter,
                    ct_logs=self.cfg.ct_logs,
                    ct_timeout=self.cfg.ct_timeout,
                    recursion_depth=self.cfg.recursion_depth,
                    permutations=self.cfg.permutations,
                    http_probe=self.cfg.http_probe,
                    http_schemes=self.cfg.http_schemes or ["https", "http"],
                    http_ports=http_ports,
                    http_timeout=self.cfg.http_timeout,
                    http_verify=self.cfg.http_verify_tls,
                    follow_redirects=self.cfg.http_follow_redirects,
                    probe_concurrency=self.cfg.probe_concurrency,
                )
            except (TypeError, ValueError) as exc:
                QMessageBox.warning(self, "Scan nicht möglich", str(exc))
                return

        request: ScanRequest | None = None
        if do_vuln and vuln_target is not None:
            modules = {key: bool(card.isChecked()) for key, card in self.module_buttons.items()}
            request = ScanRequest(
                target=vuln_target,
                profile_key=self._profile_key,
                modules=modules,
                usernames=list(self._usernames),
                passwords=list(self._passwords),
                username_source=self._username_source,
                password_source=self._password_source,
            )

        # --- Oberfläche zurücksetzen ---------------------------------------
        self._do_recon = do_recon
        self._do_vuln = do_vuln
        self._current_target = info.host if info is not None else (vuln_target.host if vuln_target else raw)
        self._base = base
        self._had_error = False
        self._pending_summary = None
        self._pending_vuln_result = None
        self._vuln_result = None
        self._vuln_error = ""
        self._last_summary = None
        self._last_stats = {}
        self._findings_all = []
        self._services = []
        self._find_key = "all"
        self._find_chips_reset()
        self._vuln_percent = 0
        self._vuln_stage = "BEREIT"
        self._vuln_detail = ""
        self._recon_frac = 0.0
        self._recon_counts = "—"
        self._active_parts = set()
        self._recon_paused = False

        self.cfg.remember_target(raw)
        self.cfg.save()

        self.sub_model.clear()
        self.rec_model.clear()
        self.svc_model.clear()
        self.find_model.clear()
        self.details.clear()
        self.filter_edit.clear()
        self.svc_proxy.set_terms("")
        self.find_proxy.set_terms("")
        self.find_proxy.set_severity("all")
        if self.cfg.clear_log_on_start:
            self.log_view.clear()
        self.progress.setValue(0)
        self.counts_label.setText("—")
        self.toast.hide()
        self._refresh_counts()
        self.tabs.setCurrentIndex(0)

        parts_text = []
        if do_recon and info is not None:
            parts_text.append(f"DNS-Recon ({len(record_types)} Record-Typen · {_fmt(len(wordlist))} Namen)")
        if do_vuln and vuln_target is not None:
            parts_text.append(
                f"Vulnerability-Scan ({SCAN_PROFILES[self._profile_key]['label']} · "
                f"{sum(1 for c in self.module_buttons.values() if c.isChecked())} Modul(e))"
            )
        self.host_title.setText(self._current_target)
        self.host_title.setToolTip(raw)
        self.header_sub.setText(" · ".join(parts_text))
        self._append_log("info", f"Scan gestartet: {self._current_target} · " + " · ".join(parts_text))
        if vuln_skipped:
            self._append_log(
                "warn",
                "Vulnerability-Scan ohne Root-Rechte übersprungen · es wird nur DNS-Recon ausgeführt.",
            )

        self._events = queue.Queue()
        self._control = ScanControl() if settings is not None else None
        self._runner = (
            ScanRunner(settings, self._control, self._events) if settings is not None and self._control else None
        )
        self._vuln_runner = VulnRunner(request, self._events, require_root=True) if request is not None else None
        if self._runner is not None:
            self._active_parts.add("recon")
        if self._vuln_runner is not None:
            self._active_parts.add("vuln")
        self._timer.start()
        self._set_state("running")
        self.current_label.setText("Starte Scan …")
        self.current_label.setToolTip("")
        if self._runner is not None:
            self._runner.start()
        if self._vuln_runner is not None:
            self._vuln_runner.start()

    def _find_chips_reset(self) -> None:
        if hasattr(self, "find_chips"):
            self.find_chips["all"].setChecked(True)

    def _toggle_pause(self) -> None:
        if self._control is None or "recon" not in self._active_parts or self._state not in ("running", "paused"):
            return
        paused = self._control.toggle_pause()
        self._recon_paused = paused
        self._set_state("paused" if paused else "running")
        suffix = " Der Vulnerability-Scan läuft weiter." if "vuln" in self._active_parts else ""
        self._append_log(
            "info",
            ("DNS-Recon pausiert. Laufende Abfragen werden noch beendet." + suffix)
            if paused
            else "DNS-Recon fortgesetzt.",
        )

    def _stop_scan(self) -> None:
        if self._state not in ("running", "paused"):
            return
        if self._control is not None:
            self._control.stop()
        if self._vuln_runner is not None:
            self._vuln_runner.cancel()
        self._set_state("stopping")
        self.current_label.setText("Laufende Abfragen werden beendet …")
        self._append_log("warn", "Abbruch angefordert. Laufende Abfragen und Nmap-Prozesse werden beendet.")

    # ==================================================================
    # Ereignisse und Status
    # ==================================================================

    def _drain_events(self) -> None:
        if self._events is None:
            return
        handled = 0
        added_subs = False
        added_records = False
        added_findings = False
        added_services = False
        probe_updates: list[dict[str, Any]] = []
        summary_seen = False
        vuln_finished_seen = False
        vuln_error_seen = False

        self.sub_proxy.setDynamicSortFilter(False)
        self.rec_proxy.setDynamicSortFilter(False)
        self.svc_proxy.setDynamicSortFilter(False)
        self.find_proxy.setDynamicSortFilter(False)
        try:
            while handled < 800:
                try:
                    kind, payload = self._events.get_nowait()
                except queue.Empty:
                    break
                handled += 1
                if kind == "subdomain":
                    self.sub_model.add_result(payload)
                    added_subs = True
                elif kind == "record":
                    self.rec_model.add_record(payload)
                    added_records = True
                elif kind == "probe":
                    probe_updates.append(payload)
                elif kind == "log":
                    self._append_log(payload.get("level", "info"), payload.get("message", ""))
                elif kind == "progress":
                    self._last_stats = payload.get("stats") or self._last_stats
                    self._update_recon_progress(payload)
                elif kind == "started":
                    self.header_sub.setText(
                        f"Basis-Domain: {payload.get('base', self._base)} · "
                        f"{_fmt(len(payload.get('nameservers') or []))} Nameserver · "
                        f"{_fmt(payload.get('wordlist_size', 0))} Namen"
                    )
                elif kind == "error":
                    self._had_error = True
                    self._append_log("error", str(payload))
                elif kind == "finished":
                    self._pending_summary = payload if isinstance(payload, dict) else {}
                    summary_seen = True
                elif kind == "vuln_log":
                    data = payload if isinstance(payload, dict) else {}
                    self._append_log(str(data.get("level", "info")), str(data.get("message", "")))
                elif kind == "vuln_progress":
                    data = payload if isinstance(payload, dict) else {}
                    self._vuln_percent = int(data.get("percent", 0) or 0)
                    self._vuln_stage = str(data.get("stage", ""))
                    self._vuln_detail = str(data.get("detail", ""))
                    self._update_vuln_status()
                elif kind == "vuln_finding":
                    if isinstance(payload, Finding):
                        self._findings_all.append(payload)
                        self.find_model.add_finding(payload)
                        added_findings = True
                elif kind == "vuln_services":
                    services = payload if isinstance(payload, list) else []
                    self._services = list(services)
                    self.svc_model.set_services(self._services)
                    added_services = True
                elif kind == "vuln_finished":
                    self._pending_vuln_result = payload if isinstance(payload, ScanResult) else None
                    vuln_finished_seen = True
                elif kind == "vuln_error":
                    self._had_error = True
                    self._vuln_error = str(payload)
                    vuln_error_seen = True
                    self._append_log("error", f"Vulnerability-Scan: {payload}")
        finally:
            self.sub_proxy.setDynamicSortFilter(True)
            self.rec_proxy.setDynamicSortFilter(True)
            self.svc_proxy.setDynamicSortFilter(True)
            self.find_proxy.setDynamicSortFilter(True)

        for update in probe_updates:
            self.sub_model.update_probe(update.get("host", ""), update.get("http"))
        if added_subs or added_records or added_findings or added_services or probe_updates:
            if added_subs:
                self.sub_table.sortByColumn(
                    self.sub_table.horizontalHeader().sortIndicatorSection(),
                    self.sub_table.horizontalHeader().sortIndicatorOrder(),
                )
            if added_records:
                self.rec_table.sortByColumn(
                    self.rec_table.horizontalHeader().sortIndicatorSection(),
                    self.rec_table.horizontalHeader().sortIndicatorOrder(),
                )
            if added_services:
                self.svc_table.sortByColumn(
                    self.svc_table.horizontalHeader().sortIndicatorSection(),
                    self.svc_table.horizontalHeader().sortIndicatorOrder(),
                )
            if added_findings:
                self.find_table.sortByColumn(
                    self.find_table.horizontalHeader().sortIndicatorSection(),
                    self.find_table.horizontalHeader().sortIndicatorOrder(),
                )
            self._refresh_counts()
            if probe_updates:
                self._refresh_selection_details()

        if vuln_finished_seen:
            self._vuln_percent = 100
            self._vuln_result = self._pending_vuln_result
            self._pending_vuln_result = None
            self._vuln_error = ""
            self._part_finished("vuln")
        elif vuln_error_seen:
            self._vuln_result = None
            self._part_finished("vuln")

        if summary_seen:
            self._recon_frac = 1.0
            self._last_summary = self._pending_summary
            self._pending_summary = None
            self._part_finished("recon")

        if not self._active_parts:
            return

        # Sicherheitsnetz: Thread beendet, aber kein Abschlussereignis erhalten.
        if (
            self._events is not None
            and self._events.empty()
            and self._state in ("running", "paused", "stopping")
        ):
            if self._runner is not None and "recon" in self._active_parts and not self._runner.is_alive:
                self._had_error = True
                self._append_log("error", "Der Recon-Thread wurde unerwartet beendet.")
                self._part_finished("recon")
            if (
                self._vuln_runner is not None
                and "vuln" in self._active_parts
                and not self._vuln_runner.is_alive
            ):
                self._had_error = True
                self._vuln_error = self._vuln_error or "Der Vulnerability-Thread wurde unerwartet beendet."
                self._append_log("error", self._vuln_error)
                self._part_finished("vuln")

    def _part_finished(self, part: str) -> None:
        if part not in self._active_parts:
            return
        self._active_parts.discard(part)
        self._update_counts_label()
        self._update_combined_progress()
        self._refresh_counts()
        if not self._active_parts:
            self._finalize_scan()

    def _update_recon_progress(self, payload: dict[str, Any]) -> None:
        done = int(payload.get("done", 0) or 0)
        total = max(1, int(payload.get("total", 1) or 1))
        self._recon_frac = max(0.0, min(1.0, done / total))
        self._recon_counts = f"{_fmt(done)} / {_fmt(total)}"
        phase = str(payload.get("phase", ""))
        current = str(payload.get("current", "") or "")
        text = phase
        if current:
            text = f"{phase} · {current}"
        if len(text) > 110:
            text = text[:107] + "…"
        self._update_counts_label()
        self._update_combined_progress()
        if self._state == "paused":
            if "vuln" not in self._active_parts:
                self.current_label.setText("Pausiert")
            return
        if text:
            self.current_label.setText(text)
            self.current_label.setToolTip(f"{phase} · {current}" if current else phase)
        if isinstance(payload.get("stats"), dict):
            self._last_stats = payload["stats"]

    def _update_vuln_status(self) -> None:
        self._update_counts_label()
        self._update_combined_progress()
        if self._state == "paused":
            return
        if self._vuln_stage:
            text = self._vuln_stage
            if self._vuln_detail:
                text = f"{self._vuln_stage} · {self._vuln_detail}"
            if len(text) > 110:
                text = text[:107] + "…"
            self.current_label.setText(text)
            self.current_label.setToolTip(f"{self._vuln_stage} · {self._vuln_detail}".strip(" ·"))

    def _update_counts_label(self) -> None:
        if not hasattr(self, "counts_label"):
            return
        parts: list[str] = []
        if self._do_recon:
            parts.append(self._recon_counts)
        if self._do_vuln:
            parts.append(f"VULN {self._vuln_percent}%")
        self.counts_label.setText("  ·  ".join(parts) if parts else "—")

    def _update_combined_progress(self) -> None:
        if not hasattr(self, "progress"):
            return
        if self._do_recon and self._do_vuln:
            value = (self._recon_frac + self._vuln_percent / 100.0) / 2.0
        elif self._do_vuln:
            value = self._vuln_percent / 100.0
        else:
            value = self._recon_frac
        if self._state in ("running", "paused"):
            self.progress.setValue(max(0, min(1000, int(value * 1000))))

    def _finalize_scan(self) -> None:
        self._timer.stop()
        self._pending_summary = None
        summary = self._last_summary or {}
        recon_stopped = bool(summary.get("stopped"))
        vuln_cancelled = bool(self._vuln_result is not None and getattr(self._vuln_result, "cancelled", False))
        recon_error = summary.get("error")
        vuln_failed = bool(self._vuln_error) and self._vuln_result is None
        stopped = self._state == "stopping" or recon_stopped or vuln_cancelled

        if summary.get("error"):
            self._append_log("error", str(summary["error"]))
            self._had_error = True

        if stopped and not vuln_failed:
            self._set_state("stopped")
            self.current_label.setText("Scan abgebrochen")
            self.current_label.setToolTip("")
        elif recon_error or vuln_failed:
            self._set_state("error")
            message = str(recon_error or self._vuln_error)
            self.current_label.setText("Scan mit Fehler beendet")
            self.current_label.setToolTip(message)
        else:
            self._set_state("done")
            parts = [
                f"{_fmt(self.sub_model.rowCount())} Treffer",
                f"{_fmt(self.sub_model.live_count())} live",
                f"{_fmt(self.rec_model.rowCount())} Records",
            ]
            if self._do_vuln:
                parts.append(f"{_fmt(self.svc_model.rowCount())} Dienste")
                parts.append(f"{_fmt(len(self._findings_all))} Funde")
            self.current_label.setText(" · ".join(parts))
            self.current_label.setToolTip("")
            self.progress.setValue(1000)

        if isinstance(summary.get("filtered"), int):
            self._last_stats["filtered"] = summary["filtered"]
        if isinstance(summary.get("errors"), int):
            self._last_stats["errors"] = summary["errors"]

        duration = summary.get("duration")
        if duration is None and self._vuln_result is not None:
            duration = self._vuln_result.duration_seconds
        if isinstance(duration, (int, float)) and self._current_target:
            extra = ""
            if self._do_vuln:
                extra = f" · {_fmt(self.svc_model.rowCount())} Dienste · {_fmt(len(self._findings_all))} Funde"
            base_part = f"Basis-Domain: {self._base} · " if self._base else ""
            self.header_sub.setText(
                f"{base_part}{_fmt(self.sub_model.rowCount())} Treffer · "
                f"{_fmt(self.rec_model.rowCount())} Records{extra} · {float(duration):.1f}s"
            )

        self._refresh_counts()
        self._refresh_selection_details()

        if self.cfg.auto_export and not self._had_error and (
            self.sub_model.rows or self.rec_model.rows or self._findings_all
        ):
            self._auto_export()

        self.cfg.save()
        if self._runner is not None:
            self._runner.join(0.2)
        if self._vuln_runner is not None:
            self._vuln_runner.join(0.2)

    def _set_state(self, state: str) -> None:
        self._state = state
        badge_map = {
            "idle": ("idle", "BEREIT"),
            "running": ("running", "LÄUFT"),
            "paused": ("paused", "PAUSIERT"),
            "stopping": ("running", "STOPPT"),
            "done": ("done", "FERTIG"),
            "stopped": ("idle", "GESTOPPT"),
            "error": ("error", "FEHLER"),
        }
        badge_state, badge_text = badge_map.get(state, ("idle", state.upper()))
        self.badge.set_state(badge_state, badge_text)
        self.status_label.setText(
            {
                "idle": "BEREIT",
                "running": "LÄUFT",
                "paused": "PAUSIERT",
                "stopping": "STOPPT",
                "done": "FERTIG",
                "stopped": "ABGEBROCHEN",
                "error": "FEHLER",
            }.get(state, state.upper())
        )
        running = state in ("running", "paused", "stopping")
        self._apply_scope_state()
        self.start_button.setEnabled(not running)
        self.start_button.setText("SCAN LÄUFT …" if running else "SCAN STARTEN")
        can_pause = state in ("running", "paused") and "recon" in self._active_parts and self._control is not None
        self.pause_button.setEnabled(can_pause)
        self.pause_button.setText("FORTSETZEN" if state == "paused" else "PAUSE")
        self.stop_button.setEnabled(state in ("running", "paused"))
        self.settings_button.setEnabled(not running)
        self._refresh_wordlist_ui()
        self.progress.setVisible(state != "idle")

        dot_state = {
            "running": "running",
            "paused": "paused",
            "stopping": "running",
            "done": "done",
            "error": "error",
        }.get(state, "idle")
        self.status_dot.setProperty("state", dot_state)
        style = self.status_dot.style()
        style.unpolish(self.status_dot)
        style.polish(self.status_dot)
        self.status_dot.update()

    def _refresh_counts(self) -> None:
        if not hasattr(self, "stat_subs"):
            return
        subs = self.sub_model.rowCount()
        live = self.sub_model.live_count()
        records = self.rec_model.rowCount()
        services = self.svc_model.rowCount()
        findings_total = len(self._findings_all)
        critical = sum(1 for f in self._findings_all if f.severity == "critical")
        self.stat_subs.set_value(subs)
        self.stat_live.set_value(live)
        self.stat_records.set_value(records)
        self.stat_services.set_value(services)
        self.stat_findings.set_value(findings_total)
        self.stat_critical.set_value(critical)
        self.sub_stack.setCurrentIndex(1 if subs else 0)
        self.rec_stack.setCurrentIndex(1 if records else 0)
        self.svc_stack.setCurrentIndex(1 if services else 0)
        self.tabs.setTabText(0, f"Subdomains · {_fmt(subs)}")
        self.tabs.setTabText(1, f"DNS-Records · {_fmt(records)}")
        self.tabs.setTabText(2, f"Dienste · {_fmt(services)}")
        self.tabs.setTabText(3, f"Funde · {_fmt(findings_total)}")
        self.tabs.setTabText(4, "Protokoll")
        self._update_findings_header()
        self._update_findings_empty()
        has_data = bool(subs or records or services or findings_total)
        self.export_button.setEnabled(has_data)
        if hasattr(self, "act_txt"):
            self.act_txt.setEnabled(self._vuln_result is not None)
            self.act_pdf.setEnabled(self._vuln_result is not None)

    def _update_findings_header(self) -> None:
        if not hasattr(self, "findings_count_label"):
            return
        total = len(self._findings_all)
        if self._find_key == "all":
            self.findings_count_label.setText(f"{_fmt(total)} Fund(e)")
        else:
            shown = sum(1 for f in self._findings_all if f.severity == self._find_key)
            label = FILTER_LABELS.get(self._find_key, self._find_key)
            self.findings_count_label.setText(f"{_fmt(shown)} / {_fmt(total)} · {label}")

    def _update_findings_empty(self) -> None:
        if not hasattr(self, "find_stack"):
            return
        total = len(self._findings_all)
        shown = self.find_proxy.rowCount()
        if shown:
            self.find_stack.setCurrentIndex(1)
            return
        self.find_stack.setCurrentIndex(0)
        if total == 0:
            running = self._state in ("running", "paused", "stopping")
            if running and self._do_vuln:
                self.find_empty.set_text(
                    "Analyse läuft …",
                    "Vulnerability-Scan aktiv – gefundene Schwachstellen erscheinen hier automatisch.",
                )
            elif self._state == "error" and self._do_vuln:
                self.find_empty.set_text(
                    "Scan fehlgeschlagen",
                    (self._vuln_error or "Der Vulnerability-Scan konnte nicht ausgeführt werden.")[:200],
                )
            elif self._state == "done" and self._do_vuln:
                self.find_empty.set_text(
                    "Keine Schwachstellen gefunden",
                    "Der Scan hat in den aktivierten Modulen keine Schwachstellen ergeben.",
                )
            elif self._state == "stopped":
                self.find_empty.set_text("Scan abgebrochen", "Vor dem Abbruch wurden keine Funde erfasst.")
            elif not self._do_vuln and self._state == "done" and self._do_recon:
                self.find_empty.set_text(
                    "Kein Vulnerability-Scan ausgeführt",
                    "Aktiviere „Vulnerability-Scan (Nmap)“ in der Sidebar und starte mit Root-Rechten für Schwachstellen-Funde.",
                )
            else:
                self.find_empty.set_text(
                    "Noch keine Schwachstellen",
                    "Konfiguriere das Ziel links, wähle Profil und Module und starte den Scan.",
                )
        else:
            label = FILTER_LABELS.get(self._find_key, self._find_key)
            self.find_empty.set_text(
                "Keine Funde in diesem Filter",
                f"Für „{label}“ gibt es keine Treffer. Wähle „Alle“, um alle {total} Funde zu sehen.",
            )

    # ==================================================================
    # Filter, Tabs und Details
    # ==================================================================

    def _apply_filter(self, text: str) -> None:
        self.sub_proxy.set_terms(text)
        self.rec_proxy.set_terms(text)
        self.svc_proxy.set_terms(text)
        self.find_proxy.set_terms(text)
        self._update_findings_empty()

    def _set_finding_filter(self, key: str) -> None:
        if key not in self.find_chips:
            return
        self._find_key = key
        self.find_chips[key].setChecked(True)
        self.find_proxy.set_severity(key)
        self._update_findings_header()
        self._update_findings_empty()
        self._refresh_selection_details()

    def _focus_filter(self) -> None:
        if self.tabs.currentIndex() == 4:
            self.tabs.setCurrentIndex(0)
        self.filter_edit.setFocus()
        self.filter_edit.selectAll()

    def _on_tab_changed(self, index: int) -> None:
        if not hasattr(self, "filter_edit") or not hasattr(self, "details"):
            return
        is_log = index == 4
        self.filter_edit.setVisible(not is_log)
        self.details.setVisible(not is_log)
        if not is_log:
            self._refresh_selection_details()

    def _refresh_selection_details(self) -> None:
        if not hasattr(self, "tabs"):
            return
        index = self.tabs.currentIndex()
        if index == 0:
            current = self.sub_table.currentIndex()
            data = current.data(Qt.ItemDataRole.UserRole) if current.isValid() else None
            if isinstance(data, dict):
                self.details.show_subdomain(data)
            else:
                self.details.clear()
        elif index == 1:
            current = self.rec_table.currentIndex()
            data = current.data(Qt.ItemDataRole.UserRole) if current.isValid() else None
            if isinstance(data, dict):
                self.details.show_record(data)
            else:
                self.details.clear()
        elif index == 2:
            current = self.svc_table.currentIndex()
            data = current.data(Qt.ItemDataRole.UserRole) if current.isValid() else None
            if isinstance(data, dict):
                self.details.show_service(data)
            else:
                self.details.clear()
        elif index == 3:
            current = self.find_table.currentIndex()
            data = current.data(Qt.ItemDataRole.UserRole) if current.isValid() else None
            if isinstance(data, Finding):
                self.details.show_finding(data)
            else:
                self.details.clear()

    def _sub_context_menu(self, position: QPoint) -> None:
        index = self.sub_table.indexAt(position)
        if not index.isValid():
            return
        row = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(row, dict):
            return
        menu = QMenu(self)
        host_action = QAction("Host kopieren", menu)
        host_action.triggered.connect(lambda: self._copy_text(row.get("host", ""), "Host kopiert"))
        menu.addAction(host_action)
        ips = list(row.get("ipv4") or []) + list(row.get("ipv6") or [])
        if ips:
            ip_action = QAction("Adressen kopieren", menu)
            ip_action.triggered.connect(lambda: self._copy_text("\n".join(ips), "Adressen kopiert"))
            menu.addAction(ip_action)
        http = row.get("http") or {}
        if http.get("url"):
            menu.addSeparator()
            url_action = QAction("Im Browser öffnen", menu)
            url_action.triggered.connect(lambda: self._open_url(str(http["url"])))
            menu.addAction(url_action)
        menu.exec(self.sub_table.viewport().mapToGlobal(position))

    def _rec_context_menu(self, position: QPoint) -> None:
        index = self.rec_table.indexAt(position)
        if not index.isValid():
            return
        row = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(row, dict):
            return
        menu = QMenu(self)
        value_action = QAction("Wert kopieren", menu)
        value_action.triggered.connect(lambda: self._copy_text(str(row.get("value", "")), "Wert kopiert"))
        name_action = QAction("Name kopieren", menu)
        name_action.triggered.connect(lambda: self._copy_text(str(row.get("name", "")), "Name kopiert"))
        line_action = QAction("Zeile kopieren", menu)
        line_text = f"{row.get('type', '')} {row.get('name', '')} {row.get('value', '')}"
        line_action.triggered.connect(lambda: self._copy_text(line_text, "Record kopiert"))
        menu.addAction(value_action)
        menu.addAction(name_action)
        menu.addAction(line_action)
        menu.exec(self.rec_table.viewport().mapToGlobal(position))

    def _svc_context_menu(self, position: QPoint) -> None:
        index = self.svc_table.indexAt(position)
        if not index.isValid():
            return
        row = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(row, dict):
            return
        menu = QMenu(self)
        port_action = QAction("Port/Protokoll kopieren", menu)
        port_text = f"{row.get('port', '')}/{row.get('protocol', '')}"
        port_action.triggered.connect(lambda: self._copy_text(port_text, "Port kopiert"))
        service_line = " ".join(
            str(part)
            for part in (
                port_text,
                row.get("name", ""),
                row.get("product", ""),
                row.get("version", ""),
            )
            if part
        )
        line_action = QAction("Dienstzeile kopieren", menu)
        line_action.triggered.connect(lambda: self._copy_text(service_line, "Dienst kopiert"))
        cpes = row.get("cpes") or []
        menu.addAction(port_action)
        menu.addAction(line_action)
        if cpes:
            cpe_action = QAction("CPE kopieren", menu)
            cpe_action.triggered.connect(lambda: self._copy_text("\n".join(cpes), "CPE kopiert"))
            menu.addAction(cpe_action)
        menu.exec(self.svc_table.viewport().mapToGlobal(position))

    def _find_context_menu(self, position: QPoint) -> None:
        index = self.find_table.indexAt(position)
        if not index.isValid():
            return
        finding = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(finding, Finding):
            return
        menu = QMenu(self)
        details_action = QAction("Details öffnen", menu)
        details_action.triggered.connect(lambda: self._open_finding_dialog(finding))
        title_action = QAction("Titel kopieren", menu)
        title_action.triggered.connect(lambda: self._copy_text(str(finding.title), "Titel kopiert"))
        line_action = QAction("Zeile kopieren", menu)
        line_text = (
            f"{finding.score_text} {finding.severity_label} | {finding.source_label} | "
            f"{finding.identifier or finding.category} | {finding.title}"
        )
        line_action.triggered.connect(lambda: self._copy_text(line_text, "Fund kopiert"))
        menu.addAction(details_action)
        menu.addAction(title_action)
        menu.addAction(line_action)
        refs = [str(ref) for ref in (finding.references or []) if str(ref).startswith(("http://", "https://"))]
        if refs:
            menu.addSeparator()
            ref_action = QAction("Referenz im Browser öffnen", menu)
            ref_action.triggered.connect(lambda: self._open_url(refs[0]))
            menu.addAction(ref_action)
        menu.exec(self.find_table.viewport().mapToGlobal(position))

    def _on_finding_double_clicked(self, index: Any) -> None:
        finding = index.data(Qt.ItemDataRole.UserRole) if index.isValid() else None
        if isinstance(finding, Finding):
            self._open_finding_dialog(finding)

    def _open_finding_dialog(self, finding: Finding) -> None:
        dialog = FindingDetailDialog(finding, self)
        dialog.exec()

    def _copy_text(self, text: str, message: str = "Kopiert") -> None:
        if not text:
            return
        QApplication.clipboard().setText(text)
        self._toast(message)

    def _open_url(self, url: str) -> None:
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices

        if url.startswith(("http://", "https://")):
            QDesktopServices.openUrl(QUrl(url))

    def _toast(self, text: str) -> None:
        if len(text) > 70:
            text = text[:67] + "…"
        self.toast.setText(text)
        self.toast.show()
        self._toast_timer.start()

    # ==================================================================
    # Protokoll
    # ==================================================================

    def _append_log(self, level: str, message: str) -> None:
        if not hasattr(self, "log_view"):
            return
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "info": "#A8ADB6",
            "ok": Palette.RED_BRIGHT,
            "warn": "#FF8A92",
            "error": "#FF3345",
            "nmap": "#9DB4C8",
            "route": "#C9B3E8",
            "module": "#E8C36A",
        }
        labels = {
            "info": "INFO",
            "ok": "OK",
            "warn": "HINWEIS",
            "error": "FEHLER",
            "nmap": "NMAP",
            "route": "ROUTING",
            "module": "MODUL",
        }
        color = colors.get(level, "#96969F")
        safe_message = (
            str(message)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\n", "<br/>")
        )
        html = (
            f'<span style="color:#747A84;">{timestamp}</span> '
            f'<span style="color:{color}; font-weight:700;">{labels.get(level, level.upper())}</span> '
            f'<span style="color:#D6D9DF;">{safe_message}</span>'
        )
        bar = self.log_view.verticalScrollBar()
        at_bottom = bar.value() >= bar.maximum() - 8
        self.log_view.append(html)
        if at_bottom:
            bar.setValue(bar.maximum())

    # ==================================================================
    # Export
    # ==================================================================

    def _export_suggested_name(self, extension: str, prefix: str = "argus2") -> str:
        base = re.sub(r"[^a-zA-Z0-9.-]+", "_", self._base or self._current_target or "scan")
        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        return f"{prefix}_{base}_{stamp}.{extension}"

    def _export_dir(self) -> Path:
        directory = Path(self.cfg.export_dir).expanduser()
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            directory = Path.home()
        return directory

    def _export(self, kind: str) -> None:
        extension = "csv" if kind.endswith("csv") else "json"
        filter_text = "CSV-Datei (*.csv)" if extension == "csv" else "JSON-Datei (*.json)"
        directory = self._export_dir()
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Ergebnisse exportieren",
            str(directory / self._export_suggested_name(extension)),
            filter_text,
        )
        if not path:
            return
        export_path = Path(path)
        if export_path.suffix.lower() != f".{extension}":
            export_path = export_path.with_suffix(f".{extension}")
        try:
            self._write_export(export_path, kind)
        except OSError as exc:
            QMessageBox.critical(self, "Export fehlgeschlagen", str(exc))
            return
        self.cfg.export_dir = str(export_path.parent)
        self.cfg.save()
        self._append_log("ok", f"Export gespeichert: {export_path}")
        self._toast("Export gespeichert")

    def _auto_export(self) -> None:
        directory = self._export_dir()
        try:
            path = directory / self._export_suggested_name("json")
            self._write_export(path, "all_json")
        except OSError as exc:
            self._append_log("warn", f"Automatischer Export fehlgeschlagen: {exc}")
            return
        self._append_log("ok", f"Automatischer Bericht gespeichert: {path}")
        self._toast("Bericht gespeichert")

    def _vuln_services_list(self) -> list[Service]:
        if self._vuln_result is not None and self._vuln_result.services:
            return list(self._vuln_result.services)
        return list(self._services)

    def _export_payload(self, kind: str) -> dict[str, Any]:
        subs = self.sub_model.all_rows()
        records = self.rec_model.all_rows()
        summary = self._last_summary or {}
        payload: dict[str, Any] = {
            "tool": APP_NAME,
            "vendor": APP_VENDOR,
            "version": __version__,
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "target": self._current_target or self.target_edit.text().strip(),
            "base": self._base,
            "summary": summary,
            "subdomains": subs if kind in ("subs_json", "all_json") else [],
            "records": records if kind in ("rec_json", "all_json") else [],
        }
        if kind in ("find_json", "vuln_json", "all_json"):
            findings = list(self._findings_all)
            if self._vuln_result is not None:
                findings = list(self._vuln_result.findings) or findings
                services_payload = [s.to_dict() for s in self._vuln_result.services]
            elif self._services:
                services_payload = [s.to_dict() for s in self._services]
            else:
                services_payload = self.svc_model.all_rows()
            payload["findings"] = [f.to_dict() for f in findings]
            payload["services"] = services_payload
            payload["vulnerability_summary"] = self._vuln_result.stats() if self._vuln_result else None
            payload["vulnerability"] = self._vuln_result.to_dict() if self._vuln_result else None
        return payload

    @staticmethod
    def _sub_csv_row(row: dict[str, Any]) -> dict[str, Any]:
        http = row.get("http") or {}
        return {
            "host": row.get("host", ""),
            "ipv4": "; ".join(row.get("ipv4") or []),
            "ipv6": "; ".join(row.get("ipv6") or []),
            "cname": "; ".join(row.get("cname") or []),
            "http_status": http.get("status", ""),
            "http_url": http.get("url", ""),
            "http_server": http.get("server", ""),
            "http_title": http.get("title", ""),
            "source": row.get("source", ""),
            "wildcard": "ja" if row.get("wildcard") else "nein",
            "ttl": row.get("ttl", ""),
        }

    def _write_export(self, path: Path, kind: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if kind.endswith("csv"):
            with path.open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                if kind == "subs_csv":
                    writer.writerow([
                        "host", "ipv4", "ipv6", "cname", "http_status", "http_url",
                        "http_server", "http_title", "source", "wildcard", "ttl",
                    ])
                    for row in self.sub_model.all_rows():
                        item = self._sub_csv_row(row)
                        writer.writerow([item[key] for key in (
                            "host", "ipv4", "ipv6", "cname", "http_status", "http_url",
                            "http_server", "http_title", "source", "wildcard", "ttl",
                        )])
                elif kind == "rec_csv":
                    writer.writerow(["type", "name", "ttl", "value"])
                    for row in self.rec_model.all_rows():
                        writer.writerow([
                            row.get("type", ""), row.get("name", ""),
                            row.get("ttl", ""), row.get("value", ""),
                        ])
                elif kind == "svc_csv":
                    writer.writerow([
                        "port", "protocol", "state", "name", "product", "version",
                        "extrainfo", "tunnel", "cpe", "banner", "scripts",
                    ])
                    for row in self.svc_model.all_rows():
                        writer.writerow([
                            row.get("port", ""),
                            row.get("protocol", ""),
                            row.get("state", ""),
                            row.get("name", ""),
                            row.get("product", ""),
                            row.get("version", ""),
                            row.get("extrainfo", ""),
                            row.get("tunnel", ""),
                            "; ".join(row.get("cpes") or []),
                            row.get("banner", ""),
                            "; ".join(
                                f"{sid}={out}" for sid, out in (row.get("scripts") or {}).items()
                            ),
                        ])
                elif kind == "find_csv":
                    writer.writerow([
                        "severity", "severity_label", "score", "score_basis", "source",
                        "identifier", "title", "service", "category", "cpe",
                        "cvss_vector", "description", "evidence", "references",
                    ])
                    for finding in self._findings_all:
                        writer.writerow([
                            finding.severity,
                            finding.severity_label,
                            finding.score_text,
                            finding.score_basis,
                            finding.source,
                            finding.identifier,
                            finding.title,
                            finding.service,
                            finding.category,
                            finding.cpe,
                            finding.cvss_vector,
                            finding.description,
                            finding.evidence,
                            "; ".join(finding.references or []),
                        ])
            return

        payload = self._export_payload(kind)
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)

    def _ask_vuln_export_path(self, title: str, extension: str) -> Path | None:
        if self._vuln_result is None:
            QMessageBox.information(
                self,
                "Kein Bericht vorhanden",
                "Für einen TXT- oder PDF-Bericht zuerst einen Vulnerability-Scan ausführen.",
            )
            return None
        directory = self._export_dir()
        suggested = suggest_export_name(self._vuln_result, extension)
        filename, _ = QFileDialog.getSaveFileName(
            self,
            title,
            str(directory / suggested),
            f"{extension.upper()}-Dateien (*.{extension});;Alle Dateien (*)",
        )
        if not filename:
            return None
        path = Path(filename)
        if path.suffix.lower() != f".{extension}":
            path = path.with_suffix(f".{extension}")
        return path

    def _export_vuln_txt(self) -> None:
        path = self._ask_vuln_export_path("TXT-Bericht speichern", "txt")
        if path is None or self._vuln_result is None:
            return
        try:
            export_txt(self._vuln_result, path)
        except ExportError as exc:
            QMessageBox.critical(self, "Export fehlgeschlagen", str(exc))
            return
        self.cfg.export_dir = str(path.parent)
        self.cfg.save()
        self._append_log("ok", f"TXT-Bericht gespeichert: {path}")
        self._toast("TXT-Bericht gespeichert")
        QMessageBox.information(self, "Export abgeschlossen", f"Der TXT-Bericht wurde gespeichert:\n{path}")

    def _export_vuln_pdf(self) -> None:
        path = self._ask_vuln_export_path("PDF-Bericht speichern", "pdf")
        if path is None or self._vuln_result is None:
            return
        try:
            export_pdf(self._vuln_result, path)
        except ExportError as exc:
            QMessageBox.critical(self, "Export fehlgeschlagen", str(exc))
            return
        self.cfg.export_dir = str(path.parent)
        self.cfg.save()
        self._append_log("ok", f"PDF-Bericht gespeichert: {path}")
        self._toast("PDF-Bericht gespeichert")
        QMessageBox.information(self, "Export abgeschlossen", f"Der PDF-Bericht wurde gespeichert:\n{path}")

    # ==================================================================
    # Drag & Drop, Schließen
    # ==================================================================

    def dragEnterEvent(self, event: Any) -> None:  # noqa: N802
        if self._state in ("running", "paused", "stopping"):
            return
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile():
            suffix = Path(urls[0].toLocalFile()).suffix.lower()
            if suffix in (".txt", ".lst", ".csv", ".wordlist"):
                event.acceptProposedAction()

    def dropEvent(self, event: Any) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if not urls:
            return
        path = urls[0].toLocalFile()
        if not path:
            return
        self._custom_wordlist_path = path
        self.cfg.wordlist_path = path
        self.custom_radio.setChecked(True)
        if self._load_custom_wordlist(path, announce=True):
            self._append_log("info", f"Wordlist per Drag & Drop geladen: {Path(path).name}.")
            self._toast("Wordlist geladen")
        self._refresh_wordlist_ui()
        event.acceptProposedAction()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if self._state in ("running", "paused", "stopping"):
            answer = QMessageBox.question(
                self,
                "Scan läuft",
                "Der Scan läuft noch. Abbrechen und Anwendung schließen?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            if self._control is not None:
                self._control.stop()
            if self._vuln_runner is not None:
                self._vuln_runner.cancel()
            if self._runner is not None:
                self._runner.join(2.0)
            if self._vuln_runner is not None:
                self._vuln_runner.join(5.0)
        self._save_config()
        self._timer.stop()
        event.accept()
