"""Erweiterte Einstellungen für ARGUS 2.0."""

from __future__ import annotations

import copy
import os
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, APP_VENDOR, __version__
from .config import (
    CONFIG_FILE,
    DEFAULT_WORDLIST,
    RECORD_TYPES,
    RESOLVER_PRESETS,
    Config,
    clean_base_override,
)
from .core.config import (
    GITHUB_TOKEN_ENV,
    MODULE_ORDER,
    MODULES,
    NVD_API_KEY_ENV,
    PROFILE_ORDER,
    SCAN_PROFILES,
    exploitdb_cache_path,
    nvd_cache_path,
)
from .widgets import GroupCard, LogoMark, OptionRow, Switch


class SettingsDialog(QDialog):
    """Dialog für alle erweiterten Scan-Optionen."""

    def __init__(self, config: Config, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.cfg = copy.deepcopy(config)
        self.result_config: Config | None = None
        self.setObjectName("SettingsDialog")
        self.setWindowTitle(f"Erweiterte Einstellungen · {APP_NAME}")
        self.setModal(True)
        self.resize(880, 760)
        self.setMinimumSize(800, 640)
        self._preset_connected = False
        self._build()
        self._load_controls(self.cfg)

    # ------------------------------------------------------------------
    # Aufbau
    # ------------------------------------------------------------------

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QFrame()
        header.setObjectName("DialogHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(26, 14, 26, 14)
        header_layout.setSpacing(13)
        header_layout.addWidget(LogoMark(42), 0, Qt.AlignmentFlag.AlignVCenter)
        header_text = QVBoxLayout()
        header_text.setSpacing(2)
        kicker = QLabel(f"{APP_VENDOR.upper()}  //  CONFIGURATION")
        kicker.setObjectName("HeaderKicker")
        title = QLabel("Erweiterte Einstellungen")
        title.setObjectName("DialogTitle")
        subtitle = QLabel(
            "Resolver, Record-Typen, Enumeration, HTTP-Prüfung, Schwachstellen-Scan und Export – alle Optionen an einem Ort."
        )
        subtitle.setObjectName("DialogSub")
        subtitle.setWordWrap(True)
        header_text.addWidget(kicker)
        header_text.addWidget(title)
        header_text.addWidget(subtitle)
        header_layout.addLayout(header_text, 1)
        outer.addWidget(header)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("SettingsTabs")
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._build_dns_tab(), "DNS")
        self.tabs.addTab(self._build_enumeration_tab(), "Enumeration")
        self.tabs.addTab(self._build_http_tab(), "HTTP-Prüfung")
        self.tabs.addTab(self._build_vuln_tab(), "Schwachstellen")
        self.tabs.addTab(self._build_output_tab(), "Ausgabe")
        outer.addWidget(self.tabs, 1)

        footer = QFrame()
        footer.setObjectName("DialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(26, 13, 26, 13)
        footer_layout.setSpacing(10)
        hint = QLabel("Änderungen gelten für den nächsten Scan.")
        hint.setObjectName("FooterHint")
        footer_layout.addWidget(hint)
        footer_layout.addStretch(1)
        cancel = QPushButton("Abbrechen")
        cancel.setObjectName("SecondaryButton")
        cancel.setMinimumHeight(36)
        cancel.clicked.connect(self.reject)
        apply_button = QPushButton("Übernehmen")
        apply_button.setObjectName("PrimaryButton")
        apply_button.setMinimumHeight(36)
        apply_button.setFixedWidth(130)
        apply_button.clicked.connect(self.accept)
        footer_layout.addWidget(cancel)
        footer_layout.addWidget(apply_button)
        outer.addWidget(footer)

    def _page(self) -> tuple[QScrollArea, QVBoxLayout]:
        scroll = QScrollArea()
        scroll.setObjectName("SettingsScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("SettingsPage")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(26, 20, 26, 26)
        layout.setSpacing(14)
        scroll.setWidget(content)
        return scroll, layout

    def _build_dns_tab(self) -> QWidget:
        page, layout = self._page()

        resolver = GroupCard("Resolver", "DNS-Server für alle Abfragen dieses Scans.")
        self.preset_combo = QComboBox()
        self.preset_combo.addItems(list(RESOLVER_PRESETS.keys()))
        self.preset_combo.setFixedWidth(220)
        resolver.add_row(OptionRow(
            "Nameserver",
            "System nutzt die Einstellungen von Ubuntu. Eigene Server sind auch als IPv6 möglich.",
            self.preset_combo,
        ))

        self.custom_resolvers = QLineEdit()
        self.custom_resolvers.setPlaceholderText("1.1.1.1, 1.0.0.1")
        self.custom_resolvers.setFixedWidth(260)
        self.custom_row = OptionRow(
            "Eigene Nameserver",
            "Kommagetrennt. Wird nur bei „Benutzerdefiniert“ verwendet.",
            self.custom_resolvers,
        )
        resolver.add_row(self.custom_row)

        self.timeout_spin = self._double_spin(0.5, 30.0, 4.0, " s", 1)
        resolver.add_row(OptionRow(
            "Timeout pro Abfrage",
            "Wartezeit auf eine Antwort. Höhere Werte sind bei langsamen Resolvern sinnvoll.",
            self.timeout_spin,
        ))
        self.retries_spin = self._int_spin(0, 5, 1)
        resolver.add_row(OptionRow(
            "Wiederholungen",
            "Zusätzliche Versuche, wenn ein DNS-Server nicht antwortet.",
            self.retries_spin,
        ))
        layout.addWidget(resolver)

        records = GroupCard("Record-Typen", "Bestimmt, welche DNS-Records am Ziel abgefragt werden.")
        chips_widget = QWidget()
        chips_layout = QVBoxLayout(chips_widget)
        chips_layout.setContentsMargins(0, 2, 0, 2)
        chips_layout.setSpacing(8)
        actions = QHBoxLayout()
        actions.setSpacing(2)
        all_button = QPushButton("Alle")
        all_button.setObjectName("LinkButton")
        none_button = QPushButton("Keine")
        none_button.setObjectName("LinkButton")
        all_button.clicked.connect(lambda: self._select_all_types(True))
        none_button.clicked.connect(lambda: self._select_all_types(False))
        actions.addStretch(1)
        actions.addWidget(all_button)
        actions.addWidget(none_button)
        chips_layout.addLayout(actions)
        grid = QGridLayout()
        grid.setHorizontalSpacing(6)
        grid.setVerticalSpacing(7)
        self.type_chips: dict[str, QCheckBox] = {}
        for index, rtype in enumerate(RECORD_TYPES):
            chip = QCheckBox(rtype)
            chip.setObjectName("ChipLight")
            chip.setToolTip(self._record_tooltip(rtype))
            chip.setMinimumWidth(58)
            self.type_chips[rtype] = chip
            grid.addWidget(chip, index // 4, index % 4)
        chips_layout.addLayout(grid)
        records.add_row(OptionRow(
            "Abfragetypen",
            "A und AAAA sind Adressen, MX und TXT liefern Mail- und Verifikationsdaten. PTR ergänzt Reverse-Lookups.",
            chips_widget,
            stacked=True,
        ))
        self.service_switch = Switch()
        records.add_row(OptionRow(
            "Service- und E-Mail-Records",
            "Prüft zusätzlich DMARC, gängige DKIM-Selektoren, MTA-STS, BIMI und typische SRV-Dienste.",
            self.service_switch,
        ))
        self.axfr_switch = Switch()
        records.add_row(OptionRow(
            "Zonentransfer (AXFR) versuchen",
            "Fragt alle Nameserver nach einem vollständigen Zonenabzug. Nur bei eigener oder ausdrücklich erlaubter Domain verwenden.",
            self.axfr_switch,
        ))
        layout.addWidget(records)
        layout.addStretch(1)
        return page

    def _build_enumeration_tab(self) -> QWidget:
        page, layout = self._page()

        performance = GroupCard("Leistung", "Mehr Parallelität ist schneller, belastet den Resolver aber stärker.")
        self.concurrency_spin = self._int_spin(5, 1000, 150, " parallel")
        performance.add_row(OptionRow(
            "Parallele DNS-Abfragen",
            "Empfohlen: 100 bis 300. Bei instabilen Resolvern niedriger wählen.",
            self.concurrency_spin,
        ))
        self.rate_spin = self._int_spin(0, 2000, 0, " /s")
        performance.add_row(OptionRow(
            "Rate-Limit",
            "Maximale DNS-Abfragen pro Sekunde. 0 bedeutet unbegrenzt.",
            self.rate_spin,
        ))
        layout.addWidget(performance)

        finding = GroupCard("Namensfindung", "Zusätzliche Quellen und Varianten für eine breitere Suche.")
        self.wildcard_switch = Switch()
        finding.add_row(OptionRow(
            "Wildcard-Erkennung",
            "Testet einen Zufallsnamen. So werden falsche Treffer durch *.domain sichtbar.",
            self.wildcard_switch,
        ))
        self.wildcard_filter_switch = Switch()
        finding.add_row(OptionRow(
            "Wildcard-Treffer ausblenden",
            "Entfernt Ergebnisse, die nur auf die Wildcard-Adresse auflösen. Kann echte Hosts mit derselben IP ausblenden.",
            self.wildcard_filter_switch,
        ))
        self.ct_switch = Switch()
        finding.add_row(OptionRow(
            "Certificate Transparency (crt.sh)",
            "Sucht bekannte Hostnamen in öffentlichen TLS-Zertifikatslogs.",
            self.ct_switch,
        ))
        self.ct_timeout_spin = self._double_spin(3.0, 60.0, 10.0, " s", 0)
        finding.add_row(OptionRow(
            "CT-Timeout",
            "Wartezeit für die crt.sh-Abfrage.",
            self.ct_timeout_spin,
        ))
        self.recursion_spin = self._int_spin(0, 2, 0, " Ebenen")
        finding.add_row(OptionRow(
            "Rekursionstiefe",
            "Prüft die Wordlist erneut unter gefundenen Subdomains. Kann sehr viele Abfragen erzeugen.",
            self.recursion_spin,
        ))
        self.permutation_switch = Switch()
        finding.add_row(OptionRow(
            "Permutationen",
            "Erzeugt Varianten wie dev-api, api-dev oder api-test aus gefundenen Namen.",
            self.permutation_switch,
        ))
        layout.addWidget(finding)

        inputs = GroupCard("Eingaben", "Feintuning für Ziel und Namenslisten.")
        self.base_override = QLineEdit()
        self.base_override.setPlaceholderText("automatisch aus der URL")
        self.base_override.setFixedWidth(250)
        inputs.add_row(OptionRow(
            "Basis-Domain überschreiben",
            "Nützlich bei mehrteiligen Public Suffixes oder wenn nur ein Teil gescannt werden soll.",
            self.base_override,
        ))
        self.extra_names = QPlainTextEdit()
        self.extra_names.setPlaceholderText("z. B.\\nintern\\nkundenportal\\nstaging")
        self.extra_names.setFixedHeight(74)
        inputs.add_row(OptionRow(
            "Zusätzliche Namen",
            "Ein Name pro Zeile. Wird zusätzlich zur Wordlist geprüft und als „Eingabe“ markiert.",
            self.extra_names,
            stacked=True,
        ))
        self.dkim_field = QLineEdit()
        self.dkim_field.setPlaceholderText("default, google, selector1, selector2")
        inputs.add_row(OptionRow(
            "DKIM-Selektoren",
            "Kommagetrennt. Jeder Selektor wird als <selektor>._domainkey abgefragt. Maximal 30.",
            self.dkim_field,
        ))
        layout.addWidget(inputs)
        layout.addStretch(1)
        return page

    def _build_http_tab(self) -> QWidget:
        page, layout = self._page()
        http = GroupCard("Live-Prüfung", "Prüft gefundene Hosts zusätzlich per HTTP und HTTPS.")
        self.http_switch = Switch()
        http.add_row(OptionRow(
            "HTTP-Status prüfen",
            "Liest Statuscode, Server-Header und Seitentitel. Startet zusätzliche Verbindungen.",
            self.http_switch,
        ))
        self.http_timeout_spin = self._double_spin(1.0, 30.0, 5.0, " s", 1)
        http.add_row(OptionRow(
            "HTTP-Timeout",
            "Zeitlimit pro Anfrage und Host.",
            self.http_timeout_spin,
        ))
        schemes = QWidget()
        schemes_layout = QHBoxLayout(schemes)
        schemes_layout.setContentsMargins(0, 0, 0, 0)
        schemes_layout.setSpacing(16)
        self.scheme_https = QCheckBox("https")
        self.scheme_http = QCheckBox("http")
        schemes_layout.addWidget(self.scheme_https)
        schemes_layout.addWidget(self.scheme_http)
        http.add_row(OptionRow(
            "Schemes",
            "Reihenfolge im Scan: zuerst HTTPS, dann HTTP.",
            schemes,
        ))
        self.ports_field = QLineEdit()
        self.ports_field.setPlaceholderText("z. B. 8080, 8443")
        self.ports_field.setFixedWidth(200)
        http.add_row(OptionRow(
            "Zusätzliche Ports",
            "Leer lassen für nur 80/443. Ports werden zusätzlich mit beiden Schemes versucht.",
            self.ports_field,
        ))
        self.verify_switch = Switch()
        http.add_row(OptionRow(
            "TLS-Zertifikat prüfen",
            "Standardmäßig aus, damit auch Hosts mit selbstsignierten Zertifikaten erkannt werden.",
            self.verify_switch,
        ))
        self.redirect_switch = Switch()
        http.add_row(OptionRow(
            "Weiterleitungen folgen",
            "Speichert die endgültige URL nach bis zu fünf Redirects.",
            self.redirect_switch,
        ))
        self.probe_concurrency_spin = self._int_spin(1, 200, 40, " parallel")
        http.add_row(OptionRow(
            "Parallele HTTP-Prüfungen",
            "Unabhängig von der DNS-Parallelität.",
            self.probe_concurrency_spin,
        ))
        layout.addWidget(http)
        layout.addStretch(1)
        return page

    def _build_vuln_tab(self) -> QWidget:
        page, layout = self._page()

        profile = GroupCard(
            "Standard-Scanprofil",
            "Vorauswahl für neue Scans. Das Profil lässt sich jederzeit in der Sidebar wechseln.",
        )
        self.profile_combo = QComboBox()
        for key in PROFILE_ORDER:
            info = SCAN_PROFILES[key]
            self.profile_combo.addItem(f"{info['label']} · {info['short']}", key)
        self.profile_combo.setFixedWidth(260)
        profile.add_row(OptionRow(
            "Nmap-Profil",
            "Fast: Top 100 Ports · Regular: Top 1000 · Intensiv: alle 65535 TCP-Ports · Max: TCP + UDP mit SYN-Stealth.",
            self.profile_combo,
        ))
        layout.addWidget(profile)

        modules = GroupCard(
            "Standard-Prüfmodule",
            "Vorauswahl der aktiven Module für neue Scans. Jedes Modul ist in der Sidebar einzeln schaltbar.",
        )
        self.vuln_module_switches: dict[str, Switch] = {}
        for key in MODULE_ORDER:
            info = MODULES[key]
            switch = Switch()
            self.vuln_module_switches[key] = switch
            modules.add_row(OptionRow(info["label"], info["description"], switch))
        layout.addWidget(modules)

        cache = GroupCard("Cache & API-Zugänge", "Lokale Daten für NVD und Exploit-DB sowie optionale API-Schlüssel.")
        self.cache_info = QLabel("")
        self.cache_info.setObjectName("OptionDesc")
        self.cache_info.setWordWrap(True)
        self.cache_info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cache.add_widget(self.cache_info)
        clear_button = QPushButton("Cache leeren")
        clear_button.setObjectName("SecondaryButton")
        clear_button.clicked.connect(self._clear_vuln_cache)
        cache.add_row(OptionRow(
            "NVD- und Exploit-DB-Cache löschen",
            "Die Dateien werden beim nächsten Scan neu geladen. Der 24-h-Cache wird dabei zurückgesetzt.",
            clear_button,
        ))
        layout.addWidget(cache)
        layout.addStretch(1)
        return page

    def _update_cache_info(self) -> None:
        if not hasattr(self, "cache_info"):
            return
        nvd = nvd_cache_path()
        edb = exploitdb_cache_path()

        def state(path: Path) -> str:
            try:
                size = path.stat().st_size
            except OSError:
                return "nicht vorhanden"
            return f"vorhanden ({size / 1024:.0f} KB)"

        nvd_key = "gesetzt" if os.environ.get(NVD_API_KEY_ENV, "").strip() else "nicht gesetzt (optional)"
        gh_token = "gesetzt" if os.environ.get(GITHUB_TOKEN_ENV, "").strip() else "nicht gesetzt (60 Anfragen/Stunde)"
        self.cache_info.setText(
            f"NVD-Cache: {nvd} – {state(nvd)}\n"
            f"Exploit-DB-Cache: {edb} – {state(edb)}\n"
            f"{NVD_API_KEY_ENV}: {nvd_key} · {GITHUB_TOKEN_ENV}: {gh_token}"
        )

    def _clear_vuln_cache(self) -> None:
        answer = QMessageBox.question(
            self,
            "Cache leeren",
            "NVD- und Exploit-DB-Cache wirklich löschen?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        removed = 0
        for path in (nvd_cache_path(), exploitdb_cache_path()):
            try:
                path.unlink()
                removed += 1
            except OSError:
                pass
        self._update_cache_info()
        QMessageBox.information(self, "Cache geleert", f"{removed} Cache-Datei(en) entfernt.")

    def _build_output_tab(self) -> QWidget:
        page, layout = self._page()
        export = GroupCard("Export", "Wohin Ergebnisse gespeichert werden.")
        path_widget = QWidget()
        path_layout = QHBoxLayout(path_widget)
        path_layout.setContentsMargins(0, 0, 0, 0)
        path_layout.setSpacing(6)
        self.export_dir_field = QLineEdit()
        self.export_dir_field.setPlaceholderText("Exportordner")
        self.export_dir_field.setMinimumWidth(300)
        browse = QPushButton("Ordner wählen")
        browse.setObjectName("SecondaryButton")
        browse.setFixedHeight(34)
        browse.clicked.connect(self._choose_export_dir)
        path_layout.addWidget(self.export_dir_field, 1)
        path_layout.addWidget(browse)
        export.add_row(OptionRow(
            "Exportordner",
            "Ziel für manuelle Exporte und automatische JSON-Berichte.",
            path_widget,
            stacked=True,
        ))
        self.auto_export_switch = Switch()
        export.add_row(OptionRow(
            "Automatisch als JSON speichern",
            "Schreibt am Ende jedes Scans eine vollständige Datei in den Exportordner.",
            self.auto_export_switch,
        ))
        layout.addWidget(export)

        ui = GroupCard("Oberfläche", "Verhalten der Live-Anzeige.")
        self.clear_log_switch = Switch()
        ui.add_row(OptionRow(
            "Protokoll bei jedem Scan leeren",
            "Hält das Protokoll übersichtlich. Fehlermeldungen werden weiterhin angezeigt.",
            self.clear_log_switch,
        ))
        layout.addWidget(ui)

        maintenance = GroupCard("Wartung", "Zurücksetzen und Speicherort.")
        reset_button = QPushButton("Auf Standardwerte zurücksetzen")
        reset_button.setObjectName("SecondaryButton")
        reset_button.clicked.connect(self._reset_defaults)
        maintenance.add_row(OptionRow(
            "Einstellungen zurücksetzen",
            "Setzt alle erweiterten Optionen zurück. Verlauf und Ziel bleiben erhalten.",
            reset_button,
        ))
        info = QLabel(
            f"{APP_NAME} {__version__} · {APP_VENDOR} · Einstellungen: {CONFIG_FILE}\n"
            f"Standard-Wordlist: {DEFAULT_WORDLIST.name} ({DEFAULT_WORDLIST})"
        )
        info.setObjectName("OptionDesc")
        info.setWordWrap(True)
        info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        maintenance.add_widget(info)
        layout.addWidget(maintenance)
        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Steuerelemente und Daten
    # ------------------------------------------------------------------

    @staticmethod
    def _int_spin(low: int, high: int, value: int, suffix: str = "") -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        if suffix:
            spin.setSuffix(suffix)
        spin.setFixedWidth(155)
        spin.setAlignment(Qt.AlignmentFlag.AlignRight)
        return spin

    @staticmethod
    def _double_spin(low: float, high: float, value: float, suffix: str, decimals: int) -> QDoubleSpinBox:
        spin = QDoubleSpinBox()
        spin.setRange(low, high)
        spin.setDecimals(decimals)
        spin.setSingleStep(0.5 if decimals else 1.0)
        spin.setValue(value)
        spin.setSuffix(suffix)
        spin.setFixedWidth(155)
        spin.setAlignment(Qt.AlignmentFlag.AlignRight)
        return spin

    @staticmethod
    def _record_tooltip(rtype: str) -> str:
        return {
            "A": "IPv4-Adressen",
            "AAAA": "IPv6-Adressen",
            "MX": "Mailserver mit Priorität",
            "NS": "Autoritative Nameserver",
            "TXT": "Textrecords, SPF, Verifikationen",
            "SOA": "Start of Authority",
            "CNAME": "Alias-Ziel",
            "CAA": "Erlaubte Zertifizierungsstellen",
            "SRV": "Dienstendpunkte",
            "PTR": "Reverse-Lookups für gefundene IPs",
            "DS": "DNSSEC-Delegation",
            "DNSKEY": "DNSSEC-Schlüssel",
        }.get(rtype, rtype)

    def _select_all_types(self, checked: bool) -> None:
        for chip in self.type_chips.values():
            chip.setChecked(checked)

    def _choose_export_dir(self) -> None:
        current = self.export_dir_field.text().strip() or str(Path.home())
        directory = QFileDialog.getExistingDirectory(self, "Exportordner wählen", current)
        if directory:
            self.export_dir_field.setText(directory)

    def _load_controls(self, cfg: Config) -> None:
        self.preset_combo.setCurrentText(cfg.resolver_preset)
        self.custom_resolvers.setText(cfg.custom_resolvers)
        self._update_custom_row(cfg.resolver_preset)
        self.timeout_spin.setValue(cfg.timeout)
        self.retries_spin.setValue(cfg.retries)
        for rtype, chip in self.type_chips.items():
            chip.setChecked(rtype in (cfg.record_types or []))
        self.service_switch.setChecked(cfg.service_discovery)
        self.axfr_switch.setChecked(cfg.axfr)

        self.concurrency_spin.setValue(cfg.concurrency)
        self.rate_spin.setValue(cfg.rate_limit)
        self.wildcard_switch.setChecked(cfg.wildcard_check)
        self.wildcard_filter_switch.setChecked(cfg.wildcard_filter)
        self.ct_switch.setChecked(cfg.ct_logs)
        self.ct_timeout_spin.setValue(cfg.ct_timeout)
        self.recursion_spin.setValue(cfg.recursion_depth)
        self.permutation_switch.setChecked(cfg.permutations)
        self.base_override.setText(cfg.base_override)
        self.extra_names.setPlainText(cfg.extra_names)
        self.dkim_field.setText(cfg.dkim_selectors)

        self.http_switch.setChecked(cfg.http_probe)
        self.http_timeout_spin.setValue(cfg.http_timeout)
        schemes = cfg.http_schemes or ["https", "http"]
        self.scheme_https.setChecked("https" in schemes)
        self.scheme_http.setChecked("http" in schemes)
        self.ports_field.setText(cfg.http_extra_ports)
        self.verify_switch.setChecked(cfg.http_verify_tls)
        self.redirect_switch.setChecked(cfg.http_follow_redirects)
        self.probe_concurrency_spin.setValue(cfg.probe_concurrency)

        self.export_dir_field.setText(cfg.export_dir)
        self.auto_export_switch.setChecked(cfg.auto_export)
        self.clear_log_switch.setChecked(cfg.clear_log_on_start)

        index = self.profile_combo.findData(cfg.scan_profile)
        self.profile_combo.setCurrentIndex(index if index >= 0 else PROFILE_ORDER.index("regular"))
        modules = cfg.modules or {}
        for key, switch in self.vuln_module_switches.items():
            switch.setChecked(bool(modules.get(key, MODULES[key]["default"])))
        self._update_cache_info()

        if not self._preset_connected:
            self.preset_combo.currentTextChanged.connect(self._update_custom_row)
            self._preset_connected = True

    def _update_custom_row(self, preset: str) -> None:
        if hasattr(self, "custom_row"):
            self.custom_row.setVisible(preset == "Benutzerdefiniert")

    def _reset_defaults(self) -> None:
        answer = QMessageBox.question(
            self,
            "Einstellungen zurücksetzen",
            "Alle erweiterten Optionen auf Standardwerte setzen?\n"
            "Ziel, Verlauf und Fenstergröße bleiben erhalten.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        defaults = Config()
        defaults.history = list(self.cfg.history or [])
        defaults.last_target = self.cfg.last_target
        defaults.window_geometry = self.cfg.window_geometry
        defaults.target = self.cfg.target
        defaults.wordlist_mode = self.cfg.wordlist_mode
        defaults.wordlist_path = self.cfg.wordlist_path
        self.cfg = defaults
        self._load_controls(self.cfg)

    def _collect(self) -> Config:
        cfg = self.cfg
        cfg.resolver_preset = self.preset_combo.currentText()
        cfg.custom_resolvers = self.custom_resolvers.text().strip()
        cfg.timeout = self.timeout_spin.value()
        cfg.retries = self.retries_spin.value()
        cfg.record_types = [
            rtype for rtype, chip in self.type_chips.items() if chip.isChecked()
        ]
        cfg.service_discovery = self.service_switch.isChecked()
        cfg.axfr = self.axfr_switch.isChecked()

        cfg.concurrency = self.concurrency_spin.value()
        cfg.rate_limit = self.rate_spin.value()
        cfg.wildcard_check = self.wildcard_switch.isChecked()
        cfg.wildcard_filter = self.wildcard_filter_switch.isChecked()
        cfg.ct_logs = self.ct_switch.isChecked()
        cfg.ct_timeout = self.ct_timeout_spin.value()
        cfg.recursion_depth = self.recursion_spin.value()
        cfg.permutations = self.permutation_switch.isChecked()
        cfg.base_override = self.base_override.text().strip()
        cfg.extra_names = self.extra_names.toPlainText()
        cfg.dkim_selectors = self.dkim_field.text().strip()

        cfg.http_probe = self.http_switch.isChecked()
        cfg.http_timeout = self.http_timeout_spin.value()
        schemes = []
        if self.scheme_https.isChecked():
            schemes.append("https")
        if self.scheme_http.isChecked():
            schemes.append("http")
        cfg.http_schemes = schemes
        cfg.http_extra_ports = self.ports_field.text().strip()
        cfg.http_verify_tls = self.verify_switch.isChecked()
        cfg.http_follow_redirects = self.redirect_switch.isChecked()
        cfg.probe_concurrency = self.probe_concurrency_spin.value()

        cfg.scan_profile = str(self.profile_combo.currentData() or "regular")
        cfg.modules = {
            key: switch.isChecked() for key, switch in self.vuln_module_switches.items()
        }
        cfg.export_dir = self.export_dir_field.text().strip() or str(Path.home())
        cfg.auto_export = self.auto_export_switch.isChecked()
        cfg.clear_log_on_start = self.clear_log_switch.isChecked()
        return cfg

    def accept(self) -> None:
        cfg = self._collect()
        if not cfg.record_types:
            QMessageBox.warning(self, "Keine Record-Typen", "Bitte mindestens einen DNS-Record-Typ wählen.")
            return
        try:
            cfg.resolver_ips()
        except ValueError as exc:
            QMessageBox.warning(self, "Nameserver prüfen", str(exc))
            return
        try:
            cfg.http_ports()
        except ValueError as exc:
            QMessageBox.warning(self, "Ports prüfen", str(exc))
            return
        try:
            cfg.base_override = clean_base_override(cfg.base_override)
        except ValueError as exc:
            QMessageBox.warning(self, "Basis-Domain prüfen", str(exc))
            return
        if cfg.http_probe and not cfg.http_schemes:
            QMessageBox.warning(self, "Kein HTTP-Scheme", "Bitte https, http oder beides aktivieren.")
            return
        cfg.sanitize()
        self.cfg = cfg
        self.result_config = copy.deepcopy(cfg)
        super().accept()
