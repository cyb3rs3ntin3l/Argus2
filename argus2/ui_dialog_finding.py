"""Funddetails-Dialog im CS-Recon-Design (hell, weiß-rot-schwarz)."""

from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, APP_VENDOR, __version__
from .core.exporters import detail_lines
from .core.models import SEVERITY_LABELS
from .models import SEVERITY_COLORS
from .theme import Palette, mono_family
from .widgets import LogoMark


def _section(title: str) -> QWidget:
    wrapper = QWidget()
    layout = QHBoxLayout(wrapper)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    bar = QFrame()
    bar.setFixedSize(2, 13)
    bar.setStyleSheet(f"background: {Palette.RED}; border: none; border-radius: 1px;")
    label = QLabel(title.upper())
    label.setObjectName("GroupTitle")
    layout.addWidget(bar)
    layout.addWidget(label)
    layout.addStretch(1)
    return wrapper


def _text_label(text: str, mono: bool = False, color: str = Palette.BODY, size: int = 12, weight: int = 400) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
    family = f"font-family: '{mono_family()}';" if mono else ""
    label.setStyleSheet(f"color: {color}; font-size: {size}px; font-weight: {weight}; {family}")
    return label


class FindingDetailDialog(QDialog):
    """Zeigt alle Details eines Fundes (Beschreibung, Nachweis, Referenzen)."""

    def __init__(self, finding: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.finding = finding
        self.setObjectName("SettingsDialog")
        self.setWindowTitle(f"Funddetails · {APP_NAME}")
        self.setModal(True)
        self.setMinimumSize(700, 560)
        self.resize(840, 740)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # --- Kopfzeile ------------------------------------------------------
        header = QFrame()
        header.setObjectName("DialogHeader")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(24, 14, 24, 14)
        header_layout.setSpacing(13)
        header_layout.addWidget(LogoMark(40), 0, Qt.AlignmentFlag.AlignVCenter)
        header_text = QVBoxLayout()
        header_text.setSpacing(2)
        kicker = QLabel(f"{APP_VENDOR.upper()}  //  FUNDDETAILS")
        kicker.setObjectName("HeaderKicker")
        title = QLabel("Schwachstellen-Fund")
        title.setObjectName("DialogTitle")
        self.header_sub = QLabel(f"{APP_NAME} {__version__} · Bewertung, Nachweis und Referenzen")
        self.header_sub.setObjectName("DialogSub")
        header_text.addWidget(kicker)
        header_text.addWidget(title)
        header_text.addWidget(self.header_sub)
        header_layout.addLayout(header_text, 1)

        severity = finding.severity
        color = SEVERITY_COLORS.get(severity, Palette.MUTED)
        self.severity_badge = QLabel(f"{finding.score_text} · {SEVERITY_LABELS.get(severity, severity.upper())}")
        self.severity_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.severity_badge.setFixedHeight(28)
        self.severity_badge.setStyleSheet(
            f"background: {color}; color: #FFFFFF; border-radius: 5px; padding: 0 12px; "
            f"font-family: '{mono_family()}'; font-size: 11px; font-weight: 800;"
        )
        header_layout.addWidget(self.severity_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addWidget(header)

        # --- Inhalt ---------------------------------------------------------
        scroll = QScrollArea()
        scroll.setObjectName("SettingsScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("SettingsPage")
        col = QVBoxLayout(content)
        col.setContentsMargins(24, 18, 24, 22)
        col.setSpacing(12)

        meta = QVBoxLayout()
        meta.setSpacing(5)
        title_label = _text_label(str(finding.title), color=Palette.INK, size=16, weight=800)
        meta.addWidget(title_label)
        bits = [f"Quelle: {finding.source_label}"]
        if finding.identifier:
            bits.append(f"Kennung: {finding.identifier}")
        if finding.service:
            bits.append(f"Dienst: {finding.service}")
        if finding.category:
            bits.append(f"Kategorie: {finding.category}")
        bits.append(f"Bewertung: {finding.score_basis}")
        bit_labels: list[str] = []
        for bit in bits:
            bit_labels.append(
                f'<span style="color:#8C919A; font-size:11px;">{html.escape(bit)}</span>'
            )
        meta_label = QLabel(" &nbsp;·&nbsp; ".join(bit_labels))
        meta_label.setTextFormat(Qt.TextFormat.RichText)
        meta_label.setWordWrap(True)
        meta.addWidget(meta_label)
        col.addLayout(meta)

        line = QFrame()
        line.setFixedHeight(1)
        line.setStyleSheet(f"background: {Palette.BORDER}; border: none;")
        col.addWidget(line)

        if finding.description:
            col.addWidget(_section("Beschreibung"))
            box = QFrame()
            box.setObjectName("GroupCard")
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(14, 11, 14, 11)
            box_layout.addWidget(_text_label(str(finding.description), color=Palette.BODY, size=12))
            col.addWidget(box)

        if finding.evidence:
            col.addWidget(_section("Nachweis"))
            box = QFrame()
            box.setObjectName("GroupCard")
            box.setStyleSheet(
                f"QFrame#GroupCard {{ background: #0B0C10; border: 1px solid #1E222A; "
                f"border-left: 3px solid {Palette.RED}; border-radius: 7px; }}"
            )
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(14, 11, 14, 11)
            box_layout.addWidget(
                _text_label(str(finding.evidence), mono=True, color="#D6D9DF", size=11, weight=500)
            )
            col.addWidget(box)

        details = detail_lines(finding)
        if details:
            col.addWidget(_section("Details"))
            box = QFrame()
            box.setObjectName("GroupCard")
            grid = QGridLayout(box)
            grid.setContentsMargins(14, 11, 14, 11)
            grid.setHorizontalSpacing(16)
            grid.setVerticalSpacing(7)
            grid.setColumnStretch(1, 1)
            grid.setColumnMinimumWidth(0, 150)
            for row, (label_text, value) in enumerate(details):
                key_label = QLabel(label_text)
                key_label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
                key_label.setWordWrap(True)
                key_label.setStyleSheet("color: #7E838C; font-size: 11px; font-weight: 600;")
                is_secret = label_text in ("Benutzername", "Passwort")
                val_label = QLabel(value)
                val_label.setWordWrap(True)
                val_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                val_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
                val_label.setStyleSheet(
                    f"color: {Palette.RED_DARK if is_secret else Palette.BODY}; "
                    f"font-family: '{mono_family()}'; font-size: 11px; "
                    f"font-weight: {700 if is_secret else 400};"
                )
                grid.addWidget(key_label, row, 0)
                grid.addWidget(val_label, row, 1)
            col.addWidget(box)

        if finding.cvss_vector:
            col.addWidget(_section("CVSS-Vektor"))
            box = QFrame()
            box.setObjectName("GroupCard")
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(14, 10, 14, 10)
            box_layout.addWidget(_text_label(str(finding.cvss_vector), mono=True, color=Palette.BODY, size=11, weight=600))
            col.addWidget(box)

        if finding.references:
            col.addWidget(_section(f"Referenzen ({len(finding.references)})"))
            box = QFrame()
            box.setObjectName("GroupCard")
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(14, 10, 14, 10)
            box_layout.setSpacing(5)
            for url in finding.references[:24]:
                escaped = html.escape(str(url), quote=True)
                link = QLabel(
                    f'<a href="{escaped}" style="color:{Palette.RED_DARK}; text-decoration:none;">'
                    f"{html.escape(str(url))}</a>"
                )
                link.setWordWrap(True)
                link.setTextFormat(Qt.TextFormat.RichText)
                link.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
                link.setOpenExternalLinks(True)
                link.setStyleSheet(f"font-family: '{mono_family()}'; font-size: 11px; background: transparent;")
                box_layout.addWidget(link)
            if len(finding.references) > 24:
                more = QLabel(f"… und {len(finding.references) - 24} weitere Referenz(en)")
                more.setStyleSheet("color: #8C919A; font-size: 11px;")
                box_layout.addWidget(more)
            col.addWidget(box)

        col.addStretch(1)
        scroll.setWidget(content)
        root.addWidget(scroll, 1)

        # --- Fußzeile -------------------------------------------------------
        footer = QFrame()
        footer.setObjectName("DialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(24, 12, 24, 12)
        footer_layout.setSpacing(10)
        self.copy_button = QPushButton("In Zwischenablage kopieren")
        self.copy_button.setObjectName("SecondaryButton")
        self.copy_button.setMinimumHeight(36)
        self.copy_button.clicked.connect(self._copy_to_clipboard)
        close_button = QPushButton("Schließen")
        close_button.setObjectName("PrimaryButton")
        close_button.setMinimumHeight(36)
        close_button.setFixedWidth(132)
        close_button.clicked.connect(self.accept)
        footer_layout.addWidget(self.copy_button)
        footer_layout.addStretch(1)
        footer_layout.addWidget(close_button)
        root.addWidget(footer)

        self._copy_reset = QTimer(self)
        self._copy_reset.setSingleShot(True)
        self._copy_reset.timeout.connect(lambda: self.copy_button.setText("In Zwischenablage kopieren"))

    def build_plain_text(self) -> str:
        finding = self.finding
        lines = [
            f"{finding.score_text} {SEVERITY_LABELS.get(finding.severity, finding.severity)} | "
            f"{finding.source_label} | {finding.identifier or finding.category}",
            finding.title,
            "",
        ]
        if finding.service:
            lines.append(f"Dienst: {finding.service}")
        basis = finding.score_basis + (f" ({finding.cvss_vector})" if finding.cvss_vector else "")
        lines.append(f"Bewertung: {basis}")
        if finding.cpe:
            lines.append(f"CPE: {finding.cpe}")
        if finding.description:
            lines += ["", "Beschreibung:", finding.description]
        if finding.evidence:
            lines += ["", "Nachweis:", finding.evidence]
        details = detail_lines(finding)
        if details:
            lines += ["", "Details:"]
            for label, value in details:
                lines.append(f"- {label}: {value}")
        if finding.references:
            lines += ["", "Referenzen:"] + [f"- {ref}" for ref in finding.references]
        return "\n".join(lines) + "\n"

    def _copy_to_clipboard(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.build_plain_text())
        self.copy_button.setText("Kopiert")
        self._copy_reset.start(1500)
