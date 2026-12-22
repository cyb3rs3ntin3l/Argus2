"""Wiederverwendbare Widgets für die Oberfläche."""

from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QKeySequence,
    QPainter,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .models import SEVERITY_COLORS, SOURCE_LABELS
from .theme import Palette, asset, mono_family, mono_font, ui_font

_STATE_TEXT = {
    "idle": "BEREIT",
    "running": "LÄUFT",
    "paused": "PAUSIERT",
    "stopping": "STOPPT",
    "done": "FERTIG",
    "stopped": "GESTOPPT",
    "error": "FEHLER",
}


class Badge(QLabel):
    """Status-Pille in der Kopfzeile."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.set_state("idle")

    def set_state(self, state: str, text: str | None = None) -> None:
        self.setProperty("state", state)
        self.setText(text or _STATE_TEXT.get(state, state.upper()))
        style = self.style()
        style.unpolish(self)
        style.polish(self)
        self.update()


class LogoMark(QLabel):
    """Weißes CS-Logo-Tile für Sidebar und Dialogkopf."""

    def __init__(self, size: int = 48, glow: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LogoMark")
        pixmap = QPixmap(asset("cs-mark.png"))
        if not pixmap.isNull():
            self.setPixmap(pixmap.scaled(
                size, size,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            ))
        self.setFixedSize(size, size)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if glow:
            effect = QGraphicsDropShadowEffect(self)
            effect.setBlurRadius(size * 0.75)
            effect.setColor(QColor(230, 0, 18, 110))
            effect.setOffset(0, 0)
            self.setGraphicsEffect(effect)


class TechFrame(QFrame):
    """Karte mit feinen roten Eckmarken im Schaltkreis-Stil."""

    def __init__(self, accent: bool = True, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._accent = accent

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        super().paintEvent(event)
        if not self._accent or self.width() < 34 or self.height() < 34:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(230, 0, 18, 145), 1))
        inset = 9.0
        length = 11.0
        width = float(self.width())
        height = float(self.height())
        painter.drawLine(QPointF(inset, inset), QPointF(inset + length, inset))
        painter.drawLine(QPointF(inset, inset), QPointF(inset, inset + length))
        painter.drawLine(QPointF(width - inset, height - inset), QPointF(width - inset - length, height - inset))
        painter.drawLine(QPointF(width - inset, height - inset), QPointF(width - inset, height - inset - length))
        painter.end()


class TechBackdrop(QWidget):
    """Weißes Raster mit dezenten Schaltkreis-Spuren im Hintergrund."""

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
        painter.fillRect(self.rect(), QColor(Palette.BG))
        width, height = self.width(), self.height()
        step = 28
        painter.setPen(QPen(QColor(231, 234, 238, 165), 1))
        for x in range(0, width, step):
            painter.drawLine(x, 0, x, height)
        for y in range(0, height, step):
            painter.drawLine(0, y, width, y)
        painter.setPen(QPen(QColor(222, 226, 232, 135), 1))
        for x in range(0, width, step * 5):
            painter.drawLine(x, 0, x, height)
        for y in range(0, height, step * 5):
            painter.drawLine(0, y, width, y)

        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if width > 120:
            x = float(width - 13)
            painter.setPen(QPen(QColor(230, 0, 18, 55), 1.2))
            painter.drawLine(QPointF(x, 96), QPointF(x, 224))
            painter.drawLine(QPointF(x, 224), QPointF(x - 18, 224))
            painter.drawLine(QPointF(x, 160), QPointF(x - 8, 160))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(230, 0, 18, 120))
            painter.drawEllipse(QPointF(x, 96), 2.6, 2.6)
            painter.drawEllipse(QPointF(x - 18, 224), 2.0, 2.0)
        if height > 260:
            x = 13.0
            painter.setPen(QPen(QColor(174, 180, 189, 80), 1))
            painter.drawLine(QPointF(x, height - 210), QPointF(x, height - 120))
            painter.drawLine(QPointF(x, height - 120), QPointF(x + 15, height - 120))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(160, 167, 177, 110))
            painter.drawEllipse(QPointF(x, height - 210), 2.0, 2.0)
        painter.end()


class StatCard(TechFrame):
    """Kleine Kennzahlen-Karte mit technischer Kennung."""

    def __init__(
        self,
        caption: str,
        accent: bool = False,
        index: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent=parent)
        self.setObjectName("StatCard")
        self.setMinimumHeight(78)
        layout = QGridLayout(self)
        layout.setContentsMargins(16, 9, 13, 9)
        layout.setHorizontalSpacing(6)
        layout.setVerticalSpacing(0)
        self.value = QLabel("0")
        self.value.setObjectName("StatValueAccent" if accent else "StatValue")
        self.index = QLabel(index)
        self.index.setObjectName("StatIndex")
        self.index.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
        self.caption = QLabel(caption.upper())
        self.caption.setObjectName("StatLabel")
        layout.addWidget(self.value, 0, 0, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.index, 0, 1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
        layout.addWidget(self.caption, 1, 0, 1, 2)
        layout.setColumnStretch(0, 1)
        layout.setRowStretch(2, 1)

    def set_value(self, value: int | str) -> None:
        if isinstance(value, int):
            text = f"{value:,}".replace(",", ".")
        else:
            text = str(value)
        self.value.setText(text)


class Switch(QCheckBox):
    """Kompakter Schalter für die Einstellungen."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(40, 22)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(40, 22)

    def hitButton(self, pos: Any) -> bool:  # noqa: N802
        return self.rect().contains(pos)

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        checked = self.isChecked()
        enabled = self.isEnabled()
        if not enabled:
            track = QColor("#EDEDF0")
        elif checked:
            track = QColor(Palette.RED)
        else:
            track = QColor("#D8D8DF")
        track_rect = QRectF(1, 2, 38, 18)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(track)
        painter.drawRoundedRect(track_rect, 9, 9)
        knob_x = 21.0 if checked else 4.0
        painter.setBrush(QColor("#FFFFFF"))
        painter.setPen(QPen(QColor(11, 11, 13, 28), 1))
        painter.drawEllipse(QRectF(knob_x, 4, 14, 14))
        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor(Palette.RED), 1))
            painter.drawRoundedRect(QRectF(0.5, 0.5, 39, 21), 10, 10)
        painter.end()


class Divider(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(1)
        self.setStyleSheet(f"background: {Palette.BORDER}; border: none;")


class RadarWidget(QWidget):
    """Radar-Reticle mit CS-Logo als Zentrum."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(132, 132)

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(12, 12, -12, -12)
        center = QPointF(rect.center())
        radius = min(rect.width(), rect.height()) / 2
        painter.setPen(QPen(QColor("#E4E8ED"), 1))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawEllipse(center, radius, radius)
        painter.drawEllipse(center, radius * 0.72, radius * 0.72)
        painter.setPen(QPen(QColor("#EDF0F3"), 1))
        painter.drawLine(QPointF(center.x() - radius, center.y()), QPointF(center.x() + radius, center.y()))
        painter.drawLine(QPointF(center.x(), center.y() - radius), QPointF(center.x(), center.y() + radius))
        painter.setPen(QPen(QColor(Palette.RED), 2.0))
        arc_rect = QRectF(center.x() - radius, center.y() - radius, radius * 2, radius * 2)
        painter.drawArc(arc_rect, 36 * 16, 70 * 16)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(Palette.RED))
        painter.drawEllipse(QPointF(center.x() + radius * 0.70, center.y() - radius * 0.70), 2.2, 2.2)
        pixmap = QPixmap(asset("cs-mark.png"))
        if not pixmap.isNull():
            target = QRectF(center.x() - 32, center.y() - 32, 64, 64)
            painter.drawPixmap(target, pixmap, QRectF(pixmap.rect()))
        else:
            painter.setBrush(QColor(Palette.RED))
            painter.drawEllipse(center, 4.2, 4.2)
        painter.end()


class EmptyState(QWidget):
    """Platzhalter, solange keine Ergebnisse vorliegen."""

    def __init__(self, title: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(8)
        layout.addStretch(2)
        radar = RadarWidget()
        layout.addWidget(radar, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addSpacing(4)
        self.heading = QLabel(title)
        self.heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.heading.setStyleSheet(f"color: {Palette.INK}; font-size: 18px; font-weight: 700;")
        self.description = QLabel(subtitle)
        self.description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.description.setWordWrap(True)
        self.description.setMaximumWidth(440)
        self.description.setMinimumHeight(38)
        self.description.setStyleSheet(f"color: {Palette.MUTED}; font-size: 12px;")
        layout.addWidget(self.heading)
        layout.addWidget(self.description, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(3)

    def set_text(self, title: str, subtitle: str = "") -> None:
        self.heading.setText(title)
        self.description.setText(subtitle)


class CopyTable(QTableView):
    """Tabelle, die die aktuelle Zelle mit Strg+C kopiert."""

    def keyPressEvent(self, event: Any) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Copy):
            index = self.currentIndex()
            if index.isValid():
                value = index.data(Qt.ItemDataRole.DisplayRole)
                QApplication.clipboard().setText(str(value or ""))
            return
        super().keyPressEvent(event)


class OptionRow(QWidget):
    """Eine Einstellungszeile mit Titel, Erklärung und Steuerelement."""

    def __init__(
        self,
        title: str,
        description: str = "",
        control: QWidget | None = None,
        stacked: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        if stacked:
            layout = QVBoxLayout(self)
            layout.setContentsMargins(0, 4, 0, 4)
            layout.setSpacing(4)
            text = QVBoxLayout()
            text.setSpacing(2)
            text.addWidget(self._title_label(title))
            if description:
                text.addWidget(self._description_label(description))
            layout.addLayout(text)
            if control is not None:
                layout.addWidget(control)
        else:
            layout = QHBoxLayout(self)
            layout.setContentsMargins(0, 5, 0, 5)
            layout.setSpacing(18)
            text = QVBoxLayout()
            text.setSpacing(2)
            text.addWidget(self._title_label(title))
            if description:
                text.addWidget(self._description_label(description))
            layout.addLayout(text, 1)
            if control is not None:
                layout.addWidget(control, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    @staticmethod
    def _title_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("OptionTitle")
        return label

    @staticmethod
    def _description_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("OptionDesc")
        label.setWordWrap(True)
        return label


class GroupCard(QFrame):
    """Gruppe von Einstellungen mit weißem Kartenhintergrund."""

    def __init__(self, title: str, description: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("GroupCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 12)
        layout.setSpacing(6)
        heading = QLabel(title.upper())
        heading.setObjectName("GroupTitle")
        layout.addWidget(heading)
        if description:
            lead = QLabel(description)
            lead.setObjectName("OptionDesc")
            lead.setWordWrap(True)
            layout.addWidget(lead)
        layout.addSpacing(2)
        self.content = QVBoxLayout()
        self.content.setSpacing(4)
        layout.addLayout(self.content)

    def add_row(self, row: QWidget) -> None:
        self.content.addWidget(row)

    def add_widget(self, widget: QWidget) -> None:
        self.content.addWidget(widget)


class DetailsPanel(QFrame):
    """Detailkarte unter der Tabelle."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("DetailsPanel")
        self.setMinimumHeight(102)
        self.setMaximumHeight(158)
        self._copy_value = ""
        self._url = ""
        self._mono = mono_family()

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 11, 16, 11)
        layout.setSpacing(12)

        accent = QFrame()
        accent.setFixedWidth(2)
        accent.setStyleSheet(f"background: {Palette.RED}; border-radius: 1px;")
        layout.addWidget(accent)

        self.body = QLabel()
        self.body.setObjectName("DetailsText")
        self.body.setTextFormat(Qt.TextFormat.RichText)
        self.body.setWordWrap(True)
        self.body.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.body.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout.addWidget(self.body, 1)

        buttons = QVBoxLayout()
        buttons.setSpacing(6)
        button_row = QHBoxLayout()
        button_row.setSpacing(6)
        self.copy_button = QPushButton("Kopieren")
        self.copy_button.setObjectName("SecondaryButton")
        self.copy_button.setFixedHeight(29)
        self.open_button = QPushButton("Öffnen")
        self.open_button.setObjectName("SecondaryButton")
        self.open_button.setFixedHeight(29)
        button_row.addWidget(self.copy_button)
        button_row.addWidget(self.open_button)
        buttons.addLayout(button_row)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.copy_button.clicked.connect(self._copy)
        self.open_button.clicked.connect(self._open)
        self.clear()

    def _copy(self) -> None:
        if not self._copy_value:
            return
        QApplication.clipboard().setText(self._copy_value)
        self.copy_button.setText("Kopiert")
        QTimer.singleShot(1200, lambda: self.copy_button.setText("Kopieren"))

    def _open(self) -> None:
        if self._url.startswith(("http://", "https://")):
            QDesktopServices.openUrl(QUrl(self._url))

    def clear(self) -> None:
        self._copy_value = ""
        self._url = ""
        self.copy_button.setEnabled(False)
        self.open_button.setEnabled(False)
        self.body.setToolTip("")
        self.body.setText(
            '<span style="color:#8E8E97; font-size:11px;">Wähle eine Zeile aus, '
            "um alle Details zu sehen.</span>"
        )

    def _mono_span(self, value: str, size: int = 12, weight: int = 600, color: str = Palette.INK) -> str:
        return (
            f'<span style="font-family:\'{self._mono}\'; font-size:{size}px; '
            f'font-weight:{weight}; color:{color};">{html.escape(value)}</span>'
        )

    @staticmethod
    def _field(label: str, value: str) -> str:
        return (
            f'<span style="color:#96969F; font-size:10px;">{label}</span> '
            f'<span style="color:#33333A;">{html.escape(value)}</span>'
        )

    @staticmethod
    def _short_list(values: list[str], limit: int = 3) -> str:
        if len(values) <= limit:
            return ", ".join(values)
        return ", ".join(values[:limit]) + f" +{len(values) - limit}"

    def show_subdomain(self, row: dict[str, Any]) -> None:
        http = row.get("http") or {}
        status_code = http.get("status")
        host = str(row.get("host", ""))
        chips: list[str] = []
        if status_code:
            chips.append(
                f'<span style="color:{Palette.RED}; font-weight:700; font-size:10px;">'
                f"LIVE · HTTP {status_code}</span>"
            )
        else:
            chips.append('<span style="color:#8E8E97; font-weight:700; font-size:10px;">NUR DNS</span>')
        if row.get("wildcard"):
            chips.append('<span style="color:#B00320; font-weight:700; font-size:10px;">WILDCARD</span>')
        source = SOURCE_LABELS.get(str(row.get("source", "")), str(row.get("source", "")))
        chips.append(f'<span style="color:#8E8E97; font-size:10px;">{html.escape(source)}</span>')
        if row.get("ttl"):
            chips.append(f'<span style="color:#8E8E97; font-size:10px;">TTL {html.escape(str(row["ttl"]))}</span>')

        fields: list[str] = []
        if row.get("ipv4"):
            fields.append(self._field("IPv4", self._short_list(row["ipv4"])))
        if row.get("ipv6"):
            fields.append(self._field("IPv6", self._short_list(row["ipv6"])))
        if row.get("cname"):
            fields.append(self._field("CNAME", self._short_list(row["cname"])))
        if http.get("title"):
            title = str(http["title"])
            fields.append(self._field("Titel", title[:110] + "…" if len(title) > 110 else title))
        elif http.get("server"):
            fields.append(self._field("Server", str(http["server"])))
        if http.get("url"):
            url = str(http["url"])
            fields.append(self._field("URL", url[:120] + "…" if len(url) > 120 else url))

        second_line = " &nbsp;&nbsp; ".join(fields[:3]) if fields else self._field("Status", "Keine weiteren Daten")
        third_line = ""
        if len(fields) > 3:
            third_line = "<br/>" + " &nbsp;&nbsp; ".join(fields[3:])
        self.body.setText(
            self._mono_span(host, 13, 700)
            + " &nbsp;&nbsp;"
            + " &nbsp;·&nbsp; ".join(chips)
            + "<br/>"
            + second_line
            + third_line
        )
        self._copy_value = host
        self._url = str(http.get("url") or "")
        self.copy_button.setEnabled(True)
        self.open_button.setEnabled(self._url.startswith(("http://", "https://")))
        tooltip_parts = [host]
        tooltip_parts.extend(fields)
        self.body.setToolTip("\n".join(part.replace("</span>", "").replace("<br/>", "\n") for part in tooltip_parts))

    def show_record(self, row: dict[str, Any]) -> None:
        rtype = str(row.get("type", ""))
        name = str(row.get("name", ""))
        value = str(row.get("value", ""))
        ttl = str(row.get("ttl", ""))
        title = (
            f'<span style="color:{Palette.RED}; font-size:10px; font-weight:700;">{html.escape(rtype)}</span>'
            f" &nbsp; {self._mono_span(name, 13, 700)}"
        )
        meta = f'<span style="color:#96969F; font-size:10px;">TTL</span> <span style="color:#33333A;">{html.escape(ttl)}</span>'
        if len(value) > 220:
            value_short = value[:217] + "…"
        else:
            value_short = value
        body = f'{meta} &nbsp;&nbsp; <span style="color:#33333A;">{html.escape(value_short)}</span>'
        self.body.setText(title + "<br/>" + body)
        self._copy_value = value
        self._url = ""
        self.copy_button.setEnabled(True)
        self.open_button.setEnabled(False)
        self.body.setToolTip(f"{rtype} · {name}\nTTL {ttl}\n{value}")

    def show_service(self, row: dict[str, Any]) -> None:
        port = str(row.get("port", ""))
        proto = str(row.get("protocol", "")).upper()
        state = str(row.get("state", "open"))
        cpes = list(row.get("cpes") or [])
        banner = str(row.get("banner") or "")
        chips = [
            f'<span style="color:{Palette.RED}; font-weight:700; font-size:10px;">{html.escape(state.upper())}</span>'
        ]
        if row.get("tunnel"):
            chips.append(f'<span style="color:#8E8E97; font-size:10px;">{html.escape(str(row["tunnel"]).upper())}</span>')
        if cpes:
            chips.append(f'<span style="color:#8E8E97; font-size:10px;">{len(cpes)} CPE</span>')
        fields: list[str] = []
        if row.get("name"):
            fields.append(self._field("Dienst", str(row["name"])))
        if row.get("product"):
            fields.append(self._field("Produkt", str(row["product"])))
        if row.get("version"):
            fields.append(self._field("Version", str(row["version"])))
        if row.get("extrainfo"):
            fields.append(self._field("Extrainfo", str(row["extrainfo"])))
        if row.get("method"):
            fields.append(self._field("Methode", str(row["method"])))
        if row.get("conf"):
            fields.append(self._field("Konfidenz", f"{row['conf']}/10"))
        if cpes:
            fields.append(self._field("CPE", self._short_list(cpes, 2)))
        if banner:
            fields.append(self._field("Banner", banner[:140] + "…" if len(banner) > 140 else banner))
        second_line = " &nbsp;&nbsp; ".join(fields[:3]) if fields else self._field("Status", "Keine weiteren Daten")
        third_line = ("<br/>" + " &nbsp;&nbsp; ".join(fields[3:])) if len(fields) > 3 else ""
        self.body.setText(
            self._mono_span(f"{port}/{proto}", 13, 700)
            + " &nbsp;&nbsp;"
            + " &nbsp;·&nbsp; ".join(chips)
            + "<br/>"
            + second_line
            + third_line
        )
        self._copy_value = f"{port}/{proto} " + (str(row.get("name") or ""))
        self._url = ""
        self.copy_button.setEnabled(True)
        self.open_button.setEnabled(False)
        tip = [f"{port}/{proto} ({state})"] + fields
        for script_id, output in (row.get("scripts") or {}).items():
            tip.append(f"NSE {script_id}: {output[:240]}")
        self.body.setToolTip("\n".join(part.replace("</span>", "").replace("<br/>", "\n") for part in tip))

    def show_finding(self, finding: Any) -> None:
        severity = finding.severity
        color = SEVERITY_COLORS.get(severity, Palette.MUTED)
        chips = [
            f'<span style="color:{color}; font-weight:800; font-size:10px;">'
            f"{html.escape(finding.severity_label)} · {html.escape(finding.score_text)}</span>",
            f'<span style="color:#8E8E97; font-size:10px;">{html.escape(finding.source_label)}</span>',
        ]
        if finding.category:
            chips.append(f'<span style="color:#8E8E97; font-size:10px;">{html.escape(str(finding.category))}</span>')
        fields: list[str] = []
        if finding.service:
            fields.append(self._field("Dienst", str(finding.service)))
        fields.append(self._field("Bewertung", str(finding.score_basis)))
        if finding.cpe:
            fields.append(self._field("CPE", str(finding.cpe)))
        if finding.description:
            desc = str(finding.description)
            fields.append(self._field("Beschreibung", desc[:130] + "…" if len(desc) > 130 else desc))
        title_text = finding.title
        if len(title_text) > 120:
            title_text = title_text[:117] + "…"
        second_line = " &nbsp;&nbsp; ".join(fields[:3]) if fields else ""
        third_line = ("<br/>" + " &nbsp;&nbsp; ".join(fields[3:])) if len(fields) > 3 else ""
        self.body.setText(
            self._mono_span(title_text, 12, 700)
            + " &nbsp;&nbsp;"
            + " &nbsp;·&nbsp; ".join(chips)
            + "<br/>"
            + second_line
            + third_line
        )
        self._copy_value = self.plain_finding_text(finding)
        refs = [str(ref) for ref in (finding.references or [])]
        self._url = next((ref for ref in refs if ref.startswith(("http://", "https://"))), "")
        self.copy_button.setEnabled(True)
        self.open_button.setEnabled(bool(self._url))
        tip = [finding.title, f"{finding.score_text} {finding.severity_label} · {finding.source_label}"]
        tip.extend(part.replace("</span>", "").replace("<br/>", "\n") for part in fields)
        tip.append("Doppelklick auf die Zeile öffnet alle Funddetails.")
        self.body.setToolTip("\n".join(tip))

    @staticmethod
    def plain_finding_text(finding: Any) -> str:
        lines = [
            f"{finding.score_text} {finding.severity_label} | {finding.source_label} | "
            f"{finding.identifier or finding.category}",
            finding.title,
            "",
        ]
        if finding.service:
            lines.append(f"Dienst: {finding.service}")
        lines.append("Bewertung: " + str(finding.score_basis))
        if finding.cpe:
            lines.append(f"CPE: {finding.cpe}")
        if finding.description:
            lines += ["", "Beschreibung:", str(finding.description)]
        if finding.evidence:
            lines += ["", "Nachweis:", str(finding.evidence)]
        if finding.references:
            lines += ["", "Referenzen:"] + [f"- {ref}" for ref in finding.references]
        return "\n".join(lines) + "\n"


class SelectCard(QCheckBox):
    """Wählbare Karte für Scan-Profile und Prüfmodule in der Sidebar."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        meta: str = "",
        tooltip: str = "",
        height: int = 54,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        if tooltip:
            self.setToolTip(tooltip)
        self.setStyleSheet("QCheckBox { background: transparent; border: none; padding: 0; spacing: 0; }")
        self._title = title
        self._subtitle = subtitle
        self._meta = meta
        self.setAccessibleName(title)

    def hitButton(self, pos: Any) -> bool:  # noqa: N802
        return self.rect().contains(pos)

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(150, self.height())

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        checked = self.isChecked()
        enabled = self.isEnabled()
        hover = self.underMouse() and enabled
        rect = QRectF(self.rect()).adjusted(0.6, 0.6, -0.6, -0.6)
        if not enabled:
            bg, border = "#F2F3F5", "#E6E9ED"
        elif checked:
            bg, border = "#FFFFFF", Palette.RED
        elif hover:
            bg, border = "#FFFFFF", "#AEB4BC"
        else:
            bg, border = "#FFFFFF", "#DDE1E6"
        painter.setBrush(QColor(bg))
        painter.setPen(QPen(QColor(border), 1.4 if checked else 1.0))
        painter.drawRoundedRect(rect, 7, 7)

        indicator = QRectF(11, rect.center().y() - 7, 14, 14)
        if checked:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(Palette.RED))
            painter.drawRoundedRect(indicator, 3, 3)
            pixmap = QPixmap(asset("check.svg"))
            if not pixmap.isNull():
                painter.drawPixmap(
                    QRectF(indicator.x() + 2.0, indicator.y() + 2.0, 10.0, 10.0),
                    pixmap,
                    QRectF(pixmap.rect()),
                )
        else:
            painter.setBrush(QColor("#FFFFFF"))
            painter.setPen(QPen(QColor("#C2C7CE"), 1.2))
            painter.drawRoundedRect(indicator, 3, 3)

        text_x = 33.0
        meta_width = 56.0 if self._meta else 0.0
        painter.setFont(mono_font(9, bold=True))
        painter.setPen(QColor(Palette.INK if enabled else Palette.SUBTLE))
        title_rect = QRectF(text_x, 7.0, rect.width() - text_x - meta_width - 8.0, 16.0)
        painter.drawText(
            title_rect,
            int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
            painter.fontMetrics().elidedText(self._title, Qt.TextElideMode.ElideRight, int(title_rect.width())),
        )
        if self._meta:
            painter.setFont(mono_font(8, bold=True))
            painter.setPen(QColor(Palette.RED if checked else Palette.MUTED))
            meta_rect = QRectF(rect.width() - meta_width - 6.0, 7.0, meta_width, 15.0)
            painter.drawText(
                meta_rect,
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                self._meta,
            )
        if self._subtitle:
            painter.setFont(ui_font(8))
            painter.setPen(QColor(Palette.MUTED if enabled else Palette.SUBTLE))
            sub_rect = QRectF(text_x, 25.0, rect.width() - text_x - 9.0, 16.0)
            painter.drawText(
                sub_rect,
                int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                painter.fontMetrics().elidedText(self._subtitle, Qt.TextElideMode.ElideRight, int(sub_rect.width())),
            )
        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor(Palette.RED), 1.0))
            painter.drawRoundedRect(rect.adjusted(2.0, 2.0, -2.0, -2.0), 5, 5)
        painter.end()


class WordlistRow(QFrame):
    """Kompakte Zeile für eine Auth-Wortliste (Benutzer oder Passwörter)."""

    loadRequested = Signal()
    resetRequested = Signal()

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("WordlistPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 7, 10, 8)
        layout.setSpacing(4)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(6)
        kicker = QLabel(title.upper())
        kicker.setStyleSheet(
            f"color: #8F949D; font-family: '{mono_family()}'; font-size: 9px; font-weight: 800;"
        )
        self.state_label = QLabel("Standard · 0")
        self.state_label.setStyleSheet(f"color: {Palette.SIDEBAR_TEXT}; font-size: 11px; font-weight: 600;")
        self.reset_button = QPushButton("RESET")
        self.reset_button.setObjectName("MiniGhost")
        self.reset_button.setFixedHeight(22)
        self.reset_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_button.setToolTip("Integrierte Top-100-Standardliste wiederherstellen")
        self.reset_button.clicked.connect(self.resetRequested.emit)
        top.addWidget(kicker)
        top.addStretch(1)
        top.addWidget(self.reset_button)
        layout.addLayout(top)

        bottom = QHBoxLayout()
        bottom.setContentsMargins(0, 0, 0, 0)
        bottom.setSpacing(6)
        bottom.addWidget(self.state_label, 1)
        self.load_button = QPushButton("LADEN")
        self.load_button.setObjectName("MiniGhost")
        self.load_button.setFixedHeight(22)
        self.load_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.load_button.setToolTip("Eigene Wortliste laden (TXT, eine Zeile pro Eintrag)")
        self.load_button.clicked.connect(self.loadRequested.emit)
        bottom.addWidget(self.load_button)
        layout.addLayout(bottom)
        self.set_state("Standard · 0", "Standardliste", False)

    def set_state(self, text: str, tooltip: str, custom: bool) -> None:
        self.state_label.setText(text)
        self.state_label.setToolTip(tooltip)
        self.state_label.setStyleSheet(
            f"color: {Palette.RED_BRIGHT if custom else Palette.SIDEBAR_TEXT}; font-size: 11px; font-weight: 600;"
        )
        self.reset_button.setEnabled(custom)
