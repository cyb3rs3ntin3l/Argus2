"""Qt-Modelle für die Ergebnistabellen."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor

from .core.models import SEVERITY_ORDER, Finding
from .theme import Palette, mono_font, ui_font

SORT_ROLE = Qt.ItemDataRole.UserRole + 1


def _invalidate_filter(proxy: QSortFilterProxyModel) -> None:
    """Filter neu auswerten; je nach Qt-Version über die aktuelle oder alte API."""

    direction = getattr(QSortFilterProxyModel, "Direction", None)
    if direction is not None and hasattr(proxy, "beginFilterChange") and hasattr(proxy, "endFilterChange"):
        proxy.beginFilterChange()
        proxy.endFilterChange(direction.Rows)
    elif hasattr(proxy, "invalidateRowsFilter"):
        proxy.invalidateRowsFilter()
    else:
        proxy.invalidateFilter()

SEVERITY_COLORS = {
    "critical": "#D00012",
    "high": "#D9480F",
    "medium": "#A16207",
    "low": "#5F6B7A",
    "info": "#8A8F98",
}

SOURCE_LABELS = {
    "Wordlist": "Wordlist",
    "CT-Log": "CT-Log",
    "Record": "DNS-Record",
    "TXT": "TXT",
    "CNAME": "CNAME",
    "AXFR": "AXFR",
    "Permutation": "Permutation",
    "Rekursion": "Rekursion",
    "Eingabe": "Eingabe",
    "Ziel": "Ziel-URL",
}


def _join_limited(values: list[str], limit: int = 2) -> str:
    if not values:
        return "—"
    if len(values) <= limit:
        return ", ".join(values)
    return ", ".join(values[:limit]) + f" +{len(values) - limit}"


class SubdomainModel(QAbstractTableModel):
    """Tabelle aller gefundenen Subdomains."""

    HEADERS = ["HOST", "STATUS", "IPv4", "IPv6", "CNAME", "HTTP", "TITEL / SERVER", "QUELLE"]

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[dict[str, Any]] = []
        self._by_host: dict[str, int] = {}
        self._font_mono = mono_font(10)
        self._font_host = mono_font(10, bold=True)
        self._font_bold = ui_font(9, bold=True)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self.rows)):
            return None
        row = self.rows[index.row()]
        column = index.column()
        http = row.get("http") or {}
        status_code = http.get("status")
        wildcard = bool(row.get("wildcard"))

        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return row["host"]
            if column == 1:
                if status_code:
                    return "LIVE"
                return "DNS"
            if column == 2:
                return _join_limited(row.get("ipv4") or [], 1)
            if column == 3:
                return _join_limited(row.get("ipv6") or [], 1)
            if column == 4:
                return _join_limited(row.get("cname") or [], 1)
            if column == 5:
                return str(status_code) if status_code else "—"
            if column == 6:
                return http.get("title") or http.get("server") or "—"
            if column == 7:
                label = SOURCE_LABELS.get(row.get("source", ""), row.get("source", "—"))
                return f"{label} · WILD" if wildcard else label
        elif role == Qt.ItemDataRole.FontRole:
            if column == 0:
                return self._font_host
            if column in (2, 3, 4, 5):
                return self._font_mono
            if column == 1:
                return self._font_bold
        elif role == Qt.ItemDataRole.ForegroundRole:
            if column == 1:
                return QColor(Palette.RED) if status_code else QColor(Palette.MUTED)
            if column == 5:
                if status_code:
                    return QColor(Palette.RED if status_code < 400 else Palette.MUTED)
                return QColor(Palette.SUBTLE)
            if column == 0:
                return QColor(Palette.INK)
            if column == 7:
                return QColor(Palette.MUTED)
            return QColor(Palette.BODY)
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if column in (1, 5):
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        elif role == Qt.ItemDataRole.ToolTipRole:
            parts = [row["host"]]
            if row.get("ipv4"):
                parts.append("IPv4: " + ", ".join(row["ipv4"]))
            if row.get("ipv6"):
                parts.append("IPv6: " + ", ".join(row["ipv6"]))
            if row.get("cname"):
                parts.append("CNAME: " + ", ".join(row["cname"]))
            if http:
                parts.append(f"HTTP {http.get('status', '—')} · {http.get('url', '')}")
                if http.get("server"):
                    parts.append("Server: " + str(http["server"]))
                if http.get("title"):
                    parts.append("Titel: " + str(http["title"]))
            if wildcard:
                parts.append("Wildcard-Treffer")
            parts.append("Quelle: " + str(row.get("source", "")))
            return "\n".join(parts)
        elif role == SORT_ROLE:
            if column == 0:
                return row["host"]
            if column == 1:
                return 2 if status_code else 1
            if column == 2:
                return ", ".join(row.get("ipv4") or [])
            if column == 3:
                return ", ".join(row.get("ipv6") or [])
            if column == 4:
                return ", ".join(row.get("cname") or [])
            if column == 5:
                return int(status_code or 0)
            if column == 6:
                return (http.get("title") or http.get("server") or "").lower()
            if column == 7:
                return SOURCE_LABELS.get(row.get("source", ""), "").lower()
        elif role == Qt.ItemDataRole.UserRole:
            return row
        return None

    def add_result(self, data: dict[str, Any]) -> int:
        host = data.get("host", "")
        if not host:
            return -1
        if host in self._by_host:
            row_index = self._by_host[host]
            merged = dict(self.rows[row_index])
            merged.update(data)
            merged["http"] = data.get("http") or self.rows[row_index].get("http")
            self.rows[row_index] = merged
            left = self.index(row_index, 0)
            right = self.index(row_index, self.columnCount() - 1)
            self.dataChanged.emit(left, right)
            return row_index
        position = len(self.rows)
        self.beginInsertRows(QModelIndex(), position, position)
        self.rows.append(dict(data))
        self._by_host[host] = position
        self.endInsertRows()
        return position

    def update_probe(self, host: str, http: dict[str, Any] | None) -> None:
        row_index = self._by_host.get(host)
        if row_index is None:
            return
        self.rows[row_index]["http"] = http
        left = self.index(row_index, 0)
        right = self.index(row_index, self.columnCount() - 1)
        self.dataChanged.emit(left, right)

    def clear(self) -> None:
        self.beginResetModel()
        self.rows = []
        self._by_host = {}
        self.endResetModel()

    def row_at_source(self, source_row: int) -> dict[str, Any] | None:
        if 0 <= source_row < len(self.rows):
            return self.rows[source_row]
        return None

    def all_rows(self) -> list[dict[str, Any]]:
        return list(self.rows)

    def live_count(self) -> int:
        return sum(1 for row in self.rows if (row.get("http") or {}).get("status"))


class RecordModel(QAbstractTableModel):
    """Tabelle aller DNS-Records."""

    HEADERS = ["TYP", "NAME", "TTL", "WERT"]
    TYPE_ORDER = {
        "A": 0, "AAAA": 1, "CNAME": 2, "MX": 3, "NS": 4, "SOA": 5, "TXT": 6,
        "CAA": 7, "SRV": 8, "PTR": 9, "DS": 10, "DNSKEY": 11,
    }

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[dict[str, Any]] = []
        self._keys: set[tuple[str, str, str]] = set()
        self._font_mono = mono_font(10)
        self._font_type = mono_font(9, bold=True)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self.rows)):
            return None
        row = self.rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return row["type"]
            if column == 1:
                return row["name"]
            if column == 2:
                return str(row.get("ttl", ""))
            if column == 3:
                return row["value"]
        elif role == Qt.ItemDataRole.FontRole:
            if column == 0:
                return self._font_type
            if column in (1, 3):
                return self._font_mono
        elif role == Qt.ItemDataRole.ForegroundRole:
            if column == 0:
                return QColor(Palette.RED)
            if column == 1:
                return QColor(Palette.INK)
            if column == 2:
                return QColor(Palette.SUBTLE)
            return QColor(Palette.BODY)
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if column == 2:
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        elif role == Qt.ItemDataRole.ToolTipRole:
            return f"{row['type']} · {row['name']}\nTTL {row.get('ttl', '')}\n{row['value']}"
        elif role == SORT_ROLE:
            if column == 0:
                return self.TYPE_ORDER.get(row["type"], 99)
            if column == 1:
                return row["name"]
            if column == 2:
                return int(row.get("ttl", 0) or 0)
            if column == 3:
                return row["value"].lower()
        elif role == Qt.ItemDataRole.UserRole:
            return row
        return None

    def add_record(self, data: dict[str, Any]) -> int:
        key = (str(data.get("type", "")), str(data.get("name", "")), str(data.get("value", "")))
        if key in self._keys:
            return -1
        position = len(self.rows)
        self.beginInsertRows(QModelIndex(), position, position)
        self.rows.append(dict(data))
        self._keys.add(key)
        self.endInsertRows()
        return position

    def clear(self) -> None:
        self.beginResetModel()
        self.rows = []
        self._keys = set()
        self.endResetModel()

    def row_at_source(self, source_row: int) -> dict[str, Any] | None:
        if 0 <= source_row < len(self.rows):
            return self.rows[source_row]
        return None

    def all_rows(self) -> list[dict[str, Any]]:
        return list(self.rows)


class RecordProxy(QSortFilterProxyModel):
    """Sortiert Records innerhalb eines Typs zusätzlich nach Name und Wert."""

    def __init__(self) -> None:
        super().__init__()
        self._terms: list[str] = []
        self.setDynamicSortFilter(True)
        self.setSortRole(SORT_ROLE)
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def set_terms(self, text: str) -> None:
        self._terms = [part.lower() for part in text.split() if part]
        _invalidate_filter(self)

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:  # noqa: N802
        if left.column() == 0 and right.column() == 0:
            left_type = left.data(SORT_ROLE)
            right_type = right.data(SORT_ROLE)
            if left_type != right_type:
                return bool(left_type < right_type)
            left_row = left.data(Qt.ItemDataRole.UserRole) or {}
            right_row = right.data(Qt.ItemDataRole.UserRole) or {}
            left_key = (str(left_row.get("name", "")).lower(), str(left_row.get("value", "")).lower())
            right_key = (str(right_row.get("name", "")).lower(), str(right_row.get("value", "")).lower())
            return left_key < right_key
        return super().lessThan(left, right)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:  # noqa: N802
        if not self._terms:
            return True
        model = self.sourceModel()
        if model is None:
            return True
        blob = " ".join(
            str(model.data(model.index(source_row, column, source_parent), Qt.ItemDataRole.DisplayRole) or "").lower()
            for column in range(model.columnCount())
        )
        return all(term in blob for term in self._terms)


class FilterProxy(QSortFilterProxyModel):
    """Einfacher Mehrwort-Filter über alle Spalten."""

    def __init__(self) -> None:
        super().__init__()
        self._terms: list[str] = []
        self.setDynamicSortFilter(True)
        self.setSortRole(SORT_ROLE)
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def set_terms(self, text: str) -> None:
        self._terms = [part.lower() for part in text.split() if part]
        _invalidate_filter(self)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:  # noqa: N802
        if not self._terms:
            return True
        model = self.sourceModel()
        if model is None:
            return True
        values: list[str] = []
        columns = model.columnCount()
        for column in range(columns):
            index = model.index(source_row, column, source_parent)
            value = model.data(index, Qt.ItemDataRole.DisplayRole)
            if value is not None:
                values.append(str(value).lower())
        blob = " ".join(values)
        return all(term in blob for term in self._terms)


class ServiceModel(QAbstractTableModel):
    """Tabelle der bei der Nmap-Discovery erkannten Dienste."""

    HEADERS = ["PORT", "PROTO", "DIENST", "PRODUKT", "VERSION", "CPE / BANNER"]

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[dict[str, Any]] = []
        self._font_mono = mono_font(10)
        self._font_mono_bold = mono_font(10, bold=True)
        self._font_bold = ui_font(9, bold=True)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self.rows)):
            return None
        row = self.rows[index.row()]
        column = index.column()
        cpes = row.get("cpes") or []
        banner = row.get("banner") or ""
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return str(row.get("port", ""))
            if column == 1:
                return str(row.get("protocol", "")).upper()
            if column == 2:
                return row.get("name") or "unbekannt"
            if column == 3:
                return row.get("product") or "—"
            if column == 4:
                return row.get("version") or "—"
            if column == 5:
                parts = []
                if cpes:
                    parts.append("CPE: " + ", ".join(cpes))
                if banner:
                    parts.append("Banner: " + banner)
                return " · ".join(parts) or "—"
        elif role == Qt.ItemDataRole.FontRole:
            if column in (0, 1, 4):
                return self._font_mono_bold if column in (0, 1) else self._font_mono
            if column == 2:
                return self._font_bold
        elif role == Qt.ItemDataRole.ForegroundRole:
            if column == 0:
                return QColor(Palette.INK)
            if column == 1:
                return QColor(Palette.RED) if str(row.get("protocol", "")) == "tcp" else QColor("#A16207")
            if column == 2:
                return QColor(Palette.BODY)
            if column == 3:
                return QColor(Palette.INK)
            if column == 4:
                return QColor(Palette.BODY)
            return QColor(Palette.MUTED)
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if column in (0, 1):
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        elif role == Qt.ItemDataRole.ToolTipRole:
            parts = [f"Port {row.get('port')}/{row.get('protocol')} ({row.get('state', 'open')})"]
            parts.append("Dienst: " + str(row.get("name") or "unbekannt"))
            if row.get("product"):
                parts.append("Produkt: " + str(row["product"]))
            if row.get("version"):
                parts.append("Version: " + str(row["version"]))
            if row.get("tunnel"):
                parts.append("Tunnel: " + str(row["tunnel"]))
            if row.get("extrainfo"):
                parts.append("Extrainfo: " + str(row["extrainfo"]))
            if cpes:
                parts.append("CPE: " + ", ".join(cpes))
            if banner:
                parts.append("Banner: " + banner)
            for script_id, output in (row.get("scripts") or {}).items():
                parts.append(f"NSE {script_id}: {output[:240]}")
            return "\n".join(parts)
        elif role == SORT_ROLE:
            if column == 0:
                return int(row.get("port", 0) or 0)
            if column == 1:
                return str(row.get("protocol", ""))
            if column == 2:
                return str(row.get("name", "")).lower()
            if column == 3:
                return str(row.get("product", "")).lower()
            if column == 4:
                return str(row.get("version", "")).lower()
            if column == 5:
                return (", ".join(cpes) + " " + banner).lower()
        elif role == Qt.ItemDataRole.UserRole:
            return row
        return None

    def set_services(self, services: list[Any]) -> None:
        rows = [service.to_dict() if hasattr(service, "to_dict") else dict(service) for service in services]
        rows.sort(key=lambda item: (int(item.get("port", 0) or 0), str(item.get("protocol", ""))))
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def clear(self) -> None:
        self.beginResetModel()
        self.rows = []
        self.endResetModel()

    def all_rows(self) -> list[dict[str, Any]]:
        return list(self.rows)


class FindingModel(QAbstractTableModel):
    """Tabelle aller Schwachstellen-Funde."""

    HEADERS = ["SCHWERE", "SCORE", "QUELLE", "KENNUNG", "TITEL", "DIENST"]

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[Finding] = []
        self._font_mono = mono_font(10)
        self._font_mono_bold = mono_font(10, bold=True)
        self._font_bold = ui_font(9, bold=True)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self.rows)):
            return None
        finding = self.rows[index.row()]
        column = index.column()
        color = SEVERITY_COLORS.get(finding.severity, Palette.MUTED)
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return finding.severity_label
            if column == 1:
                return finding.score_text
            if column == 2:
                return finding.source_label
            if column == 3:
                return finding.identifier or finding.category or "—"
            if column == 4:
                return finding.title
            if column == 5:
                return finding.service or "—"
        elif role == Qt.ItemDataRole.FontRole:
            if column in (0, 1):
                return self._font_mono_bold
            if column == 2:
                return self._font_bold
            if column == 3:
                return self._font_mono
            if column == 4:
                return ui_font(10, bold=True)
        elif role == Qt.ItemDataRole.ForegroundRole:
            if column in (0, 1):
                return QColor(color)
            if column == 4:
                return QColor(Palette.INK)
            if column == 2:
                return QColor(Palette.MUTED)
            if column == 3:
                return QColor(Palette.BODY)
            if column == 5:
                return QColor(Palette.MUTED)
            return QColor(Palette.BODY)
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if column in (0, 1):
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        elif role == Qt.ItemDataRole.ToolTipRole:
            lines = [f"{finding.score_text} {finding.severity_label} · {finding.source_label}", finding.title]
            if finding.service:
                lines.append("Dienst: " + finding.service)
            lines.append("Bewertung: " + finding.score_basis)
            if finding.cpe:
                lines.append("CPE: " + finding.cpe)
            lines.append("Doppelklick öffnet die Funddetails.")
            return "\n".join(lines)
        elif role == SORT_ROLE:
            if column == 0:
                return SEVERITY_ORDER.get(finding.severity, 9)
            if column == 1:
                return float(finding.score or 0.0)
            if column == 2:
                return finding.source_label.lower()
            if column == 3:
                return (finding.identifier or finding.category or "").lower()
            if column == 4:
                return finding.title.lower()
            if column == 5:
                return (finding.service or "").lower()
        elif role == Qt.ItemDataRole.UserRole:
            return finding
        return None

    def add_finding(self, finding: Finding) -> int:
        position = len(self.rows)
        self.beginInsertRows(QModelIndex(), position, position)
        self.rows.append(finding)
        self.endInsertRows()
        return position

    def set_findings(self, findings: list[Finding]) -> None:
        self.beginResetModel()
        self.rows = list(findings)
        self.endResetModel()

    def clear(self) -> None:
        self.beginResetModel()
        self.rows = []
        self.endResetModel()

    def all_findings(self) -> list[Finding]:
        return list(self.rows)


class FindingProxy(FilterProxy):
    """Filter-Proxy mit zusätzlicher Filterung nach Schweregrad."""

    def __init__(self) -> None:
        super().__init__()
        self.severity_filter = "all"

    def set_severity(self, severity: str) -> None:
        self.severity_filter = severity or "all"
        _invalidate_filter(self)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:  # noqa: N802
        model = self.sourceModel()
        if model is not None and self.severity_filter != "all":
            finding = model.data(model.index(source_row, 0, source_parent), Qt.ItemDataRole.UserRole)
            if isinstance(finding, Finding) and finding.severity != self.severity_filter:
                return False
        return super().filterAcceptsRow(source_row, source_parent)
