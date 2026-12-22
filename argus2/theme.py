"""Farben, Schriften und Qt-Stylesheet für ARGUS 2.0 (Design: CS Recon)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QFont, QFontDatabase

ASSETS = Path(__file__).resolve().parent.parent / "assets"


class Palette:
    INK = "#08090B"
    BODY = "#2A2E34"
    MUTED = "#6F747C"
    SUBTLE = "#969AA2"
    PAPER = "#FFFFFF"
    BG = "#F3F4F6"
    BORDER = "#E2E5E9"
    BORDER_STRONG = "#D3D7DD"
    RED = "#E60012"
    RED_BRIGHT = "#FF2B37"
    RED_DARK = "#B0000F"
    RED_SOFT = "#FDEBEE"
    RED_LINE = "#F2C5CB"
    SIDEBAR = "#08090C"
    SIDEBAR_SURFACE = "#111318"
    SIDEBAR_BORDER = "#282C33"
    SIDEBAR_TEXT = "#F4F5F7"
    SIDEBAR_MUTED = "#8A8F98"
    SELECT = "#FCEDEF"
    ROW_ALT = "#F9FAFB"
    GRID = "#E7EAEE"
    STEEL = "#D9DDE3"


def _pick(candidates: list[str], fallback: str) -> str:
    try:
        available = set(QFontDatabase.families())
    except Exception:
        return fallback
    for family in candidates:
        if family in available:
            return family
    return fallback


def ui_family() -> str:
    return _pick(
        ["Inter", "SF Pro Display", "Ubuntu", "Cantarell", "Noto Sans", "DejaVu Sans"],
        "DejaVu Sans",
    )


def mono_family() -> str:
    return _pick(
        ["JetBrains Mono", "Fira Code", "Ubuntu Mono", "DejaVu Sans Mono", "Liberation Mono"],
        "DejaVu Sans Mono",
    )


def ui_font(size: int = 10, bold: bool = False) -> QFont:
    font = QFont(ui_family(), size)
    if bold:
        font.setWeight(QFont.Weight.DemiBold)
    return font


def mono_font(size: int = 10, bold: bool = False) -> QFont:
    font = QFont(mono_family(), size)
    if bold:
        font.setWeight(QFont.Weight.DemiBold)
    return font


def asset(name: str) -> str:
    return str((ASSETS / name).resolve()).replace("\\", "/")


_QSS = """
* {
    outline: none;
}

QWidget {
    color: #2A2E34;
    font-family: "@UI@";
    font-size: 14px;
}

QMainWindow {
    background: #F3F4F6;
}

QDialog {
    background: #F3F4F6;
}

QFrame#Sidebar {
    background: #08090C;
    border: none;
}

QLabel#LogoMark {
    background: transparent;
}

QLabel#BrandTitle {
    color: #FFFFFF;
    font-size: 16px;
    font-weight: 800;
}

QLabel#BrandSub {
    color: #A8ADB5;
    font-family: "@MONO@";
    font-size: 9px;
    font-weight: 700;
}

QLabel#SideLabel {
    color: #A6ABB3;
    font-family: "@MONO@";
    font-size: 10px;
    font-weight: 700;
    border-left: 2px solid #E60012;
    padding-left: 7px;
}

QLabel#SideHint, QLabel#SideHintSmall {
    color: #8C919A;
    font-size: 12px;
}

QLabel#SideHintSmall {
    font-size: 11px;
}

QLabel#SideValue {
    color: #F4F5F7;
    font-family: "@MONO@";
    font-size: 13px;
    font-weight: 600;
}

QLabel#SideDivider {
    background: #23272E;
    max-height: 1px;
    min-height: 1px;
    border: none;
}

QFrame#SideDivider {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #E60012, stop:0.11 #E60012, stop:0.12 #23272E, stop:1 #23272E);
    max-height: 1px;
    min-height: 1px;
    border: none;
}

QScrollArea#SideScroll {
    background: transparent;
    border: none;
}

QWidget#SideInner {
    background: transparent;
}

QFrame#Sidebar QLineEdit {
    background: #111318;
    border: 1px solid #282C33;
    border-radius: 5px;
    color: #F4F5F7;
    padding: 9px 10px;
    font-family: "@MONO@";
    font-size: 13px;
    selection-background-color: #E60012;
    selection-color: #FFFFFF;
}

QFrame#Sidebar QLineEdit:focus {
    border: 1px solid #E60012;
}

QFrame#Sidebar QLineEdit:read-only {
    color: #B7BCC3;
}

QFrame#Sidebar QRadioButton, QFrame#Sidebar QCheckBox {
    color: #D6D9DE;
    font-size: 13px;
    spacing: 8px;
    background: transparent;
}

QFrame#Sidebar QRadioButton::indicator {
    width: 14px;
    height: 14px;
    border-radius: 8px;
    border: 2px solid #383D45;
    background: #111318;
}

QFrame#Sidebar QRadioButton::indicator:hover {
    border-color: #E60012;
}

QFrame#Sidebar QRadioButton::indicator:checked {
    border: 4px solid #E60012;
    background: #FFFFFF;
}

QFrame#Sidebar QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #383D45;
    background: #111318;
}

QFrame#Sidebar QCheckBox::indicator:hover {
    border-color: #E60012;
}

QFrame#Sidebar QCheckBox::indicator:checked {
    background: #E60012;
    border-color: #E60012;
    image: url("@CHECK@");
}

QCheckBox#Chip {
    color: #A4A9B1;
    background: #111318;
    border: 1px solid #282C33;
    border-radius: 4px;
    padding: 5px 7px;
    font-family: "@MONO@";
    font-size: 12px;
    font-weight: 600;
    spacing: 0;
}

QCheckBox#Chip:hover {
    border-color: #4A4A55;
    color: #E5E8EC;
}

QCheckBox#Chip:checked {
    color: #F4E7E9;
    background: #190A0C;
    border-color: #76101C;
}

QCheckBox#Chip::indicator {
    width: 0;
    height: 0;
}

QCheckBox#ChipLight {
    color: #6A6F77;
    background: #F9FAFB;
    border: 1px solid #DEE2E7;
    border-radius: 4px;
    padding: 5px 8px;
    font-family: "@MONO@";
    font-size: 12px;
    font-weight: 600;
}

QCheckBox#ChipLight:checked {
    color: #9E0B18;
    background: #FCF2F4;
    border-color: #E6B4BC;
}

QCheckBox#ChipLight::indicator {
    width: 0;
    height: 0;
}

QFrame#Sidebar QSlider::groove:horizontal {
    height: 4px;
    background: #26262E;
    border-radius: 2px;
}

QFrame#Sidebar QSlider::sub-page:horizontal {
    background: #E60012;
    border-radius: 2px;
}

QFrame#Sidebar QSlider::handle:horizontal {
    width: 14px;
    height: 14px;
    margin: -6px 0;
    border-radius: 7px;
    background: #FFFFFF;
    border: 2px solid #E60012;
}

QFrame#Sidebar QSlider::handle:horizontal:hover {
    background: #FDEBEE;
}

QPushButton {
    background: #FFFFFF;
    border: 1px solid #D9DDE3;
    border-radius: 6px;
    padding: 8px 14px;
    color: #26262C;
    font-weight: 600;
    font-size: 13px;
}

QPushButton:hover {
    border-color: #B7BCC3;
}

QPushButton:pressed {
    background: #F3F4F6;
}

QPushButton:disabled {
    color: #A3A8B0;
    background: #F1F3F5;
    border-color: #E5E8EC;
}

QPushButton#PrimaryButton {
    background: #E60012;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 13px 18px;
    font-size: 14px;
    font-weight: 700;
}

QPushButton#PrimaryButton:hover {
    background: #C70010;
}

QPushButton#PrimaryButton:pressed {
    background: #A8000D;
}

QPushButton#PrimaryButton:disabled {
    background: #E5E8EC;
    color: #A3A8B0;
}

QPushButton#SecondaryButton {
    background: #FFFFFF;
    color: #1E1E24;
    border: 1px solid #D9DDE3;
}

QPushButton#SecondaryButton:hover {
    border-color: #08090B;
}

QPushButton#GhostButton {
    background: transparent;
    border: none;
    color: #5E5E67;
    padding: 7px 8px;
    font-weight: 600;
}

QPushButton#GhostButton:hover {
    color: #08090B;
    background: #F0F2F4;
    border-radius: 6px;
}

QPushButton#LinkButton {
    background: transparent;
    border: none;
    color: #8A8A93;
    padding: 2px 3px;
    font-size: 11px;
    font-weight: 600;
}

QPushButton#LinkButton:hover {
    color: #E60012;
}

QPushButton#SideLink {
    background: transparent;
    border: none;
    color: #9A9AA4;
    padding: 2px 4px;
    font-size: 11px;
    font-weight: 600;
}

QPushButton#SideLink:hover {
    color: #EDEDF1;
}

QPushButton#DarkGhost {
    background: #17171B;
    border: 1px solid #282C33;
    border-radius: 5px;
    color: #D7D7DE;
    padding: 8px 12px;
    font-family: "@MONO@";
    font-size: 11px;
}

QPushButton#DarkGhost:hover {
    border-color: #575761;
    color: #FFFFFF;
}

QPushButton#DarkGhost:disabled {
    color: #5F5F68;
    background: #111115;
    border-color: #202027;
}

QPushButton#DarkDanger {
    background: #17171B;
    border: 1px solid #282C33;
    border-radius: 5px;
    color: #C9C9D1;
    padding: 8px 12px;
    font-family: "@MONO@";
    font-size: 11px;
}

QPushButton#DarkDanger:hover {
    border-color: #E60012;
    color: #FFE8EB;
    background: #22070B;
}

QPushButton#DarkDanger:disabled {
    color: #5F5F68;
    background: #111115;
    border-color: #202027;
}

QPushButton#DarkPrimary {
    background: #E60012;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 13px 18px;
    font-family: "@MONO@";
    font-size: 13px;
    font-weight: 700;
}

QPushButton#DarkPrimary:hover {
    background: #C70010;
}

QPushButton#DarkPrimary:disabled {
    background: #22171A;
    color: #7A5A61;
}

QFrame#Header {
    background: #FFFFFF;
    border-top: 2px solid #08090B;
    border-bottom: 1px solid #E5E8EC;
}

QLabel#HeaderKicker {
    color: #858A93;
    font-family: "@MONO@";
    font-size: 9px;
    font-weight: 700;
}

QLabel#HeaderTitle {
    color: #08090B;
    font-family: "@MONO@";
    font-size: 20px;
    font-weight: 700;
}

QLabel#HeaderSub {
    color: #7E838C;
    font-size: 11px;
    font-family: "@MONO@";
}

QLabel#Badge {
    border-radius: 4px;
    padding: 3px 9px;
    font-family: "@MONO@";
    font-size: 9px;
    font-weight: 800;
    background: #EFEFF2;
    color: #6E6E77;
}

QLabel#Badge[state="running"] {
    background: #FDEBEE;
    color: #C00010;
}

QLabel#Badge[state="paused"] {
    background: #FDEBEE;
    color: #B0000F;
}

QLabel#Badge[state="done"] {
    background: #08090B;
    color: #FFFFFF;
}

QLabel#Badge[state="error"] {
    background: #E60012;
    color: #FFFFFF;
}

QFrame#StatCard {
    background: #FFFFFF;
    border: 1px solid #E2E5E9;
    border-radius: 9px;
}

QLabel#StatValue {
    color: #08090B;
    font-family: "@MONO@";
    font-size: 23px;
    font-weight: 800;
}

QLabel#StatValueAccent {
    color: #E60012;
    font-family: "@MONO@";
    font-size: 23px;
    font-weight: 800;
}

QLabel#StatLabel {
    color: #7E838C;
    font-family: "@MONO@";
    font-size: 9px;
    font-weight: 700;
}

QLabel#StatIndex {
    color: #B2B7BF;
    font-family: "@MONO@";
    font-size: 8px;
    font-weight: 700;
}

QFrame#ResultsCard {
    background: #FFFFFF;
    border: 1px solid #E2E5E9;
    border-radius: 10px;
}

QTabWidget#ResultsTabs::pane {
    border: none;
    background: #FFFFFF;
}

QTabWidget#ResultsTabs QTabBar::tab {
    background: transparent;
    color: #74747D;
    padding: 12px 2px;
    margin-right: 26px;
    border: none;
    border-bottom: 2px solid transparent;
    font-family: "@MONO@";
    font-size: 11px;
    font-weight: 700;
}

QTabWidget#ResultsTabs QTabBar::tab:hover {
    color: #08090B;
}

QTabWidget#ResultsTabs QTabBar::tab:selected {
    color: #08090B;
    border-bottom: 2px solid #E60012;
}

QWidget#TabCorner {
    background: #FFFFFF;
}

QLineEdit {
    background: #FFFFFF;
    border: 1px solid #D9DDE3;
    border-radius: 5px;
    padding: 8px 10px;
    color: #08090B;
    selection-background-color: #E60012;
    selection-color: #FFFFFF;
    min-height: 17px;
}

QLineEdit:focus {
    border: 1px solid #E60012;
}

QLineEdit#FilterEdit {
    background: #F9FAFB;
    font-size: 13px;
    padding: 6px 9px;
    min-height: 15px;
}

QTableView#ResultTable {
    background: #FFFFFF;
    alternate-background-color: #F9FAFB;
    border: none;
    selection-background-color: #FCEDEF;
    selection-color: #08090B;
    gridline-color: transparent;
    font-size: 13px;
}

QTableView#ResultTable::item {
    border-bottom: 1px solid #EEF1F4;
    padding: 0 10px;
}

QTableView#ResultTable::item:selected {
    background: #FCEDEF;
    color: #08090B;
}

QHeaderView::section {
    background: #0C0D11;
    color: #D6D9DF;
    border: none;
    border-bottom: 1px solid #E60012;
    padding: 9px 10px;
    font-family: "@MONO@";
    font-size: 10px;
    font-weight: 700;
}

QHeaderView::section:hover {
    color: #FFFFFF;
    background: #15171C;
}

QHeaderView::down-arrow {
    image: url("@CHEVRON_LIGHT@");
    width: 9px;
    height: 9px;
}

QHeaderView::up-arrow {
    image: url("@CHEVRON_UP_LIGHT@");
    width: 9px;
    height: 9px;
}

QTableCornerButton::section {
    background: #0C0D11;
    border: none;
}

QFrame#DetailsPanel {
    background: #F8F9FB;
    border-top: 1px solid #E5E8EC;
    border-bottom-left-radius: 10px;
    border-bottom-right-radius: 10px;
}

QLabel#DetailsText {
    color: #3A3A42;
    font-size: 12px;
}

QLabel#DetailsHint {
    color: #9A9AA3;
    font-size: 12px;
}

QFrame#StatusFrame {
    background: transparent;
    border: none;
}

QLabel#StatusDot {
    background: #B9BEC5;
    border-radius: 4px;
    min-width: 8px;
    max-width: 8px;
    min-height: 8px;
    max-height: 8px;
}

QLabel#StatusDot[state="running"] {
    background: #E60012;
}

QLabel#StatusDot[state="paused"] {
    background: #E60012;
}

QLabel#StatusDot[state="error"] {
    background: #E60012;
}

QLabel#StatusDot[state="done"] {
    background: #08090B;
}

QLabel#StatusText {
    color: #1F2329;
    font-family: "@MONO@";
    font-size: 11px;
    font-weight: 700;
}

QLabel#StatusMeta {
    color: #7E838C;
    font-size: 12px;
    font-family: "@MONO@";
}

QLabel#CountsLabel {
    color: #7E838C;
    font-size: 12px;
    font-family: "@MONO@";
}

QProgressBar#Progress {
    background: #E4E7EB;
    border: none;
    border-radius: 2px;
    min-height: 4px;
    max-height: 4px;
}

QProgressBar#Progress::chunk {
    background: #E60012;
    border-radius: 2px;
}

QTextEdit#LogView {
    background: #0B0C10;
    border: none;
    border-radius: 0;
    padding: 12px 16px;
    font-family: "@MONO@";
    font-size: 12px;
    color: #D6D9DF;
    selection-background-color: #E60012;
    selection-color: #FFFFFF;
}

QTextEdit#LogView QScrollBar::handle:vertical {
    background: #3B3F48;
}

QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background: #C9CED5;
    border-radius: 4px;
    min-height: 28px;
}

QScrollBar::handle:vertical:hover {
    background: #AEB4BC;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
    background: none;
    border: none;
}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
}

QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 2px;
}

QScrollBar::handle:horizontal {
    background: #C9CED5;
    border-radius: 4px;
    min-width: 28px;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
    background: none;
    border: none;
}

QFrame#Sidebar QScrollBar::handle:vertical {
    background: #30343C;
}

QFrame#Sidebar QScrollBar::handle:vertical:hover {
    background: #474C55;
}

QMenu {
    background: #FFFFFF;
    border: 1px solid #DFE3E8;
    border-radius: 6px;
    padding: 6px;
}

QMenu::item {
    padding: 8px 26px 8px 12px;
    border-radius: 4px;
    font-size: 12px;
    color: #2E2E35;
}

QMenu::item:selected {
    background: #FDEBEE;
    color: #08090B;
}

QMenu::separator {
    height: 1px;
    background: #E9ECEF;
    margin: 5px 8px;
}

QToolTip {
    background: #08090B;
    color: #F4F5F7;
    border: 1px solid #282C33;
    border-top: 2px solid #E60012;
    padding: 6px 8px;
    font-size: 11px;
}

QComboBox {
    background: #FFFFFF;
    border: 1px solid #D9DDE3;
    border-radius: 5px;
    padding: 7px 28px 7px 10px;
    color: #08090B;
    min-height: 19px;
}

QComboBox:focus {
    border-color: #E60012;
}

QComboBox::drop-down {
    border: none;
    width: 26px;
}

QComboBox::down-arrow {
    image: url("@CHEVRON@");
    width: 10px;
    height: 10px;
}

QComboBox QAbstractItemView {
    background: #FFFFFF;
    border: 1px solid #DFE3E8;
    padding: 4px;
    outline: none;
    selection-background-color: #FDEBEE;
    selection-color: #08090B;
}

QSpinBox, QDoubleSpinBox {
    background: #FFFFFF;
    border: 1px solid #D9DDE3;
    border-radius: 5px;
    padding: 7px 28px 7px 9px;
    color: #08090B;
    min-height: 19px;
}

QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: #E60012;
}

QSpinBox::up-button, QDoubleSpinBox::up-button {
    subcontrol-origin: border;
    subcontrol-position: top right;
    width: 21px;
    margin: 1px 1px 0 0;
    border: none;
    border-left: 1px solid #E9ECEF;
    border-top-right-radius: 4px;
    background: #F9FAFB;
}

QSpinBox::down-button, QDoubleSpinBox::down-button {
    subcontrol-origin: border;
    subcontrol-position: bottom right;
    width: 21px;
    margin: 0 1px 1px 0;
    border: none;
    border-left: 1px solid #E9ECEF;
    border-top: 1px solid #EEF1F4;
    border-bottom-right-radius: 4px;
    background: #F9FAFB;
}

QSpinBox::up-button:hover, QDoubleSpinBox::up-button:hover,
QSpinBox::down-button:hover, QDoubleSpinBox::down-button:hover {
    background: #FDEBEE;
}

QSpinBox::up-arrow, QDoubleSpinBox::up-arrow {
    image: url("@CHEVRONUP@");
    width: 8px;
    height: 8px;
}

QSpinBox::down-arrow, QDoubleSpinBox::down-arrow {
    image: url("@CHEVRON@");
    width: 8px;
    height: 8px;
}

QPlainTextEdit {
    background: #FFFFFF;
    border: 1px solid #D9DDE3;
    border-radius: 5px;
    padding: 8px;
    color: #08090B;
    font-size: 11px;
    selection-background-color: #FDEBEE;
    selection-color: #08090B;
}

QPlainTextEdit:focus {
    border-color: #E60012;
}

QCheckBox, QRadioButton {
    color: #2A2E34;
    spacing: 8px;
    font-size: 13px;
}

QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #C8CDD4;
    background: #FFFFFF;
}

QCheckBox::indicator:hover {
    border-color: #E60012;
}

QCheckBox::indicator:checked {
    background: #E60012;
    border-color: #E60012;
    image: url("@CHECK@");
}

QRadioButton::indicator {
    width: 14px;
    height: 14px;
    border-radius: 8px;
    border: 1px solid #C8CDD4;
    background: #FFFFFF;
}

QRadioButton::indicator:checked {
    border: 4px solid #E60012;
    background: #FFFFFF;
}

QDialog#SettingsDialog {
    background: #FFFFFF;
}

QFrame#DialogHeader {
    background: #FFFFFF;
    border-top: 2px solid #08090B;
    border-bottom: 1px solid #E9ECEF;
}

QLabel#DialogTitle {
    color: #08090B;
    font-size: 19px;
    font-weight: 800;
}

QLabel#DialogSub {
    color: #7E838C;
    font-size: 12px;
}

QTabWidget#SettingsTabs::tab-bar {
    left: 26px;
}

QTabWidget#SettingsTabs::pane {
    border: none;
    background: #F3F4F6;
}

QTabWidget#SettingsTabs QTabBar::tab {
    background: transparent;
    color: #74747D;
    padding: 10px 2px;
    margin-right: 24px;
    border: none;
    border-bottom: 2px solid transparent;
    font-family: "@MONO@";
    font-size: 11px;
    font-weight: 600;
}

QTabWidget#SettingsTabs QTabBar::tab:selected {
    color: #08090B;
    border-bottom: 2px solid #E60012;
}

QScrollArea#SettingsScroll {
    background: #F3F4F6;
    border: none;
}

QWidget#SettingsPage {
    background: #F3F4F6;
}

QFrame#GroupCard {
    background: #FFFFFF;
    border: 1px solid #E2E5E9;
    border-radius: 8px;
}

QLabel#GroupTitle {
    color: #757A83;
    font-family: "@MONO@";
    font-size: 10px;
    font-weight: 800;
    border-left: 2px solid #E60012;
    padding-left: 7px;
}

QLabel#OptionTitle {
    color: #18181D;
    font-size: 13px;
    font-weight: 600;
}

QLabel#OptionDesc {
    color: #7E838C;
    font-size: 12px;
}

QFrame#DialogFooter {
    background: #F8F9FB;
    border-top: 1px solid #E9ECEF;
}

QLabel#FooterHint {
    color: #858A93;
    font-size: 12px;
}

QMessageBox {
    background: #FFFFFF;
}

QMessageBox QLabel {
    color: #1F1F25;
    font-size: 12px;
}

/* Chip-Schalter zeigen keinen Indikator – Regeln bewusst zuletzt. */
QFrame#Sidebar QCheckBox#Chip::indicator,
QFrame#Sidebar QCheckBox#Chip::indicator:unchecked,
QFrame#Sidebar QCheckBox#Chip::indicator:checked {
    width: 0;
    height: 0;
    border: none;
    background: transparent;
    image: none;
}

QCheckBox#ChipLight::indicator,
QCheckBox#ChipLight::indicator:unchecked,
QCheckBox#ChipLight::indicator:checked {
    width: 0;
    height: 0;
    border: none;
    background: transparent;
    image: none;
}

/* --- ARGUS 2.0: Filter-Chips, Wortlisten-Panel, Mini-Buttons ----------- */
QPushButton#FilterChip {
    background: #FFFFFF;
    border: 1px solid #DDE1E6;
    border-radius: 12px;
    padding: 4px 12px;
    color: #6A6F77;
    font-family: "@MONO@";
    font-size: 11px;
    font-weight: 700;
}

QPushButton#FilterChip:hover {
    border-color: #B7BCC3;
    color: #08090B;
}

QPushButton#FilterChip:checked {
    background: #E60012;
    border-color: #E60012;
    color: #FFFFFF;
}

QFrame#WordlistPanel {
    background: #0F1116;
    border: 1px solid #242830;
    border-radius: 6px;
}

QFrame#WordlistPanel QLabel {
    background: transparent;
    border: none;
}

QPushButton#MiniGhost {
    background: #17171B;
    border: 1px solid #282C33;
    border-radius: 4px;
    color: #D7D7DE;
    padding: 3px 8px;
    font-family: "@MONO@";
    font-size: 9px;
    font-weight: 700;
}

QPushButton#MiniGhost:hover {
    border-color: #575761;
    color: #FFFFFF;
}

QPushButton#MiniGhost:disabled {
    color: #55555E;
    background: #131317;
    border-color: #1F1F26;
}

QLabel#FindingsHead {
    color: #08090B;
    font-family: "@MONO@";
    font-size: 11px;
    font-weight: 800;
}

QLabel#FindingsCount {
    color: #7E838C;
    font-family: "@MONO@";
    font-size: 10px;
    font-weight: 700;
}
"""


def build_qss() -> str:
    qss = _QSS
    replacements = {
        "@UI@": ui_family(),
        "@MONO@": mono_family(),
        "@CHECK@": asset("check.svg"),
        "@CHEVRON@": asset("chevron.svg"),
        "@CHEVRONUP@": asset("chevron-up.svg"),
        "@CHEVRON_LIGHT@": asset("chevron-light.svg"),
        "@CHEVRON_UP_LIGHT@": asset("chevron-up-light.svg"),
    }
    for key, value in replacements.items():
        qss = qss.replace(key, value)
    return qss
