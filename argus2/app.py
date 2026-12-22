"""Qt-Anwendung und GUI-Start für ARGUS 2.0."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPalette
from PySide6.QtWidgets import QApplication

from . import APP_ID, APP_NAME, APP_VENDOR, __version__
from .config import Config
from .theme import asset, build_qss, ui_font
from .ui_main import MainWindow


def create_app(argv: list[str] | None = None) -> QApplication:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setOrganizationName(APP_VENDOR)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName(APP_ID)
    app.setWindowIcon(QIcon(asset("cs-icon.png")))
    app.setStyle("Fusion")
    app.setFont(ui_font(10))

    palette = app.palette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#F3F4F6"))
    palette.setColor(QPalette.ColorRole.Base, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.Text, QColor("#2A2E34"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#2A2E34"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#8C929B"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#FCEDEF"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#08090B"))
    app.setPalette(palette)
    app.setStyleSheet(build_qss())
    return app


def run_gui(argv: list[str] | None = None, target: str | None = None) -> int:
    app = create_app(argv)
    config = Config.load()
    if target:
        config.last_target = target.strip()
    window = MainWindow(config)
    window.show()
    return app.exec()
