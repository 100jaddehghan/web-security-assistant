# -*- coding: utf-8 -*-
"""
logs_tab.py
=============
تب «لاگ‌ها»: نمایش همان پنل لاگ مشترکی (LogPanel) که تمام ماژول‌های
دیگر برنامه پیام‌های خود را به آن ارسال می‌کنند.
"""

from PyQt5.QtWidgets import QWidget, QVBoxLayout, QLabel

from core.i18n import tr


class LogsTab(QWidget):
    """تب نمایش پنل لاگ مرکزی برنامه."""

    def __init__(self, log_panel, shared_state: dict = None):
        super().__init__()
        self.shared_state = shared_state or {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        layout.addWidget(log_panel)
        self.retranslate(self.shared_state.get("lang", "en"))

    def retranslate(self, lang: str) -> None:
        self.header.setText(tr("logs_header", lang))
