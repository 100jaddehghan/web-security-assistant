# -*- coding: utf-8 -*-
"""
target_tab.py
===============
تب «هدف»: دریافت URL هدف، تنظیم هدرهای سفارشی (User-Agent, Cookie,
Authorization)، تنظیم Proxy (برای اتصال به BurpSuite یا OWASP ZAP جهت
بازبینی دستی ترافیک)، و گزینه‌ی نادیده گرفتن خطاهای SSL.

مقادیر وارد شده در این تب در دیکشنری مشترک shared_state ذخیره می‌شوند
تا سایر تب‌ها (اسکنر، SQLi، Recon) بتوانند از همان تنظیمات استفاده کنند.

این تب کاملاً از سوییچ زبان (تب تنظیمات) پشتیبانی می‌کند: متد
retranslate(lang) تمام برچسب‌های ثابت را بازترجمه می‌کند.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QFormLayout, QLineEdit, QPushButton,
    QCheckBox, QGroupBox, QHBoxLayout, QTextEdit, QLabel
)

from gui.widgets.custom_logger import LogLevel
from core.i18n import tr
from core.utils import is_valid_url, reset_session_pool


class TargetTab(QWidget):
    """تب تعریف هدف و تنظیمات اتصال HTTP."""

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))

    def _build_ui(self) -> None:
        main_layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        main_layout.addWidget(self.header)

        # --- گروه آدرس هدف ---
        self.target_group = QGroupBox()
        target_form = QFormLayout()

        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://example.com/page?id=1")
        self.url_row_label = QLabel()
        target_form.addRow(self.url_row_label, self.url_input)

        self.ssl_checkbox = QCheckBox()
        target_form.addRow("", self.ssl_checkbox)

        self.target_group.setLayout(target_form)
        main_layout.addWidget(self.target_group)

        # --- گروه هدرهای سفارشی ---
        self.headers_group = QGroupBox()
        headers_form = QFormLayout()

        self.user_agent_input = QLineEdit(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebSecurityScanner/1.0"
        )
        headers_form.addRow("User-Agent:", self.user_agent_input)

        self.cookie_input = QLineEdit()
        self.cookie_input.setPlaceholderText("session=abc123; token=xyz")
        headers_form.addRow("Cookie:", self.cookie_input)

        self.auth_input = QLineEdit()
        self.auth_input.setPlaceholderText("Bearer eyJhbGciOi...")
        headers_form.addRow("Authorization:", self.auth_input)

        self.extra_headers_input = QTextEdit()
        self.extra_headers_input.setFixedHeight(70)
        self.extra_headers_row_label = QLabel()
        headers_form.addRow(self.extra_headers_row_label, self.extra_headers_input)

        self.headers_group.setLayout(headers_form)
        main_layout.addWidget(self.headers_group)

        # --- گروه پروکسی ---
        self.proxy_group = QGroupBox()
        proxy_form = QFormLayout()

        self.proxy_enable_checkbox = QCheckBox()
        proxy_form.addRow("", self.proxy_enable_checkbox)

        self.proxy_host_input = QLineEdit("127.0.0.1")
        self.proxy_host_row_label = QLabel()
        proxy_form.addRow(self.proxy_host_row_label, self.proxy_host_input)

        self.proxy_port_input = QLineEdit("8080")
        self.proxy_port_row_label = QLabel()
        proxy_form.addRow(self.proxy_port_row_label, self.proxy_port_input)

        self.hint_label = QLabel()
        self.hint_label.setStyleSheet("color:#888888; font-size:11px;")
        self.hint_label.setWordWrap(True)
        proxy_form.addRow("", self.hint_label)

        self.proxy_group.setLayout(proxy_form)
        main_layout.addWidget(self.proxy_group)

        # --- دکمه ذخیره ---
        btn_row = QHBoxLayout()
        self.apply_btn = QPushButton()
        self.apply_btn.setObjectName("primaryButton")
        self.apply_btn.clicked.connect(self.apply_target_settings)
        btn_row.addStretch()
        btn_row.addWidget(self.apply_btn)
        main_layout.addLayout(btn_row)

        main_layout.addStretch()

    def retranslate(self, lang: str) -> None:
        """بازترجمه‌ی تمام متن‌های ثابت این تب به زبان داده‌شده."""
        self.header.setText(tr("target_header", lang))
        self.target_group.setTitle(tr("target_group_address", lang))
        self.url_row_label.setText(tr("target_url_label", lang))
        self.ssl_checkbox.setText(tr("target_ssl_checkbox", lang))
        self.headers_group.setTitle(tr("target_group_headers", lang))
        self.extra_headers_row_label.setText(tr("target_extra_headers_label", lang))
        self.extra_headers_input.setPlaceholderText(
            "Extra headers, one per line as Header-Name: value"
            if lang == "en" else
            "هدرهای اضافی، هر خط به‌صورت Header-Name: value"
        )
        self.proxy_group.setTitle(tr("target_group_proxy", lang))
        self.proxy_enable_checkbox.setText(tr("target_proxy_enable", lang))
        self.proxy_host_row_label.setText(tr("target_proxy_host", lang))
        self.proxy_port_row_label.setText(tr("target_proxy_port", lang))
        self.hint_label.setText(tr("target_proxy_hint", lang))
        self.apply_btn.setText(tr("target_apply_btn", lang))

    def apply_target_settings(self) -> None:
        """اعتبارسنجی و ذخیره‌ی تنظیمات هدف در shared_state."""
        lang = self.shared_state.get("lang", "en")
        url = self.url_input.text().strip()

        if not url:
            self.log_panel.log(tr("target_log_invalid_url", lang), LogLevel.ERROR)
            return

        if not is_valid_url(url):
            self.log_panel.log(tr("target_log_invalid_scheme", lang), LogLevel.ERROR)
            return

        headers = {"User-Agent": self.user_agent_input.text().strip()}

        cookie = self.cookie_input.text().strip()
        if cookie:
            headers["Cookie"] = cookie

        auth = self.auth_input.text().strip()
        if auth:
            headers["Authorization"] = auth

        # پارس هدرهای اضافی خط به خط: Header-Name: value
        extra_text = self.extra_headers_input.toPlainText().strip()
        for line in extra_text.splitlines():
            if ":" in line:
                name, _, value = line.partition(":")
                name, value = name.strip(), value.strip()
                if name:
                    headers[name] = value

        proxy = None
        if self.proxy_enable_checkbox.isChecked():
            host = self.proxy_host_input.text().strip()
            port = self.proxy_port_input.text().strip()
            if host and port:
                proxy_url = f"http://{host}:{port}"
                proxy = {"http": proxy_url, "https": proxy_url}

        self.shared_state["target_url"] = url
        self.shared_state["session_headers"] = headers
        self.shared_state["proxy"] = proxy
        self.shared_state["verify_ssl"] = not self.ssl_checkbox.isChecked()

        # تنظیمات هدف (هدر/پروکسی/SSL) تغییر کرده؛ هر Session مشترک قبلی
        # دیگر معتبر نیست و باید در اجرای بعدی اسکن از نو ساخته شود
        reset_session_pool(self.shared_state)

        self.log_panel.log(f"{tr('target_log_applied', lang)} {url}", LogLevel.SUCCESS)
        if proxy:
            self.log_panel.log(f"{tr('target_log_proxy_enabled', lang)} {proxy['http']}", LogLevel.INFO)
