# -*- coding: utf-8 -*-
"""
scanner_tab.py
================
تب «اسکنر» (Scanner) — موتور اصلی اسکن حرفه‌ای برنامه.

این تب تمام بررسی‌های تشخیصی غیرتهاجمی موجود در core/ را در یک اجرای
واحد و چندمرحله‌ای روی هدف اجرا می‌کند و برای هر یافته، نوع دقیق
آسیب‌پذیری (Vulnerability Type)، دسته‌بندی OWASP Top 10، شناسه‌ی CWE
و توصیه‌ی رفع را نمایش می‌دهد.

چارچوب رابط کاربری (منو، دکمه، هدر جدول) از تب «تنظیمات» بین
انگلیسی/فارسی سوییچ می‌شود؛ محتوای یافته‌ها (عنوان/توضیح/evidence)
همیشه به‌صورت دوزبانه باقی می‌ماند تا برای گزارش‌گیری/اشتراک‌گذاری
همیشه کامل باشد.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QGroupBox, QCheckBox,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView, QLabel, QComboBox
)
from PyQt5.QtCore import pyqtSignal, Qt
from PyQt5.QtGui import QColor
from concurrent.futures import ThreadPoolExecutor, as_completed

from gui.widgets.progress_thread import ScanWorkerThread
from gui.widgets.custom_logger import LogLevel
from core.utils import is_valid_url, reset_session_pool
from core.i18n import tr


SEVERITY_COLORS = {
    "High": QColor("#3a1215"),
    "Medium": QColor("#3a2f10"),
    "Low": QColor("#0f2a3a"),
    "Info": QColor("#1a1f27"),
}

# پروفایل‌های آماده‌ی اسکن (مثل Scan Templates در اسکنرهای حرفه‌ای مثل
# Nessus/Qualys): هرکدام زیرمجموعه‌ای از کلیدهای AVAILABLE_CHECKS را
# به‌صورت پیش‌فرض فعال می‌کنند تا کاربر مجبور نباشد هر بار دستی انتخاب کند.
SCAN_PROFILES = {
    # سریع: فقط چک‌های تک‌درخواستی و بدون نیاز به پردازش سنگین
    "quick": {"headers", "cookies", "https_redirect", "csp_quality", "cors"},
    # استاندارد: پوشش متعادل بین سرعت و عمق (پیش‌فرض برنامه)
    "standard": {
        "headers", "sqli", "xss", "cookies", "cors", "redirect", "mixed",
        "tls", "http_methods", "https_redirect", "csp_quality", "fingerprint", "robots",
    },
    # کامل: تمام چک‌های موجود، شامل موارد کندتر مثل Form Testing و Secret Scanning
    "full": None,  # None یعنی همه‌ی AVAILABLE_CHECKS
}

# ترتیب ثابت بررسی‌ها: کلید داخلی -> کلید ترجمه‌ی چک‌باکس
AVAILABLE_CHECKS = [
    ("headers", "check_headers"),
    ("sqli", "check_sqli"),
    ("xss", "check_xss"),
    ("lfi", "check_lfi"),
    ("cookies", "check_cookies"),
    ("cors", "check_cors"),
    ("redirect", "check_redirect"),
    ("mixed", "check_mixed"),
    ("tls", "check_tls"),
    ("forms", "check_forms"),
    ("fingerprint", "check_fingerprint"),
    ("http_methods", "check_http_methods"),
    ("dir_listing", "check_dir_listing"),
    ("https_redirect", "check_https_redirect"),
    ("error_disclosure", "check_error_disclosure"),
    ("csp_quality", "check_csp_quality"),
    ("tls_weak", "check_tls_weak"),
    ("secrets", "check_secrets"),
    ("robots", "check_robots"),
]


class ScannerWorker(ScanWorkerThread):
    """ترد اجرای زنجیره‌ای تمام بررسی‌های انتخاب‌شده."""

    def __init__(self, shared_state: dict, checks: dict, parent=None):
        super().__init__(parent)
        self.shared_state = {key: value for key, value in shared_state.items() if not key.startswith("_")}
        self.shared_state["_cancelled"] = lambda: self.is_stopped
        self.checks = checks

    def _preflight_check(self) -> bool:
        """
        یک درخواست GET سریع و سبک به هدف برای اطمینان از در دسترس بودن آن
        قبل از اجرای موازی تمام چک‌ها. در صورت شکست، پیام خطای واضح
        ثبت می‌شود.

        Returns:
            True اگر هدف پاسخ داد (صرف‌نظر از کد وضعیت)، False در غیر این صورت.
        """
        from core.utils import build_session, get_request_timeout

        self.log_signal.emit(
            "بررسی اولیه‌ی در دسترس بودن هدف ...  |  Checking target availability ...", "INFO"
        )
        try:
            session = build_session(self.shared_state)
            timeout = get_request_timeout(self.shared_state)
            resp = session.get(self.shared_state.get("target_url"), timeout=timeout)
            self.log_signal.emit(
                f"هدف در دسترس است (HTTP {resp.status_code}).  |  "
                f"Target is reachable (HTTP {resp.status_code}).",
                "SUCCESS",
            )
            return True
        except Exception as exc:  # noqa: BLE001
            self.log_signal.emit(
                f"هدف در دسترس نیست، اسکن متوقف شد: {exc}  |  "
                f"Target unreachable, scan aborted: {exc}",
                "ERROR",
            )
            return False

    def run(self) -> None:
        try:
            self._run_scan()
        finally:
            reset_session_pool(self.shared_state)

    def _run_scan(self) -> None:
        from core.header_checker import check_security_headers
        from core.sqli_detector import detect_sqli
        from core.xss_detector import detect_xss
        from core.lfi_detector import detect_lfi
        from core.misc_checks import (
            check_insecure_cookies, check_cors_misconfig,
            check_open_redirect, check_mixed_content, check_tls_certificate,
            check_http_methods, check_directory_listing, check_https_redirect,
            check_error_disclosure, check_csp_quality, check_tls_weak_protocols,
            check_secret_exposure,
        )
        from core.form_scanner import discover_and_test_forms
        from core.fingerprint import fingerprint_technology
        from core.recon import check_robots_disclosure

        def log_cb(message: str, level: str) -> None:
            self.log_signal.emit(message, level)

        pipeline = [
            ("headers", "Security Headers", lambda: check_security_headers(self.shared_state)),
            ("sqli", "SQL Injection", lambda: detect_sqli(self.shared_state, log_cb)),
            ("xss", "XSS", lambda: detect_xss(self.shared_state, log_cb)),
            ("lfi", "LFI / Path Traversal", lambda: detect_lfi(self.shared_state, log_cb)),
            ("cookies", "Insecure Cookies", lambda: check_insecure_cookies(self.shared_state, log_cb)),
            ("cors", "CORS Misconfiguration", lambda: check_cors_misconfig(self.shared_state, log_cb)),
            ("redirect", "Open Redirect", lambda: check_open_redirect(self.shared_state, log_cb)),
            ("mixed", "Mixed Content", lambda: check_mixed_content(self.shared_state, log_cb)),
            ("tls", "TLS Certificate", lambda: check_tls_certificate(self.shared_state, log_cb)),
            ("forms", "Form Discovery & Testing", lambda: discover_and_test_forms(self.shared_state, log_cb)),
            ("fingerprint", "Technology Fingerprint", lambda: fingerprint_technology(self.shared_state, log_cb)),
            ("http_methods", "HTTP Methods", lambda: check_http_methods(self.shared_state, log_cb)),
            ("dir_listing", "Directory Listing", lambda: check_directory_listing(self.shared_state, log_cb)),
            ("https_redirect", "HTTPS Redirect", lambda: check_https_redirect(self.shared_state, log_cb)),
            ("error_disclosure", "Error Disclosure", lambda: check_error_disclosure(self.shared_state, log_cb)),
            ("csp_quality", "CSP Quality", lambda: check_csp_quality(self.shared_state, log_cb)),
            ("tls_weak", "Weak TLS Protocols", lambda: check_tls_weak_protocols(self.shared_state, log_cb)),
            ("secrets", "Secret Exposure in JS", lambda: check_secret_exposure(self.shared_state, log_cb)),
            ("robots", "robots.txt Disclosure", lambda: check_robots_disclosure(self.shared_state, log_cb)),
        ]

        active_steps = [step for step in pipeline if self.checks.get(step[0])]
        total_steps = max(len(active_steps), 1)
        total_findings = 0
        failed_steps = 0

        # بهینه‌سازی عملکرد: یک Session مشترک (با connection pooling) برای
        # کل این اجرای اسکن ساخته می‌شود تا تمام چک‌ها به‌جای باز کردن
        # اتصال TCP/TLS جداگانه، از یک pool مشترک استفاده کنند.
        reset_session_pool(self.shared_state)

        # Pre-flight check: قبل از اجرای موازی همه‌ی چک‌ها، یک درخواست سریع
        # می‌فرستیم تا مطمئن شویم هدف اصلاً در دسترس است. اگر هدف خاموش/
        # غیرقابل‌دسترس باشد، اجرای هم‌زمان ۱۰+ چک که هرکدام جداگانه timeout
        # می‌خورند هم کند است و هم تجربه‌ی بدی می‌دهد؛ به‌جایش همین‌جا با یک
        # پیام واضح متوقف می‌شویم.
        if not self._preflight_check():
            self.finished_signal.emit(False)
            return

        # بهینه‌سازی عملکرد: چک‌های انتخاب‌شده به‌صورت موازی (نه پشت‌سرهم)
        # اجرا می‌شوند. تعداد تردهای هم‌زمان از همان تنظیم "Threads" در تب
        # تنظیمات خوانده می‌شود. چون هر چک یک تابع کاملاً مستقل و بدون
        # وابستگی به نتیجه‌ی چک دیگر است، این کار زمان کل اسکن را به‌طور
        # قابل‌توجهی (معمولاً چند برابر) کاهش می‌دهد.
        max_workers = max(1, min(int(self.shared_state.get("threads", 5) or 5), len(active_steps) or 1))

        try:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_step = {
                    executor.submit(func): (key, label) for key, label, func in active_steps
                }

                self.log_signal.emit(
                    f"اجرای {len(active_steps)} بررسی با {max_workers} ترد هم‌زمان ...  |  "
                    f"Running {len(active_steps)} checks with {max_workers} parallel threads ...",
                    "INFO",
                )

                done_steps = 0
                for future in as_completed(future_to_step):
                    key, label = future_to_step[future]

                    if self.is_stopped:
                        self.log_signal.emit("اسکن توسط کاربر متوقف شد.  |  Scan stopped by user.", "WARNING")
                        for pending in future_to_step:
                            pending.cancel()
                        # توجه: چک‌های در حال اجرا بلافاصله قطع نمی‌شوند (محدودیت
                        # ذاتی کتابخانه‌ی requests)، اما از پردازش نتایج بیشتر صرف‌نظر می‌شود
                        break

                    try:
                        findings = future.result()
                    except Exception as exc:  # noqa: BLE001
                        self.log_signal.emit(
                            f"خطا در بررسی '{label}': {exc}  |  Error in check '{label}': {exc}", "ERROR"
                        )
                        failed_steps += 1
                        findings = []

                    self.log_signal.emit(f"بررسی '{label}' کامل شد.  |  Check '{label}' completed.", "INFO")

                    for finding in findings:
                        finding.setdefault("source_url", self.shared_state["target_url"])
                        if key in {"headers", "cookies", "cors", "mixed", "csp_quality"}:
                            finding.setdefault("confidence", "medium" if key in {"cors", "csp_quality"} else "high")
                            finding.setdefault("recheck", {"key": key, "url": self.shared_state["target_url"]})
                        self.finding_signal.emit(finding)
                    total_findings += len(findings)
                    incomplete_key = {"sqli": "_sqli_incomplete", "forms": "_form_sqli_incomplete"}.get(key)
                    if incomplete_key and self.shared_state.get(incomplete_key):
                        failed_steps += 1
                        self.log_signal.emit(f"{label}: some SQLi checks were incomplete. Review Logs.", "WARNING")

                    done_steps += 1
                    self.progress_signal.emit(int(done_steps / total_steps * 100))

            self.log_signal.emit(
                f"اسکن پایان یافت. مجموعاً {total_findings} یافته ثبت شد.  |  "
                f"Scan finished. {total_findings} finding(s) total.",
                "SUCCESS" if total_findings else "INFO",
            )
            self.finished_signal.emit(not self.is_stopped and not failed_steps)

        except Exception as exc:  # noqa: BLE001
            self.log_signal.emit(f"خطای غیرمنتظره در اجرای اسکن: {exc}  |  Unexpected scan error: {exc}", "ERROR")
            self.finished_signal.emit(False)


class ScannerTab(QWidget):
    """تب اسکنر حرفه‌ای اصلی برنامه."""

    finding_reported = pyqtSignal(dict)
    scan_started = pyqtSignal(object)
    next_step_selected = pyqtSignal(object)

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self.worker = None
        self.check_boxes = {}
        self._priority_finding = None
        self._scan_success = None
        self._applying_profile = False
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        # --- پروفایل اسکن (Quick/Standard/Full/Custom) ---
        profile_row = QHBoxLayout()
        self.profile_label = QLabel()
        self.profile_combo = QComboBox()
        self.profile_combo.addItem("", userData="quick")
        self.profile_combo.addItem("", userData="standard")
        self.profile_combo.addItem("", userData="full")
        self.profile_combo.addItem("", userData="custom")
        self.profile_combo.currentIndexChanged.connect(self._on_profile_changed)
        profile_row.addWidget(self.profile_label)
        profile_row.addWidget(self.profile_combo)
        profile_row.addStretch()
        layout.addLayout(profile_row)

        self.checks_group = QGroupBox()
        checks_grid = QGridLayout()
        for i, (key, _) in enumerate(AVAILABLE_CHECKS):
            cb = QCheckBox()
            cb.setChecked(key in SCAN_PROFILES["standard"])
            # هر تغییر دستی چک‌باکس توسط کاربر، پروفایل را روی "Custom" می‌گذارد
            cb.toggled.connect(self._on_checkbox_manually_toggled)
            self.check_boxes[key] = cb
            checks_grid.addWidget(cb, i // 3, i % 3)
        self.checks_group.setLayout(checks_grid)
        layout.addWidget(self.checks_group)

        # پروفایل پیش‌فرض اولیه روی "Standard" تنظیم می‌شود (هماهنگ با چک‌باکس‌های بالا)
        self.profile_combo.setCurrentIndex(1)  # "standard"

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton()
        self.start_btn.setObjectName("primaryButton")
        self.stop_btn = QPushButton()
        self.stop_btn.setEnabled(False)
        self.select_all_btn = QPushButton()
        self.select_none_btn = QPushButton()

        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        self.select_all_btn.clicked.connect(lambda: self._set_all_checks(True))
        self.select_none_btn.clicked.connect(lambda: self._set_all_checks(False))

        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addWidget(self.select_all_btn)
        btn_row.addWidget(self.select_none_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.info_label = QLabel()
        self.info_label.setStyleSheet("color:#888888; font-size:11px;")
        self.info_label.setWordWrap(True)
        layout.addWidget(self.info_label)

        self.results_table = QTableWidget(0, 6)
        header_view = self.results_table.horizontalHeader()
        header_view.setSectionResizeMode(0, QHeaderView.Stretch)
        header_view.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header_view.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header_view.setSectionResizeMode(5, QHeaderView.Stretch)
        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.results_table)

        self.next_step_label = QLabel()
        self.next_step_label.setTextFormat(Qt.PlainText)
        self.next_step_label.setWordWrap(True)
        self.next_step_label.hide()
        layout.addWidget(self.next_step_label)
        self.next_step_btn = QPushButton()
        self.next_step_btn.hide()
        self.next_step_btn.clicked.connect(lambda: self.next_step_selected.emit(self._priority_finding))
        layout.addWidget(self.next_step_btn)

    def retranslate(self, lang: str) -> None:
        """بازترجمه‌ی چارچوب رابط کاربری این تب."""
        if self._scan_success is not None:
            self._show_next_step(lang)
        self.header.setText(tr("scanner_header", lang))
        self.profile_label.setText(tr("scanner_profile_label", lang))
        self.profile_combo.blockSignals(True)
        self.profile_combo.setItemText(0, tr("scanner_profile_quick", lang))
        self.profile_combo.setItemText(1, tr("scanner_profile_standard", lang))
        self.profile_combo.setItemText(2, tr("scanner_profile_full", lang))
        self.profile_combo.setItemText(3, tr("scanner_profile_custom", lang))
        self.profile_combo.blockSignals(False)
        self.checks_group.setTitle(tr("scanner_group_checks", lang))
        for key, i18n_key in AVAILABLE_CHECKS:
            self.check_boxes[key].setText(tr(i18n_key, lang))
        self.start_btn.setText(tr("scanner_start_btn", lang))
        self.stop_btn.setText(tr("scanner_stop_btn", lang))
        self.select_all_btn.setText(tr("scanner_select_all_btn", lang))
        self.select_none_btn.setText(tr("scanner_select_none_btn", lang))
        self.info_label.setText(tr("scanner_info_label", lang))
        self.results_table.setHorizontalHeaderLabels([
            tr("col_finding", lang), tr("col_severity", lang), tr("col_type", lang),
            "OWASP", "CWE", tr("col_description", lang),
        ])

    def _set_all_checks(self, checked: bool) -> None:
        self._applying_profile = True
        for cb in self.check_boxes.values():
            cb.setChecked(checked)
        self._applying_profile = False
        self._set_profile_combo_to_custom()

    def _on_profile_changed(self) -> None:
        """اعمال چک‌باکس‌های از پیش‌تعیین‌شده‌ی پروفایل انتخاب‌شده."""
        profile_key = self.profile_combo.currentData()
        if profile_key == "custom":
            return  # کاربر خودش دستی انتخاب می‌کند؛ چیزی تغییر نمی‌کند

        enabled_keys = SCAN_PROFILES.get(profile_key)
        self._applying_profile = True
        for key, cb in self.check_boxes.items():
            cb.setChecked(enabled_keys is None or key in enabled_keys)
        self._applying_profile = False

    def _on_checkbox_manually_toggled(self) -> None:
        """هر تغییر دستی یک چک‌باکس (نه از طریق پروفایل)، ترکیب را 'Custom' می‌کند."""
        if not self._applying_profile:
            self._set_profile_combo_to_custom()

    def _set_profile_combo_to_custom(self) -> None:
        idx = self.profile_combo.findData("custom")
        if idx >= 0 and self.profile_combo.currentIndex() != idx:
            self.profile_combo.blockSignals(True)
            self.profile_combo.setCurrentIndex(idx)
            self.profile_combo.blockSignals(False)

    def start_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        lang = self.shared_state.get("lang", "en")
        if not is_valid_url(self.shared_state.get("target_url", "")):
            self.log_panel.log(tr("scanner_log_invalid_url", lang), LogLevel.ERROR)
            return

        checks = {key: cb.isChecked() for key, cb in self.check_boxes.items()}
        if not any(checks.values()):
            self.log_panel.log(tr("scanner_log_select_check", lang), LogLevel.WARNING)
            return

        self.results_table.setRowCount(0)
        self._priority_finding = None
        self._scan_success = None
        self.next_step_label.hide()
        self.next_step_btn.hide()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        self.worker = ScannerWorker(self.shared_state, checks)
        self.worker.log_signal.connect(self._on_log)
        self.worker.finding_signal.connect(self._on_finding)
        self.worker.finished_signal.connect(self._on_finished)
        self.scan_started.emit(self.worker)
        self.worker.start()

    def stop_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.stop()

    def _on_log(self, message: str, level: str) -> None:
        self.log_panel.log(message, LogLevel[level])

    def _on_finding(self, finding: dict) -> None:
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)

        values = [
            finding.get("title", ""),
            finding.get("severity", ""),
            finding.get("category", ""),
            finding.get("owasp", "-"),
            finding.get("cwe", "-"),
            finding.get("description", ""),
        ]
        color = SEVERITY_COLORS.get(finding.get("severity", "Info"))
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            if color:
                item.setBackground(color)
            self.results_table.setItem(row, col, item)

        priority = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}
        current = self._priority_finding or {}
        if priority.get(finding.get("severity"), 0) > priority.get(current.get("severity"), 0):
            self._priority_finding = finding
        self.finding_reported.emit(finding)

    def _on_finished(self, success: bool) -> None:
        lang = self.shared_state.get("lang", "en")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._scan_success = success
        self._show_next_step(lang)
        key = "scanner_log_finished_ok" if success else "scanner_log_finished_bad"
        self.log_panel.log(tr(key, lang), LogLevel.INFO)


    def _show_next_step(self, lang: str) -> None:
        fa = lang == "fa"
        finding = self._priority_finding
        if not self._scan_success:
            step = ("ابتدا خطاهای تب لاگ را بررسی کن و اسکن را دوباره اجرا کن."
                    if fa else "Review the Logs tab and rerun the scan.")
        elif not finding:
            step = ("در تب شناسایی، Crawl را اجرا کن و بررسی را از یک صفحهٔ پارامتردار شروع کن."
                    if fa else "Run Crawl in Recon, then start with a discovered page that has input parameters.")
        else:
            title = finding.get("title", "")
            if finding.get("vuln_type") == "SQLI":
                detail = ("در تب SQLi همان صفحه و پارامتر را بررسی کن و پاسخ پایه و آزمایشی را مقایسه کن."
                          if fa else "Open SQLi for the same page and parameter, then compare the baseline and probe responses.")
            else:
                detail = ("شاهد این یافته را در تب گزارش باز کن و رفتار را روی همان صفحه دستی بازآزمایی کن."
                          if fa else "Open this finding in Report and manually reproduce its evidence on the same page.")
            step = f"{title} — {detail}"
        self.next_step_label.setText(("قدم بعدی — " if fa else "Next step — ") + step)
        self.next_step_label.show()
        if finding and finding.get("retest"):
            button_text = "آماده‌سازی بررسی پارامتر" if fa else "Prepare parameter check"
        elif finding:
            button_text = "نمایش یافته در گزارش" if fa else "Open finding in Report"
        else:
            button_text = "رفتن به Crawl" if fa else "Open Crawl"
        self.next_step_btn.setText(button_text)
        self.next_step_btn.setVisible(bool(self._scan_success))
