# -*- coding: utf-8 -*-
"""
brute_tab.py
==============
تب «شناسایی مسیر/زیردامنه/Crawl/Port» (نام کلاس: ReconTab).

توجه: طبق تصمیم طراحی این پروژه، این تب عمداً هیچ قابلیت Brute-Force
پسورد یا فرم لاگین ندارد، چون این کار از دسته‌ی «ابزار حمله» است نه
«ابزار تشخیصی». چهار قابلیت شناسایی غیرتهاجمی ارائه می‌شود:
    - Directory Discovery (بررسی مسیرهای رایج با یک درخواست GET ساده)
    - Subdomain Discovery (بررسی passive از طریق DNS)
    - Site Crawl (کشف صفحات هم‌دامنه از طریق دنبال‌کردن لینک‌ها)
    - Port Scan (TCP Connect Scan سبک روی پورت‌های رایج یا بازه‌ی سفارشی)
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QLabel, QGroupBox, QRadioButton,
    QListWidget, QStackedWidget, QLineEdit, QCheckBox
)
from PyQt5.QtCore import pyqtSignal, Qt
from urllib.parse import parse_qsl, urlencode, urlsplit
from PyQt5.QtWidgets import QListWidgetItem

from gui.widgets.progress_thread import ScanWorkerThread
from gui.widgets.custom_logger import LogLevel
from core.utils import is_valid_url, reset_session_pool
from core.i18n import tr


class ReconWorker(ScanWorkerThread):
    """ترد اجرای شناسایی مسیر، زیردامنه، crawl سایت یا اسکن پورت."""

    def __init__(self, shared_state: dict, mode: str, extra=None, parent=None):
        super().__init__(parent)
        self.shared_state = {key: value for key, value in shared_state.items() if not key.startswith("_")}
        self.shared_state["_cancelled"] = lambda: self.is_stopped
        self.mode = mode  # "paths" | "subdomains" | "crawl" | "ports" | "nmap"
        self.extra = extra  # برای "ports"/"nmap": لیست پورت سفارشی؛ برای "nmap": (ports, version_detection)

    def run(self) -> None:
        try:
            self._run_scan()
        finally:
            reset_session_pool(self.shared_state)

    def _run_scan(self) -> None:
        from core.recon import discover_paths, discover_subdomains
        from core.crawler import crawl_site
        from core.port_scanner import scan_ports
        from core.nmap_scanner import run_nmap_scan

        def log_cb(message: str, level: str) -> None:
            self.log_signal.emit(message, level)

        try:
            # port/nmap از requests استفاده نمی‌کنند؛ برای بقیه‌ی حالت‌ها
            # یک Session مشترک تازه برای این اجرا ساخته می‌شود
            if self.mode in ("paths", "subdomains", "crawl"):
                reset_session_pool(self.shared_state)


            if self.mode == "paths":
                findings = discover_paths(self.shared_state, log_callback=log_cb)
                for finding in findings:
                    self.finding_signal.emit({**finding, "source_url": self.shared_state["target_url"]})

            elif self.mode == "subdomains":
                findings = discover_subdomains(self.shared_state, log_callback=log_cb)
                for finding in findings:
                    self.finding_signal.emit({**finding, "source_url": self.shared_state["target_url"]})

            elif self.mode == "ports":
                findings = scan_ports(self.shared_state, ports=self.extra, log_callback=log_cb)
                for finding in findings:
                    self.finding_signal.emit({**finding, "source_url": self.shared_state["target_url"]})

            elif self.mode == "nmap":
                ports, version_detection = self.extra if self.extra else (None, True)
                findings = run_nmap_scan(
                    self.shared_state, ports=ports,
                    version_detection=version_detection, log_callback=log_cb,
                )
                for finding in findings:
                    self.finding_signal.emit({**finding, "source_url": self.shared_state["target_url"]})

            else:  # crawl
                entries = []
                crawl_site(self.shared_state, log_callback=log_cb, entry_callback=entries.append)
                # صفحات کشف‌شده به‌صورت یک finding خاص (بدون severity) ارسال می‌شوند
                self.finding_signal.emit({"__crawl_entries__": entries})

            self.finished_signal.emit(not self.is_stopped)
        except Exception as exc:  # noqa: BLE001
            self.log_signal.emit(f"خطا در اجرای شناسایی: {exc}  |  Recon error: {exc}", "ERROR")
            self.finished_signal.emit(False)


class ReconTab(QWidget):
    """تب شناسایی مسیرها، زیردامنه‌های رایج، خزیدن سایت و اسکن پورت."""

    finding_reported = pyqtSignal(dict)
    scan_started = pyqtSignal(object)
    entry_selected = pyqtSignal(str, str)
    inventory_discovered = pyqtSignal(object)

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self.worker = None
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        self.notice = QLabel()
        self.notice.setStyleSheet("color:#FFD54F; font-size:12px; padding:6px;")
        self.notice.setWordWrap(True)
        layout.addWidget(self.notice)

        self.mode_group = QGroupBox()
        mode_layout = QHBoxLayout()
        self.paths_radio = QRadioButton()
        self.paths_radio.setChecked(True)
        self.subdomains_radio = QRadioButton()
        self.crawl_radio = QRadioButton()
        self.ports_radio = QRadioButton()
        self.nmap_radio = QRadioButton()
        mode_layout.addWidget(self.paths_radio)
        mode_layout.addWidget(self.subdomains_radio)
        mode_layout.addWidget(self.crawl_radio)
        mode_layout.addWidget(self.ports_radio)
        mode_layout.addWidget(self.nmap_radio)
        mode_layout.addStretch()
        self.mode_group.setLayout(mode_layout)
        layout.addWidget(self.mode_group)

        # --- گزینه‌های اختصاصی اسکن پورت (فقط وقتی ports_radio فعال است نمایش داده می‌شود) ---
        self.ports_options_group = QGroupBox()
        ports_opt_layout = QHBoxLayout()
        self.ports_common_radio = QRadioButton()
        self.ports_common_radio.setChecked(True)
        self.ports_custom_radio = QRadioButton()
        self.ports_range_input = QLineEdit()
        self.ports_range_input.setPlaceholderText("22,80,443,8000-8100")
        self.ports_range_input.setEnabled(False)
        self.ports_custom_radio.toggled.connect(self.ports_range_input.setEnabled)
        ports_opt_layout.addWidget(self.ports_common_radio)
        ports_opt_layout.addWidget(self.ports_custom_radio)
        ports_opt_layout.addWidget(self.ports_range_input)
        self.ports_options_group.setLayout(ports_opt_layout)
        self.ports_options_group.setVisible(False)
        layout.addWidget(self.ports_options_group)

        # --- گزینه‌های اختصاصی nmap ---
        self.nmap_options_group = QGroupBox()
        nmap_opt_layout = QHBoxLayout()
        self.nmap_version_checkbox = QCheckBox()
        self.nmap_version_checkbox.setChecked(True)
        self.nmap_status_label = QLabel()
        self.nmap_status_label.setStyleSheet("color:#888888; font-size:11px;")
        nmap_opt_layout.addWidget(self.nmap_version_checkbox)
        nmap_opt_layout.addWidget(self.nmap_status_label)
        nmap_opt_layout.addStretch()
        self.nmap_options_group.setLayout(nmap_opt_layout)
        self.nmap_options_group.setVisible(False)
        layout.addWidget(self.nmap_options_group)

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton()
        self.start_btn.setObjectName("primaryButton")
        self.stop_btn = QPushButton()
        self.stop_btn.setEnabled(False)
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        # نمای نتایج: جدول یافته‌ها (paths/subdomains/ports) یا لیست ساده‌ی صفحات (crawl)
        self.results_stack = QStackedWidget()

        self.results_table = QTableWidget(0, 6)
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.results_stack.addWidget(self.results_table)  # index 0

        self.crawl_list = QListWidget()
        crawl_panel = QWidget()
        crawl_layout = QVBoxLayout(crawl_panel)
        crawl_layout.addWidget(self.crawl_list)
        self.open_entry_btn = QPushButton()
        self.open_entry_btn.setEnabled(False)
        crawl_layout.addWidget(self.open_entry_btn)
        self.results_stack.addWidget(crawl_panel)
        self.crawl_list.currentItemChanged.connect(self._refresh_entry_button)
        self.open_entry_btn.clicked.connect(self._open_entry)

        layout.addWidget(self.results_stack)

        self.paths_radio.toggled.connect(self._sync_results_view)
        self.subdomains_radio.toggled.connect(self._sync_results_view)
        self.crawl_radio.toggled.connect(self._sync_results_view)
        self.ports_radio.toggled.connect(self._sync_results_view)
        self.nmap_radio.toggled.connect(self._sync_results_view)
        self._sync_results_view()
        self._refresh_nmap_status()

    def _refresh_nmap_status(self) -> None:
        """بررسی در دسترس‌بودن nmap روی سیستم و بروزرسانی برچسب وضعیت."""
        from core.nmap_scanner import is_nmap_available
        lang = self.shared_state.get("lang", "en")
        if is_nmap_available():
            self.nmap_status_label.setText(tr("recon_nmap_available", lang))
            self.nmap_status_label.setStyleSheet("color:#00E676; font-size:11px;")
        else:
            self.nmap_status_label.setText(tr("recon_nmap_unavailable", lang))
            self.nmap_status_label.setStyleSheet("color:#FF5252; font-size:11px;")

    def _sync_results_view(self) -> None:
        """نمایش view مناسب (جدول یا لیست) و گزینه‌های پورت/nmap بر اساس نوع شناسایی انتخاب‌شده."""
        self.results_stack.setCurrentIndex(1 if self.crawl_radio.isChecked() else 0)
        self.ports_options_group.setVisible(self.ports_radio.isChecked())
        self.nmap_options_group.setVisible(self.nmap_radio.isChecked())

    def retranslate(self, lang: str) -> None:
        self.open_entry_btn.setText("آماده‌سازی بررسی SQLi" if lang == "fa" else "Prepare SQLi check")
        self.header.setText(tr("recon_header", lang))
        self.notice.setText(tr("recon_notice", lang))
        self.mode_group.setTitle(tr("recon_group_type", lang))
        self.paths_radio.setText(tr("recon_paths_radio", lang))
        self.subdomains_radio.setText(tr("recon_subdomains_radio", lang))
        self.crawl_radio.setText(tr("recon_crawl_radio", lang))
        self.ports_radio.setText(tr("recon_ports_radio", lang))
        self.ports_options_group.setTitle(tr("recon_ports_options_group", lang))
        self.ports_common_radio.setText(tr("recon_ports_common", lang))
        self.ports_custom_radio.setText(tr("recon_ports_custom", lang))
        self.nmap_radio.setText(tr("recon_nmap_radio", lang))
        self.nmap_options_group.setTitle(tr("recon_nmap_options_group", lang))
        self.nmap_version_checkbox.setText(tr("recon_nmap_version_detection", lang))
        self._refresh_nmap_status()
        self.start_btn.setText(tr("recon_start_btn", lang))
        self.stop_btn.setText(tr("scanner_stop_btn", lang))
        self.results_table.setHorizontalHeaderLabels([
            tr("col_finding", lang), tr("col_severity", lang), "OWASP", "CWE",
            tr("col_description", lang), tr("col_evidence", lang),
        ])

    def start_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        lang = self.shared_state.get("lang", "en")
        if not is_valid_url(self.shared_state.get("target_url", "")):
            self.log_panel.log(tr("scanner_log_invalid_url", lang), LogLevel.ERROR)
            return

        extra = None
        if self.paths_radio.isChecked():
            mode = "paths"
        elif self.subdomains_radio.isChecked():
            mode = "subdomains"
        elif self.ports_radio.isChecked():
            mode = "ports"
            if self.ports_custom_radio.isChecked():
                from core.port_scanner import parse_port_spec
                try:
                    extra = parse_port_spec(self.ports_range_input.text().strip())
                except ValueError as exc:
                    self.log_panel.log(
                        f"{tr('recon_ports_invalid_range', lang)}: {exc}", LogLevel.ERROR
                    )
                    return
        elif self.nmap_radio.isChecked():
            mode = "nmap"
            from core.nmap_scanner import is_nmap_available
            if not is_nmap_available():
                self.log_panel.log(tr("recon_nmap_unavailable_log", lang), LogLevel.ERROR)
                return
            extra = (None, self.nmap_version_checkbox.isChecked())
        else:
            mode = "crawl"

        self.results_table.setRowCount(0)
        self.crawl_list.clear()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        self.worker = ReconWorker(self.shared_state, mode, extra=extra)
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
        # حالت خاص Crawl: لیست صفحات کشف‌شده (بدون severity/owasp/cwe)
        if "__crawl_entries__" in finding:
            self.inventory_discovered.emit(finding["__crawl_entries__"])
            seen = set()
            for entry in finding["__crawl_entries__"]:
                for parameter in entry["parameters"] or [""]:
                    url = entry["url"]
                    key = (entry["method"], url, parameter, entry.get("form", False))
                    if key in seen:
                        continue
                    seen.add(key)
                    kind = "Form" if entry.get("form") else "Page"
                    item = QListWidgetItem(f"{kind}  {entry['method']}  {url}   [{parameter}]" if parameter
                                           else f"{kind}  {entry['method']}  {url}")
                    if entry["method"] == "GET" and parameter:
                        if entry.get("form"):
                            parts = urlsplit(url)
                            pairs = parse_qsl(parts.query, keep_blank_values=True)
                            if not any(name == parameter for name, _ in pairs):
                                pairs.append((parameter, ""))
                            url = parts._replace(query=urlencode(pairs)).geturl()
                        item.setData(Qt.UserRole, (url, parameter))
                    self.crawl_list.addItem(item)
            return

        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self.results_table.setItem(row, 0, QTableWidgetItem(finding.get("title", "")))
        self.results_table.setItem(row, 1, QTableWidgetItem(finding.get("severity", "")))
        self.results_table.setItem(row, 2, QTableWidgetItem(finding.get("owasp", "-")))
        self.results_table.setItem(row, 3, QTableWidgetItem(finding.get("cwe", "-")))
        self.results_table.setItem(row, 4, QTableWidgetItem(finding.get("description", "")))
        self.results_table.setItem(row, 5, QTableWidgetItem(finding.get("evidence", "")))
        self.finding_reported.emit(finding)

    def _on_finished(self, success: bool) -> None:
        lang = self.shared_state.get("lang", "en")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        key = "recon_log_finished_ok" if success else "recon_log_finished_bad"
        self.log_panel.log(tr(key, lang), LogLevel.INFO)


    def _refresh_entry_button(self, current, previous) -> None:
        self.open_entry_btn.setEnabled(bool(current and current.data(Qt.UserRole)))

    def _open_entry(self) -> None:
        item = self.crawl_list.currentItem()
        if item and item.data(Qt.UserRole):
            self.entry_selected.emit(*item.data(Qt.UserRole))

    def prepare_crawl(self) -> None:
        self.crawl_radio.setChecked(True)
