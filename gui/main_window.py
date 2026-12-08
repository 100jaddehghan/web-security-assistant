# -*- coding: utf-8 -*-
"""
main_window.py
================
پنجره‌ی اصلی برنامه.

این ماژول مسئول ساخت اسکلت کلی برنامه است:
    - منوی بالا (File, Scan, Tools, Report, Help)
    - ویجت تب‌دار مرکزی (Target, Scanner, SQLi Check, Recon, Settings, Logs, Report)
    - نوار وضعیت پایین صفحه با نوار پیشرفت (Progress Bar)
    - سوییچ زبان زنده‌ی کل رابط کاربری (انگلیسی/فارسی) از طریق retranslate_ui()

توجه: منطق واقعی اسکن در ماژول‌های core/ پیاده‌سازی می‌شود. این کلاس فقط
اسکلت رابط کاربری و محل اتصال سیگنال/اسلات بین تب‌ها را فراهم می‌کند.
"""

from PyQt5.QtWidgets import (
    QMainWindow, QTabWidget, QWidget, QVBoxLayout, QAction,
    QStatusBar, QProgressBar, QLabel, QMessageBox
)
from PyQt5.QtCore import Qt

from gui.tabs.target_tab import TargetTab
from gui.tabs.scanner_tab import ScannerTab
from gui.tabs.sqli_tab import SQLiTab
from gui.tabs.brute_tab import ReconTab
from gui.tabs.settings_tab import SettingsTab
from gui.tabs.logs_tab import LogsTab
from gui.tabs.report_tab import ReportTab
from gui.tabs.request_review_tab import RequestReviewTab
from gui.tabs.history_tab import HistoryTab
from gui.widgets.custom_logger import LogPanel, LogLevel
from core.i18n import tr


class MainWindow(QMainWindow):
    """کلاس پنجره‌ی اصلی برنامه."""

    def __init__(self):
        super().__init__()
        self.resize(1280, 800)

        # وضعیت مشترک بین تب‌ها (هدف فعلی، تنظیمات session، زبان رابط و ...)
        # "lang" پیش‌فرض روی انگلیسی است و از تب «تنظیمات» قابل تغییر است.
        self.shared_state = {
            "target_url": "",
            "session_headers": {},
            "proxy": None,
            "verify_ssl": True,
            "delay": 0.0,
            "threads": 5,
            "timeout": 10,
            "lang": "en",
        }

        self._build_log_panel()
        self._build_tabs()
        self._build_menu()
        self._build_status_bar()
        self._progress_worker = None
        for tab in (self.scanner_tab, self.sqli_tab, self.recon_tab, self.report_tab, self.request_tab):
            tab.scan_started.connect(self._track_scan)

        self.retranslate_ui(self.shared_state["lang"])

        self.log_panel.log(tr("log_app_started", self.shared_state["lang"]), LogLevel.INFO)

    # ------------------------------------------------------------------ #
    #  ساخت اجزای رابط کاربری
    # ------------------------------------------------------------------ #

    def _build_log_panel(self) -> None:
        """ساخت پنل لاگ مشترک که در تب Logs نمایش داده می‌شود و همه‌ی
        ماژول‌های دیگر پیام‌های خود را به آن ارسال می‌کنند."""
        self.log_panel = LogPanel()

    def _build_tabs(self) -> None:
        """ساخت ویجت تب‌دار مرکزی و افزودن تمام تب‌های برنامه."""
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)

        self.target_tab = TargetTab(self.shared_state, self.log_panel)
        self.scanner_tab = ScannerTab(self.shared_state, self.log_panel)
        self.sqli_tab = SQLiTab(self.shared_state, self.log_panel)
        self.recon_tab = ReconTab(self.shared_state, self.log_panel)
        # به SettingsTab ارجاع self (پنجره‌ی اصلی) داده می‌شود تا با تغییر
        # زبان از آن‌جا، کل برنامه بلافاصله بازترجمه شود.
        self.settings_tab = SettingsTab(self.shared_state, self.log_panel, main_window=self)
        self.logs_tab = LogsTab(self.log_panel, self.shared_state)
        self.report_tab = ReportTab(self.shared_state, self.log_panel)
        self.request_tab = RequestReviewTab(self.shared_state)
        self.history_tab = HistoryTab(self.shared_state, self.log_panel)

        self.tabs.addTab(self.target_tab, "")
        self.tabs.addTab(self.scanner_tab, "")
        self.tabs.addTab(self.sqli_tab, "")
        self.tabs.addTab(self.recon_tab, "")
        self.tabs.addTab(self.settings_tab, "")
        self.tabs.addTab(self.logs_tab, "")
        self.tabs.addTab(self.report_tab, "")
        self.tabs.addTab(self.history_tab, "")
        self.tabs.addTab(self.request_tab, "")

        # هر وقت کاربر به تب تاریخچه سوییچ می‌کند، فهرست اسکن‌ها را تازه کن
        # تا اگر از تب گزارش چیزی تازه ذخیره شده، بلافاصله دیده شود.
        self.tabs.currentChanged.connect(self._on_tab_changed)

        # اتصال یافته‌های هر تب اسکن به تب گزارش، جهت جمع‌آوری مرکزی نتایج
        self.scanner_tab.finding_reported.connect(self.report_tab.add_finding)
        self.sqli_tab.finding_reported.connect(self.report_tab.add_finding)
        self.request_tab.browser_request_received.connect(self._open_browser_request)
        self.request_tab.finding_reported.connect(self.report_tab.add_finding)
        self.recon_tab.finding_reported.connect(self.report_tab.add_finding)

        self.recon_tab.inventory_discovered.connect(self.report_tab.add_inventory)
        self.request_tab.inventory_discovered.connect(self.report_tab.add_inventory)
        self.recon_tab.entry_selected.connect(self._prepare_parameter)
        self.scanner_tab.next_step_selected.connect(self._open_next_step)
        self.report_tab.review_retest_requested.connect(self._retest_review)
        self.report_tab.retest_requested.connect(self._retest_parameter)
        self.setCentralWidget(self.tabs)

    def _open_browser_request(self):
        self.tabs.setCurrentWidget(self.request_tab)
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()

    def _prepare_parameter(self, url, parameter):
        if self.sqli_tab.prepare_check(url, parameter):
            self.tabs.setCurrentWidget(self.sqli_tab)

    def _open_next_step(self, finding):
        if finding and finding.get("retest"):
            check = finding["retest"]
            self._prepare_parameter(check["url"], check["parameter"])
        elif finding:
            self.tabs.setCurrentWidget(self.report_tab)
            self.report_tab.select_finding(finding)
        else:
            self.tabs.setCurrentWidget(self.recon_tab)
            self.recon_tab.prepare_crawl()

    def _retest_review(self, reference):
        self.tabs.setCurrentWidget(self.request_tab)
        self.request_tab.prepare_retest(reference)

    def _retest_parameter(self, finding):
        check = finding["retest"]
        previous = {**check, "comparison": finding["comparison"]}
        if self.sqli_tab.prepare_check(check["url"], check["parameter"],
                                       technique=check["technique"], previous=previous,
                                       profile=check.get("profile"), path=check.get("path")):
            self.tabs.setCurrentWidget(self.sqli_tab)
            self.sqli_tab.start_scan()

    def _build_menu(self) -> None:
        """ساخت منوی بالای برنامه: File, Scan, Tools, Report, Help."""
        menu_bar = self.menuBar()

        # --- منوی File ---
        self.file_menu = menu_bar.addMenu("")

        self.save_settings_action = QAction(self)
        self.save_settings_action.triggered.connect(self.settings_tab.save_settings_to_file)
        self.file_menu.addAction(self.save_settings_action)

        self.load_settings_action = QAction(self)
        self.load_settings_action.triggered.connect(self.settings_tab.load_settings_from_file)
        self.file_menu.addAction(self.load_settings_action)

        self.file_menu.addSeparator()

        self.exit_action = QAction(self)
        self.exit_action.triggered.connect(self.close)
        self.file_menu.addAction(self.exit_action)

        # --- منوی Scan ---
        self.scan_menu = menu_bar.addMenu("")

        self.start_scan_action = QAction(self)
        self.start_scan_action.triggered.connect(self.scanner_tab.start_scan)
        self.scan_menu.addAction(self.start_scan_action)

        self.stop_scan_action = QAction(self)
        self.stop_scan_action.triggered.connect(self.scanner_tab.stop_scan)
        self.scan_menu.addAction(self.stop_scan_action)

        # --- منوی Tools ---
        self.tools_menu = menu_bar.addMenu("")

        self.goto_sqli_action = QAction(self)
        self.goto_sqli_action.triggered.connect(lambda: self.tabs.setCurrentWidget(self.sqli_tab))
        self.tools_menu.addAction(self.goto_sqli_action)

        self.goto_recon_action = QAction(self)
        self.goto_recon_action.triggered.connect(lambda: self.tabs.setCurrentWidget(self.recon_tab))
        self.tools_menu.addAction(self.goto_recon_action)

        # --- منوی Report ---
        self.report_menu = menu_bar.addMenu("")

        self.export_html_action = QAction(self)
        self.export_html_action.triggered.connect(lambda: self.report_tab.export_report("html"))
        self.report_menu.addAction(self.export_html_action)

        self.export_pdf_action = QAction(self)
        self.export_pdf_action.triggered.connect(lambda: self.report_tab.export_report("pdf"))
        self.report_menu.addAction(self.export_pdf_action)

        self.export_json_action = QAction(self)
        self.export_json_action.triggered.connect(lambda: self.report_tab.export_report("json"))
        self.report_menu.addAction(self.export_json_action)

        # --- منوی Help ---
        # توجه: این منو عمداً بدون بخش «درباره ما»ی تبلیغاتی است؛ فقط
        # محدوده‌ی عملکردی و قانونی ابزار را به‌طور مختصر یادآوری می‌کند.
        self.help_menu = menu_bar.addMenu("")
        self.scope_action = QAction(self)
        self.scope_action.triggered.connect(self._show_scope_notice)
        self.help_menu.addAction(self.scope_action)

    def _build_status_bar(self) -> None:
        """ساخت نوار وضعیت پایین صفحه با نوار پیشرفت و برچسب وضعیت."""
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)

        self.status_label = QLabel()
        self.status_bar.addWidget(self.status_label, 1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(250)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.status_bar.addPermanentWidget(self.progress_bar)

    # ------------------------------------------------------------------ #
    #  سوییچ زبان زنده‌ی کل برنامه
    # ------------------------------------------------------------------ #

    def retranslate_ui(self, lang: str) -> None:
        """
        بازترجمه‌ی کامل رابط کاربری (پنجره اصلی + تمام تب‌ها) به زبان
        داده‌شده، بدون نیاز به بستن/بازکردن مجدد برنامه.

        این متد از تب «تنظیمات» هنگام تغییر زبان فراخوانی می‌شود.

        Args:
            lang: "en" یا "fa".
        """
        self.shared_state["lang"] = lang

        # جهت کلی رابط کاربری متناسب با زبان (فارسی=راست‌به‌چپ)
        self.setLayoutDirection(Qt.RightToLeft if lang == "fa" else Qt.LeftToRight)

        self.setWindowTitle(tr("app_title", lang))

        # عنوان تب‌ها
        self.tabs.setTabText(0, tr("tab_target", lang))
        self.tabs.setTabText(1, tr("tab_scanner", lang))
        self.tabs.setTabText(2, tr("tab_sqli", lang))
        self.tabs.setTabText(3, tr("tab_recon", lang))
        self.tabs.setTabText(4, tr("tab_settings", lang))
        self.tabs.setTabText(5, tr("tab_logs", lang))
        self.tabs.setTabText(6, tr("tab_report", lang))
        self.tabs.setTabText(7, tr("tab_history", lang))
        self.tabs.setTabText(8, "بررسی درخواست" if lang == "fa" else "Request Review")
        self.request_tab.retranslate(lang)

        # منو
        self.file_menu.setTitle(tr("menu_file", lang))
        self.save_settings_action.setText(tr("action_save_settings", lang))
        self.load_settings_action.setText(tr("action_load_settings", lang))
        self.exit_action.setText(tr("action_exit", lang))

        self.scan_menu.setTitle(tr("menu_scan", lang))
        self.start_scan_action.setText(tr("action_start_scan", lang))
        self.stop_scan_action.setText(tr("action_stop_scan", lang))

        self.tools_menu.setTitle(tr("menu_tools", lang))
        self.goto_sqli_action.setText(tr("action_goto_sqli", lang))
        self.goto_recon_action.setText(tr("action_goto_recon", lang))

        self.report_menu.setTitle(tr("menu_report", lang))
        self.export_html_action.setText(tr("action_export_html", lang))
        self.export_pdf_action.setText(tr("action_export_pdf", lang))
        self.export_json_action.setText(tr("action_export_json", lang))

        self.help_menu.setTitle(tr("menu_help", lang))
        self.scope_action.setText(tr("action_scope_notice", lang))

        # نوار وضعیت
        self.status_label.setText(tr("status_ready", lang))

        # بازترجمه‌ی هر تب و پنل لاگ به‌طور مجزا
        self.target_tab.retranslate(lang)
        self.scanner_tab.retranslate(lang)
        self.sqli_tab.retranslate(lang)
        self.recon_tab.retranslate(lang)
        self.settings_tab.retranslate(lang)
        self.logs_tab.retranslate(lang)
        self.report_tab.retranslate(lang)
        self.history_tab.retranslate(lang)
        self.log_panel.retranslate(lang)

    # ------------------------------------------------------------------ #
    #  API عمومی برای بروزرسانی نوار وضعیت از سایر تب‌ها
    # ------------------------------------------------------------------ #

    def _on_tab_changed(self, index: int) -> None:
        """هنگام سوییچ به تب تاریخچه، فهرست اسکن‌های ذخیره‌شده را تازه کن."""
        if self.tabs.widget(index) is self.history_tab:
            self.history_tab.refresh_list()

    def set_status(self, text: str) -> None:
        """بروزرسانی متن نوار وضعیت."""
        self.status_label.setText(text)

    def _track_scan(self, worker) -> None:
        self._progress_worker = worker
        self.progress_bar.setRange(0, 0)
        worker.progress_signal.connect(self.set_progress)
        worker.finished_signal.connect(self._finish_progress)
        self.set_status("اسکن در حال اجراست" if self.shared_state["lang"] == "fa" else "Scan running")

    def set_progress(self, value: int) -> None:
        if self.sender() is self._progress_worker:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(max(0, min(99, value)))

    def _finish_progress(self, success: bool) -> None:
        if self.sender() is not self._progress_worker:
            return
        value = max(0, self.progress_bar.value())
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100 if success else value)
        self._progress_worker = None
        lang = self.shared_state["lang"]
        if success:
            self.set_status("اسکن کامل شد" if lang == "fa" else "Scan complete")
        else:
            self.set_status("اسکن ناقص ماند" if lang == "fa" else "Scan incomplete")

    def _show_scope_notice(self) -> None:
        """نمایش یادآوری کوتاه محدوده‌ی عملکردی و قانونی ابزار (بدون محتوای تبلیغاتی)."""
        lang = self.shared_state.get("lang", "en")
        QMessageBox.information(
            self, tr("scope_notice_title", lang), tr("scope_notice_text", lang)
        )

    def closeEvent(self, event) -> None:
        """مدیریت رویداد بستن پنجره: توقف امن هر ترد اسکن در حال اجرا و بستن Session مشترک."""
        workers = [tab.worker for tab in (self.scanner_tab, self.sqli_tab, self.recon_tab, self.report_tab, self.request_tab)
                   if tab.worker is not None and tab.worker.isRunning()]
        if workers:
            for worker in workers:
                worker.stop()
            self.set_status("Stopping active scans. Close again once they finish.")
            event.ignore()
            return

        self.request_tab.disconnect_browser()
        event.accept()
