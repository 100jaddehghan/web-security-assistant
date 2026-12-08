# -*- coding: utf-8 -*-
"""
sqli_tab.py
=============
تب «تشخیص SQLi»: اجرای تست‌های تشخیصیِ Error-based، Boolean-based و
Time-based روی پارامترهای GET موجود در URL هدف.

مهم: این تب فقط **تشخیص می‌دهد** که یک پارامتر احتمالاً آسیب‌پذیر است؛
هیچ داده‌ای (نام دیتابیس، جدول، محتوای رکورد) استخراج نمی‌کند.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QLabel, QPlainTextEdit, QComboBox
)
from PyQt5.QtCore import pyqtSignal, Qt

from gui.widgets.progress_thread import ScanWorkerThread
from gui.widgets.custom_logger import LogLevel
from core.utils import is_valid_url, reset_session_pool
from core.i18n import tr
from core.sqli_engine import PROFILES, TECHNIQUES


class SQLiWorker(ScanWorkerThread):
    """ترد اجرای تست‌های تشخیصی SQLi (core.sqli_detector)."""

    comparison_ready = pyqtSignal(dict)

    def __init__(self, shared_state: dict, selection=None, parent=None):
        super().__init__(parent)
        self.shared_state = {key: value for key, value in shared_state.items() if not key.startswith("_")}
        self.selection = selection or {}
        self.shared_state["_cancelled"] = lambda: self.is_stopped

    def run(self) -> None:
        try:
            self._run_scan()
        finally:
            reset_session_pool(self.shared_state)

    def _run_scan(self) -> None:
        from core.sqli_detector import detect_sqli

        def log_cb(message: str, level: str) -> None:
            self.log_signal.emit(message, level)

        try:
            reset_session_pool(self.shared_state)
            findings = detect_sqli(
                self.shared_state, log_callback=log_cb,
                parameter=self.selection.get("parameter"), technique=self.selection.get("technique"),
                comparison_callback=self.comparison_ready.emit,
                profile=self.selection.get("profile"), field_path=self.selection.get("path"),
            )
            for finding in findings:
                self.finding_signal.emit({**finding, "source_url": self.shared_state["target_url"]})
            self.finished_signal.emit(not self.is_stopped and not self.shared_state.get("_sqli_incomplete", False))
        except Exception as exc:  # noqa: BLE001
            self.log_signal.emit(f"خطا در اجرای تشخیص SQLi: {exc}  |  SQLi detection error: {exc}", "ERROR")
            self.finished_signal.emit(False)


class SQLiTab(QWidget):
    """تب تشخیص SQL Injection."""

    finding_reported = pyqtSignal(dict)
    scan_started = pyqtSignal(object)

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self.worker = None
        self.selection = {}
        self.previous = None
        self._matched = False
        self.coverage_results = {}
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        self.info_label = QLabel()
        self.info_label.setStyleSheet("color:#FFD54F; font-size:12px; padding:6px;")
        self.info_label.setWordWrap(True)
        layout.addWidget(self.info_label)

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton()
        self.start_btn.setObjectName("primaryButton")
        self.stop_btn = QPushButton()
        self.stop_btn.setEnabled(False)
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        self.profile_combo = QComboBox()
        for key, details in PROFILES.items():
            self.profile_combo.addItem(details["name"], key)
        self.profile_combo.setCurrentIndex(self.profile_combo.findData("mysql"))
        self.profile_combo.setToolTip("Selected test profile. Database identity requires separate evidence.")
        btn_row.addWidget(self.profile_combo)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.coverage_label = QLabel()
        self.coverage_label.setTextFormat(Qt.PlainText)
        self.coverage_label.setWordWrap(True)
        layout.addWidget(self.coverage_label)
        self.results_table = QTableWidget(0, 6)
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.results_table)
        self.selection_label = QLabel()
        self.selection_label.setTextFormat(Qt.PlainText)
        self.selection_label.setWordWrap(True)
        layout.addWidget(self.selection_label)
        self.comparison_view = QPlainTextEdit()
        self.comparison_view.setReadOnly(True)
        self.comparison_view.setMaximumBlockCount(500)
        self.comparison_view.setMaximumHeight(185)
        self.comparison_view.hide()
        layout.addWidget(self.comparison_view)
        self.reset_selection_btn = QPushButton()
        self.reset_selection_btn.clicked.connect(self.clear_selection)
        self.reset_selection_btn.hide()
        layout.addWidget(self.reset_selection_btn)

    def retranslate(self, lang: str) -> None:
        self.reset_selection_btn.setText("بازگشت به هدف فعلی" if lang == "fa" else "Use current target")
        self.header.setText(tr("sqli_header", lang))
        self.info_label.setText(tr("sqli_info_label", lang))
        self.start_btn.setText(tr("sqli_start_btn", lang))
        self.stop_btn.setText(tr("scanner_stop_btn", lang))
        self.results_table.setHorizontalHeaderLabels([
            tr("col_finding", lang), tr("col_severity", lang), "OWASP", "CWE",
            tr("col_description", lang), tr("col_evidence", lang),
        ])

    def start_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        lang = self.shared_state.get("lang", "en")
        state = dict(self.shared_state)
        state["sqli_profile"] = self.profile_combo.currentData()
        state["target_url"] = self.selection.get("url", state.get("target_url", ""))
        if self.selection:
            from core.utils import in_http_scope
            scope = self.shared_state.get("target_url", "")
            if not in_http_scope(scope, state["target_url"]):
                self.log_panel.log("Set the original target in Target before running this check.", LogLevel.ERROR)
                return
        if not is_valid_url(state["target_url"]):
            self.log_panel.log(tr("scanner_log_invalid_url", lang), LogLevel.ERROR)
            return

        self.results_table.setRowCount(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        self._matched = False
        self.coverage_results.clear()
        self.coverage_label.clear()
        self.profile_combo.setEnabled(False)
        self.comparison_view.clear()
        self.comparison_view.hide()
        if self.previous:
            self.comparison_view.show()
            self.comparison_view.appendPlainText(self._format_comparison(self.previous, "Previous run"))
        self.worker = SQLiWorker(state, self.selection)
        self.worker.comparison_ready.connect(self._show_comparison)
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
        self.results_table.setItem(row, 0, QTableWidgetItem(finding.get("title", "")))
        self.results_table.setItem(row, 1, QTableWidgetItem(finding.get("severity", "")))
        self.results_table.setItem(row, 2, QTableWidgetItem(finding.get("owasp", "-")))
        self.results_table.setItem(row, 3, QTableWidgetItem(finding.get("cwe", "-")))
        self.results_table.setItem(row, 4, QTableWidgetItem(finding.get("description", "")))
        self.results_table.setItem(row, 5, QTableWidgetItem(finding.get("evidence", "")))
        self._matched = True
        if not self.previous:
            self.finding_reported.emit(finding)

    def _on_finished(self, success: bool) -> None:
        lang = self.shared_state.get("lang", "en")
        self.profile_combo.setEnabled(True)
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        if self.previous:
            if not success:
                verdict = "Retest incomplete"
            elif self._matched:
                verdict = "Signal reproduced"
            else:
                verdict = "Signal not reproduced in this run"
            self.comparison_view.appendPlainText(verdict)
        key = "sqli_log_finished_ok" if success else "sqli_log_finished_bad"
        self.log_panel.log(tr(key, lang), LogLevel.INFO)


    def prepare_check(self, url: str, parameter: str, *, technique=None, previous=None, profile=None, path=None) -> bool:
        if self.worker is not None and self.worker.isRunning():
            return False
        self.selection = {"url": url, "parameter": parameter, "technique": technique,
                          "profile": profile, "path": path}
        if profile:
            self.profile_combo.setCurrentIndex(self.profile_combo.findData(profile))
        self.previous = previous
        self.selection_label.setText(f"{url}   [{parameter}]")
        self.reset_selection_btn.show()
        self.comparison_view.clear()
        self.comparison_view.hide()
        return True

    def clear_selection(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        self.selection.clear()
        self.previous = None
        self.selection_label.clear()
        self.reset_selection_btn.hide()

    @staticmethod
    def _format_comparison(result: dict, heading: str) -> str:
        if not result.get("comparison"):
            return f"{heading} | {result['parameter']} | {result['technique']} | {result.get('status', '')} — {result.get('reason', '')}"
        c = result["comparison"]
        sides = "true / false" if result["technique"] == "boolean" else "control / probe" if result["technique"] == "time" else "baseline / probe"
        lines = [f"{heading} | {result['parameter']} | {result['technique']} ({sides}) | {result.get('status', '')}",
                 result.get("reason", ""),
                 f"HTTP {c['before_status']} / {c['after_status']}  |  "
                 f"{c['before_ms']} / {c['after_ms']} ms  |  {c['before_length']} / {c['after_length']} chars"]
        for change in c["changes"]:
            lines.extend((f"− {change['before']!r}", f"+ {change['after']!r}"))
        return "\n".join(lines)

    def _show_comparison(self, result: dict) -> None:
        self.comparison_view.show()
        self.comparison_view.appendPlainText(self._format_comparison(result, "Current run"))
        if "status" in result:
            self.coverage_results[(tuple(result["path"]), result["technique"])] = result
            count = sum(item["status"] in {"signal", "no signal"} for item in self.coverage_results.values())
            from core.sqli_engine import RequestSpec
            spec = RequestSpec("GET", self.worker.shared_state["target_url"])
            fields = [path for path in spec.fields() if not self.selection.get("parameter")
                      or spec.values[path[0]][0] == self.selection["parameter"]]
            if self.selection.get("path") is not None:
                fields = [tuple(self.selection["path"])]
            total = len(fields) * (1 if self.selection.get("technique") else len(TECHNIQUES))
            percentage = 100 * count / total if total else 0
            self.coverage_label.setText(f"SQLi coverage: {count}/{total} ({percentage:.0f}%) | "
                                       f"{result['parameter']} / {result['technique']}: {result['status']}")
