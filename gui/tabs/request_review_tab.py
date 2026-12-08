"""Desktop workspace for imported HTTP requests and SQLi coverage."""

import json
import secrets
from queue import Empty

from PyQt5.QtCore import QTimer, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QHeaderView, QHBoxLayout, QLabel,
    QLineEdit, QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from core.browser_bridge import BrowserBridge
from core.request_review import compare_json_request, endpoint, parse_http_request, request_spec
from core.sqli_engine import PROFILES, TECHNIQUES, finding_from_result
from core.utils import in_http_scope, is_valid_url, reset_session_pool
from gui.widgets.progress_thread import ScanWorkerThread


class ReviewWorker(ScanWorkerThread):
    completed = pyqtSignal(dict)

    def __init__(self, state, request, path, replacement, sqli, technique="error", profile="mysql"):
        super().__init__()
        self.state = {key: value for key, value in state.items() if not key.startswith("_")}
        self.state["_cancelled"] = lambda: self.is_stopped
        self.request, self.path, self.replacement, self.sqli = request, path, replacement, sqli
        self.technique, self.profile = technique, profile

    def run(self):
        try:
            result = compare_json_request(
                self.state, self.request, self.path, self.replacement, sqli=self.sqli,
                technique=self.technique, profile=self.profile,
            )
            if not self.is_stopped:
                self.completed.emit(result)
            self.finished_signal.emit(not self.is_stopped and result.get("status") != "incomplete")
        except ValueError as exc:
            self.completed.emit({"error": str(exc)})
            self.finished_signal.emit(False)
        except Exception:
            self.completed.emit({"error": "HTTP comparison failed. Check scope, connection and request settings."})
            self.finished_signal.emit(False)
        finally:
            reset_session_pool(self.state)


class RequestReviewTab(QWidget):
    scan_started = pyqtSignal(object)
    finding_reported = pyqtSignal(dict)
    inventory_discovered = pyqtSignal(object)
    browser_request_received = pyqtSignal()

    def __init__(self, state):
        super().__init__()
        self.state = state
        self.worker = None
        self.request = None
        self.outcomes = {}
        self.retest_requests = {}
        self.bridge = None
        self.bridge_timer = QTimer(self)
        self.bridge_timer.setInterval(150)
        self.bridge_timer.timeout.connect(self._receive_browser_request)
        layout = QVBoxLayout(self)

        self.help = QLabel()
        self.help.setWordWrap(True)
        layout.addWidget(self.help)
        bridge_row = QHBoxLayout()
        self.pair_btn = QPushButton()
        self.pair_btn.clicked.connect(self._pair_browser)
        self.unpair_btn = QPushButton()
        self.unpair_btn.clicked.connect(self.disconnect_browser)
        self.unpair_btn.setEnabled(False)
        self.pair_status = QLabel()
        bridge_row.addWidget(self.pair_btn)
        bridge_row.addWidget(self.unpair_btn)
        bridge_row.addWidget(self.pair_status, 1)
        layout.addLayout(bridge_row)
        self.raw = QPlainTextEdit()
        self.raw.setPlaceholderText(
            'POST https://target.example/api/search HTTP/1.1\n'
            'Content-Type: application/json\n\n{"filters":{"name":"sample"}}'
        )
        self.raw.setMaximumHeight(150)
        self.raw.textChanged.connect(self._invalidate_request)
        layout.addWidget(self.raw)

        row = QHBoxLayout()
        self.load = QPushButton()
        self.load.clicked.connect(self._import)
        row.addWidget(self.load)
        self.fields = QComboBox()
        row.addWidget(self.fields, 1)
        self.probe = QPushButton()
        self.probe.clicked.connect(lambda: self._start(True))
        row.addWidget(self.probe)
        layout.addLayout(row)

        options = QHBoxLayout()
        self.profile = QComboBox()
        for key, details in PROFILES.items():
            self.profile.addItem(details["name"], key)
        self.profile.setCurrentIndex(self.profile.findData("mysql"))
        self.technique = QComboBox()
        for technique in TECHNIQUES:
            self.technique.addItem(technique, technique)
        options.addWidget(self.profile)
        options.addWidget(self.technique)
        self.stop_btn = QPushButton()
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(lambda: self.worker.stop() if self.worker else None)
        options.addWidget(self.stop_btn)
        self.export_btn = QPushButton()
        self.export_btn.clicked.connect(self._export_coverage)
        options.addWidget(self.export_btn)
        layout.addLayout(options)
        self.profile.currentIndexChanged.connect(self._refresh)

        manual = QHBoxLayout()
        self.value = QLineEdit()
        manual.addWidget(self.value, 1)
        self.replay = QPushButton()
        self.replay.clicked.connect(lambda: self._start(False))
        manual.addWidget(self.replay)
        layout.addLayout(manual)

        self.coverage = QLabel()
        self.coverage.setTextFormat(Qt.PlainText)
        self.coverage.setWordWrap(True)
        layout.addWidget(self.coverage)
        self.matrix = QTableWidget(0, 4)
        self.matrix.setHorizontalHeaderLabels(["Field", "error", "boolean", "time"])
        self.matrix.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.matrix.setEditTriggers(QTableWidget.NoEditTriggers)
        self.matrix.setMaximumHeight(145)
        self.matrix.cellClicked.connect(self._select_cell)
        layout.addWidget(self.matrix)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumBlockCount(500)
        layout.addWidget(self.output)
        self.retranslate(self.state.get("lang", "en"))
        self._refresh()

    def retranslate(self, lang):
        fa = lang == "fa"
        self.help.setText(
            "درخواست GET، فرم یا JSON را وارد کن. پروفایل انتخابی، حدس سیستم نیست. بررسی SQLi چند درخواست می‌فرستد."
            if fa else "Import a GET, form or JSON request. The selected profile is a test choice, not a detected database. SQLi checks send multiple requests."
        )
        self.pair_btn.setText("کپی کد اتصال مرورگر" if fa else "Copy browser pairing code")
        self.unpair_btn.setText("قطع اتصال مرورگر" if fa else "Disconnect browser")
        self.load.setText("خواندن درخواست" if fa else "Import request")
        self.probe.setText("بررسی / تکرار SQLi" if fa else "Run / repeat SQLi check")
        self.stop_btn.setText("توقف" if fa else "Stop")
        self.export_btn.setText("خروجی پوشش" if fa else "Export coverage")
        self.replay.setText("مقایسهٔ دستی" if fa else "Compare manually")
        self.value.setPlaceholderText('مقدار جایگزین، مثلاً "sample" یا 1' if fa else 'Replacement value, e.g. "sample" or 1')
        self._refresh()

    def _invalidate_request(self):
        self.request = None
        self.outcomes.clear()
        self.fields.clear()
        self.output.clear()
        self._refresh()

    def _import(self):
        try:
            self.request = parse_http_request(self.raw.toPlainText())
            paths = request_spec(self.request).fields()
        except ValueError as exc:
            self.output.setPlainText(str(exc))
            return
        self.outcomes.clear()
        self.fields.clear()
        for path in paths:
            self.fields.addItem(request_spec(self.request).label(path), path)
        self.output.setPlainText(f"{self.request.method} {endpoint(self.request)}")
        self._refresh()

    def _refresh(self):
        busy = self.worker is not None and self.worker.isRunning()
        self.raw.setEnabled(not busy)
        self.load.setEnabled(not busy)
        self.fields.setEnabled(not busy)
        self.probe.setEnabled(self.fields.count() > 0 and not busy)
        self.replay.setEnabled(self.fields.count() > 0 and not busy)
        self.profile.setEnabled(not busy)
        self.technique.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)
        self.export_btn.setEnabled(bool(self.outcomes))
        profile = self.profile.currentData()
        completed = sum(result["status"] in {"signal", "no signal"} for key, result in self.outcomes.items()
                        if key[1] == profile)
        total = self.fields.count() * len(TECHNIQUES)
        rate = 100 * completed / total if total else 0
        label = "پوشش روش‌های SQLi برای پروفایل انتخابی" if self.state.get("lang") == "fa" else "SQLi coverage for the selected profile"
        self.coverage.setText(f"{label}  {completed}/{total} ({rate:.0f}%)")
        self.matrix.setRowCount(self.fields.count())
        for row in range(self.fields.count()):
            path = self.fields.itemData(row)
            self.matrix.setItem(row, 0, QTableWidgetItem(self.fields.itemText(row)))
            for column, technique in enumerate(TECHNIQUES, 1):
                outcome = self.outcomes.get((path, profile, technique))
                item = QTableWidgetItem(outcome["status"] if outcome else "not run")
                if outcome:
                    item.setToolTip(outcome["reason"])
                self.matrix.setItem(row, column, item)

    def _select_cell(self, row, column):
        self.fields.setCurrentIndex(row)
        if column:
            self.technique.setCurrentIndex(column - 1)

    def _start(self, sqli):
        if self.request is None or (self.worker is not None and self.worker.isRunning()):
            return
        path = self.fields.currentData()
        if path is None:
            return
        replacement = "'"
        if not sqli:
            try:
                replacement = json.loads(self.value.text())
                if isinstance(replacement, (dict, list)):
                    raise ValueError
                json.dumps(replacement, allow_nan=False)
            except (ValueError, RecursionError):
                self.output.setPlainText("Enter a valid JSON scalar, such as a quoted string or a number.")
                return
        key = (path, self.profile.currentData(), self.technique.currentData())
        previous = self.outcomes.get(key) if sqli else None
        self.worker = ReviewWorker(self.state, self.request, path, replacement, sqli,
                                   self.technique.currentData(), self.profile.currentData())
        self.worker.completed.connect(lambda result: self._show_result(result, path, sqli, previous))
        self.worker.finished.connect(self._refresh)
        self.scan_started.emit(self.worker)
        self.worker.start()
        self._refresh()

    def _show_result(self, result, path, sqli, previous=None):
        if "error" in result:
            self.output.setPlainText(result["error"])
            self._refresh()
            return
        self.inventory_discovered.emit([{
            "url": result["endpoint"], "method": result["method"],
            "parameters": [result["field"]], "source": "HTTP replay",
        }])
        if sqli:
            self.outcomes[(path, result["profile"], result["technique"])] = result
        lines = []
        for heading, item in (("Previous run", previous), ("Current run", result)):
            if not item:
                continue
            lines.extend((heading, f"{item['method']} {item['endpoint']}  {item['field']}", item["status"]))
            if sqli:
                lines.extend((item["reason"], f"Requests: {item['request_count']} | profile: {item['profile']}"))
            for info in item.get("comparisons", [item.get("comparison")]):
                if not info:
                    continue
                lines.append(f"HTTP {info['before_status']} → {info['after_status']} | "
                             f"{info['before_ms']} → {info['after_ms']} ms | "
                             f"{info['before_length']} → {info['after_length']} captured characters")
                for change in info["changes"]:
                    lines.extend((f"− {change['before']!r}", f"+ {change['after']!r}"))
        self.output.setPlainText("\n".join(lines))
        if result["status"] == "signal":
            reference = secrets.token_hex(12)
            if len(self.retest_requests) >= 100:
                del self.retest_requests[next(iter(self.retest_requests))]
            self.retest_requests[reference] = (self.raw.toPlainText(), path, result)
            finding = finding_from_result(result)
            finding["review_ref"] = reference
            self.finding_reported.emit(finding)
        self._refresh()

    def prepare_retest(self, reference):
        if self.worker and self.worker.isRunning():
            self.pair_status.setText("Wait for the active request check to finish.")
            return False
        record = self.retest_requests.get(reference)
        if not record:
            self.pair_status.setText("Original request is unavailable. Import it again in Request Review.")
            return False
        raw, path, previous = record
        request = parse_http_request(raw)
        if not in_http_scope(self.state.get("target_url", ""), request.url):
            self.pair_status.setText("Set the original target in Target before retesting.")
            return False
        self.raw.setPlainText(raw)
        self._import()
        index = next(index for index in range(self.fields.count()) if self.fields.itemData(index) == path)
        self.fields.setCurrentIndex(index)
        self.profile.setCurrentIndex(self.profile.findData(previous["profile"]))
        self.technique.setCurrentIndex(self.technique.findData(previous["technique"]))
        self.outcomes[(path, previous["profile"], previous["technique"])] = previous
        self._start(True)
        return True

    def _export_coverage(self):
        if not self.request:
            return
        filename, _ = QFileDialog.getSaveFileName(self, "Save SQLi coverage", "sqli_coverage.json", "JSON (*.json)")
        if not filename:
            return
        spec = request_spec(self.request)
        rows = []
        for path in spec.fields():
            for profile in PROFILES:
                for technique in TECHNIQUES:
                    result = self.outcomes.get((path, profile, technique))
                    row = {"field": spec.label(path), "location": spec.location,
                           "profile": profile, "technique": technique, "status": "not run"}
                    if result:
                        row.update({key: result[key] for key in
                                    ("status", "reason", "confidence", "database_hint", "request_count")})
                    rows.append(row)
        from pathlib import Path
        try:
            Path(filename).write_text(json.dumps({
                "endpoint": spec.endpoint, "method": spec.method, "checks": rows,
            }, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            self.output.setPlainText("Could not save the coverage report.")

    def _pair_browser(self):
        target = self.state.get("target_url", "")
        if not is_valid_url(target):
            self.pair_status.setText("Set the target in Target before pairing.")
            return
        if self.bridge and self.bridge.server.target != target:
            self.disconnect_browser()
        if not self.bridge:
            try:
                self.bridge = BrowserBridge(target)
            except OSError:
                self.pair_status.setText("Could not start the local receiver.")
                return
            self.bridge_timer.start()
        QApplication.clipboard().setText(self.bridge.pairing_code)
        self.pair_status.setText("Code copied. Paste it into the DevTools extension.")
        self.unpair_btn.setEnabled(True)

    def disconnect_browser(self):
        self.bridge_timer.stop()
        if self.bridge:
            code = self.bridge.pairing_code
            self.bridge.close()
            self.bridge = None
            clipboard = QApplication.clipboard()
            if clipboard.text() == code:
                clipboard.clear()
        self.unpair_btn.setEnabled(False)
        self.pair_status.clear()

    def _receive_browser_request(self):
        if not self.bridge:
            return
        if self.bridge.server.target != self.state.get("target_url", ""):
            self.disconnect_browser()
            self.pair_status.setText("Target changed. Pair again to import requests.")
            return
        if self.worker and self.worker.isRunning():
            return
        try:
            raw = self.bridge.inbox.get_nowait()
        except Empty:
            return
        request = parse_http_request(raw)
        if not in_http_scope(self.state.get("target_url", ""), request.url):
            return
        self.raw.setPlainText(raw)
        self._import()
        self.pair_status.setText("Browser request imported. Choose a field to continue.")
        self.browser_request_received.emit()
