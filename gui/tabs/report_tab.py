# -*- coding: utf-8 -*-
"""
report_tab.py
===============
تب «گزارش»: نمایش خلاصه‌ی تمام یافته‌های جمع‌آوری‌شده از سایر تب‌ها
(اسکنر، SQLi، Recon)، امتیاز ریسک کلی (Risk Score)، مدیریت وضعیت هر
یافته (باز/تایید‌شده/مثبت‌کاذب/رفع‌شده)، ذخیره در تاریخچه، و خروجی
HTML/PDF/JSON.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QLabel, QFileDialog, QMessageBox,
    QComboBox, QFrame
)
from PyQt5.QtGui import QColor
from datetime import datetime, timezone
from urllib.parse import urlsplit
from PyQt5.QtCore import Qt, pyqtSignal
from gui.widgets.progress_thread import ScanWorkerThread
from core.utils import in_http_scope, is_valid_url, reset_session_pool, url_origin

from gui.widgets.custom_logger import LogLevel
from core.i18n import tr


STATUS_KEYS = ["status_open", "status_confirmed", "status_false_positive", "status_fixed"]


class FindingRecheckWorker(ScanWorkerThread):
    result_ready = pyqtSignal(dict)

    def __init__(self, state, finding):
        super().__init__()
        self.state = dict(state)
        self.state["target_url"] = finding["recheck"]["url"]
        self.state["_cancelled"] = lambda: self.is_stopped
        self.finding = finding

    def run(self):
        from core.header_checker import check_security_headers
        from core.misc_checks import (check_cors_misconfig, check_csp_quality,
                                      check_insecure_cookies, check_mixed_content)
        checks = {
            "headers": check_security_headers, "cookies": check_insecure_cookies,
            "cors": check_cors_misconfig, "mixed": check_mixed_content, "csp_quality": check_csp_quality,
        }
        try:
            results = checks[self.finding["recheck"]["key"]](self.state)
            if not self.is_stopped:
                match = next((item for item in results if item.get("title") == self.finding.get("title")
                              and item.get("vuln_type") == self.finding.get("vuln_type")), None)
                self.result_ready.emit({"before": self.finding, "after": match})
            self.finished_signal.emit(not self.is_stopped)
        except Exception as exc:
            self.log_signal.emit(str(exc), "ERROR")
            self.finished_signal.emit(False)
        finally:
            reset_session_pool(self.state)


class ReportTab(QWidget):
    """تب مرکزی گزارش‌گیری."""

    retest_requested = pyqtSignal(dict)
    review_retest_requested = pyqtSignal(str)
    scan_started = pyqtSignal(object)

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self.findings = []  # هر finding یک کلید اضافه‌ی "status" هم دارد
        self.worker = None
        self.inventory = {}
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))
        self._refresh_finding_actions()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        # --- نوار امتیاز ریسک ---
        risk_row = QHBoxLayout()
        self.risk_badge = QFrame()
        self.risk_badge.setFixedSize(70, 70)
        self.risk_badge.setStyleSheet("background:#21262d; border-radius:35px; border:2px solid #30363d;")
        badge_layout = QVBoxLayout(self.risk_badge)
        badge_layout.setContentsMargins(0, 0, 0, 0)
        self.risk_grade_label = QLabel("-")
        self.risk_grade_label.setStyleSheet("font-size:24px; font-weight:bold; color:#8b949e;")
        self.risk_grade_label.setAlignment(Qt.AlignCenter)
        badge_layout.addWidget(self.risk_grade_label)

        risk_info_col = QVBoxLayout()
        self.risk_score_label = QLabel()
        self.risk_score_label.setStyleSheet("font-weight:bold; font-size:14px;")
        self.summary_label = QLabel()
        self.summary_label.setStyleSheet("padding:2px;")
        risk_info_col.addWidget(self.risk_score_label)
        risk_info_col.addWidget(self.summary_label)

        risk_row.addWidget(self.risk_badge)
        risk_row.addLayout(risk_info_col)
        risk_row.addStretch()
        layout.addLayout(risk_row)

        self.table = QTableWidget(0, 8)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table)

        btn_row = QHBoxLayout()
        self.export_html_btn = QPushButton()
        self.export_pdf_btn = QPushButton()
        self.export_json_btn = QPushButton()
        self.save_history_btn = QPushButton()
        self.clear_btn = QPushButton()
        self.overview_btn = QPushButton()
        self.overview_btn.clicked.connect(self._show_overview)
        btn_row.addWidget(self.overview_btn)
        self.evidence_btn = QPushButton()
        self.retest_btn = QPushButton()
        self.evidence_btn.clicked.connect(self._show_evidence)
        self.retest_btn.clicked.connect(self._retest)
        self.table.currentCellChanged.connect(self._refresh_finding_actions)
        btn_row.addWidget(self.evidence_btn)
        btn_row.addWidget(self.retest_btn)

        self.export_html_btn.clicked.connect(lambda: self.export_report("html"))
        self.export_pdf_btn.clicked.connect(lambda: self.export_report("pdf"))
        self.export_json_btn.clicked.connect(lambda: self.export_report("json"))
        self.save_history_btn.clicked.connect(self.save_to_history)
        self.clear_btn.clicked.connect(self.clear_findings)

        btn_row.addWidget(self.export_html_btn)
        btn_row.addWidget(self.export_pdf_btn)
        btn_row.addWidget(self.export_json_btn)
        btn_row.addWidget(self.save_history_btn)
        btn_row.addStretch()
        btn_row.addWidget(self.clear_btn)
        layout.addLayout(btn_row)

    def retranslate(self, lang: str) -> None:
        self.header.setText(tr("report_header", lang))
        self.risk_score_label.setText(f"{tr('report_risk_score_label', lang)} -")
        self.summary_label.setText(f"{tr('report_summary_prefix', lang)} {len(self.findings)}")
        self.table.setHorizontalHeaderLabels([
            tr("col_finding", lang), tr("col_severity", lang), tr("col_type", lang),
            "OWASP", "CWE", tr("col_description", lang), tr("col_status", lang), "اطمینان" if lang == "fa" else "Confidence",
        ])
        self.export_html_btn.setText(tr("report_export_html_btn", lang))
        self.export_pdf_btn.setText(tr("report_export_pdf_btn", lang))
        self.export_json_btn.setText(tr("report_export_json_btn", lang))
        self.save_history_btn.setText(tr("report_save_history_btn", lang))
        self.overview_btn.setText("نمای کلی هدف" if lang == "fa" else "Target overview")
        self.evidence_btn.setText("شاهد یافته" if lang == "fa" else "Finding evidence")
        self.retest_btn.setText("آزمون مجدد" if lang == "fa" else "Retest")
        self.clear_btn.setText(tr("report_clear_btn", lang))

        # بازترجمه‌ی متن کومبوباکس‌های وضعیت در هر ردیف موجود
        for row in range(self.table.rowCount()):
            combo = self.table.cellWidget(row, 6)
            if isinstance(combo, QComboBox):
                current_data = combo.currentData()
                combo.blockSignals(True)
                combo.clear()
                for status_key in STATUS_KEYS:
                    combo.addItem(tr(status_key, lang), userData=status_key)
                idx = combo.findData(current_data)
                combo.setCurrentIndex(idx if idx >= 0 else 0)
                combo.blockSignals(False)

        self._refresh_risk_badge()

    def _refresh_risk_badge(self) -> None:
        """بروزرسانی نشان دایره‌ای امتیاز ریسک بر اساس یافته‌های فعلی."""
        lang = self.shared_state.get("lang", "en")
        from core.risk_score import compute_risk_score
        result = compute_risk_score(self.findings)

        self.risk_grade_label.setText(result["grade"])
        self.risk_grade_label.setStyleSheet(
            f"font-size:24px; font-weight:bold; color:{result['color']};"
        )
        self.risk_badge.setStyleSheet(
            f"background:#21262d; border-radius:35px; border:2px solid {result['color']};"
        )
        self.risk_score_label.setText(f"{tr('report_risk_score_label', lang)} {result['score']}/100")

    def _make_status_combo(self, lang: str, current_status: str = "status_open") -> QComboBox:
        combo = QComboBox()
        for status_key in STATUS_KEYS:
            combo.addItem(tr(status_key, lang), userData=status_key)
        idx = combo.findData(current_status)
        combo.setCurrentIndex(idx if idx >= 0 else 0)
        return combo

    def add_finding(self, finding: dict) -> None:
        """افزودن یک یافته‌ی جدید به جدول گزارش مرکزی."""
        lang = self.shared_state.get("lang", "en")
        finding = dict(finding)
        finding.setdefault("status", "status_open")
        finding.setdefault("confidence", "unrated")
        self.findings.append(finding)

        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(finding.get("title", "")))
        self.table.setItem(row, 1, QTableWidgetItem(finding.get("severity", "")))
        self.table.setItem(row, 2, QTableWidgetItem(finding.get("category", "")))
        self.table.setItem(row, 3, QTableWidgetItem(finding.get("owasp", "-")))
        self.table.setItem(row, 4, QTableWidgetItem(finding.get("cwe", "-")))
        self.table.setItem(row, 5, QTableWidgetItem(finding.get("description", "")))

        combo = self._make_status_combo(lang, finding["status"])
        combo.currentIndexChanged.connect(lambda _, r=row: self._on_status_changed(r))
        self.table.setCellWidget(row, 6, combo)
        self.table.setItem(row, 7, QTableWidgetItem(finding["confidence"]))

        self.summary_label.setText(f"{tr('report_summary_prefix', lang)} {len(self.findings)}")
        self._refresh_risk_badge()

    def _on_status_changed(self, row: int) -> None:
        combo = self.table.cellWidget(row, 6)
        if isinstance(combo, QComboBox) and 0 <= row < len(self.findings):
            self.findings[row]["status"] = combo.currentData()

    def clear_findings(self) -> None:
        """پاک کردن تمام یافته‌های جمع‌آوری‌شده."""
        lang = self.shared_state.get("lang", "en")
        self.findings.clear()
        self.table.setRowCount(0)
        self.summary_label.setText(f"{tr('report_summary_prefix', lang)} 0")
        self._refresh_risk_badge()
        self.log_panel.log(tr("report_log_cleared", lang), LogLevel.INFO)

    def save_to_history(self) -> None:
        """ذخیره‌ی یافته‌های فعلی (شامل وضعیت هرکدام) در تاریخچه‌ی اسکن‌ها."""
        lang = self.shared_state.get("lang", "en")
        if not self.findings:
            self.log_panel.log(tr("report_save_history_empty", lang), LogLevel.WARNING)
            return

        from core.scan_history import save_scan
        target_url = self.shared_state.get("target_url", "")
        try:
            filepath = save_scan(target_url, self.findings)
        except OSError as exc:
            self.log_panel.log(f"Error saving scan history: {exc}", LogLevel.ERROR)
            return
        self.log_panel.log(f"{tr('report_save_history_log', lang)} ({filepath})", LogLevel.SUCCESS)

    def export_report(self, fmt: str) -> None:
        """خروجی گرفتن از یافته‌ها در قالب مشخص‌شده: 'html', 'pdf', یا 'json'."""
        lang = self.shared_state.get("lang", "en")

        if not self.findings:
            QMessageBox.information(
                self, tr("report_empty_title", lang), tr("report_empty_text", lang)
            )
            return

        from core.report_generator import (
            generate_html_report, generate_json_report, generate_pdf_report
        )

        target_url = self.shared_state.get("target_url", "")
        ext_map = {"html": "html", "pdf": "pdf", "json": "json"}
        default_name = f"security_report.{ext_map[fmt]}"

        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Report" if lang == "en" else "ذخیره گزارش",
            default_name, f"{fmt.upper()} Files (*.{ext_map[fmt]})"
        )
        if not file_path:
            return

        try:
            if fmt == "html":
                content = generate_html_report(self.findings, target_url)
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(content)
            elif fmt == "json":
                content = generate_json_report(self.findings, target_url)
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(content)
            elif fmt == "pdf":
                generate_pdf_report(self.findings, target_url, file_path)

            self.log_panel.log(
                f"{fmt.upper()} report saved to '{file_path}'.", LogLevel.SUCCESS
            )
        except ImportError:
            self.log_panel.log(
                "reportlab is not installed. Run 'pip install reportlab' for PDF export.",
                LogLevel.ERROR,
            )
        except OSError as exc:
            self.log_panel.log(f"Error saving report: {exc}", LogLevel.ERROR)


    def select_finding(self, finding: dict) -> None:
        for row in range(len(self.findings) - 1, -1, -1):
            item = self.findings[row]
            if all(item.get(key) == finding.get(key) for key in ("title", "evidence", "source_url")):
                self.table.setCurrentCell(row, 0)
                self.table.scrollToItem(self.table.item(row, 0))
                break

    def _selected_finding(self):
        row = self.table.currentRow()
        return self.findings[row] if 0 <= row < len(self.findings) else None

    def _refresh_finding_actions(self, *_):
        finding = self._selected_finding()
        busy = self.worker is not None and self.worker.isRunning()
        self.evidence_btn.setEnabled(bool(finding))
        self.retest_btn.setEnabled(bool(finding and (finding.get("retest") or finding.get("recheck") or finding.get("review_ref"))) and not busy)

    def _show_plain(self, title, content):
        dialog = QMessageBox(self)
        dialog.setWindowTitle(title)
        dialog.setTextFormat(Qt.PlainText)
        dialog.setText(content)
        dialog.exec_()

    def _show_evidence(self):
        finding = self._selected_finding()
        if finding:
            evidence = finding.get("evidence", "")[:4000]
            comparison = finding.get("comparison")
            if comparison:
                evidence += (f"\n\nHTTP {comparison['before_status']} → {comparison['after_status']}"
                             f" | {comparison['before_ms']} → {comparison['after_ms']} ms"
                             f" | {comparison['before_length']} → {comparison['after_length']} chars")
            self._show_plain(finding.get("title", "Evidence"), evidence)

    def _retest(self):
        finding = self._selected_finding()
        if not finding or (self.worker is not None and self.worker.isRunning()):
            return
        if finding.get("retest"):
            self.retest_requested.emit(finding)
            return
        if finding.get("review_ref"):
            self.review_retest_requested.emit(finding["review_ref"])
            return
        details = finding.get("recheck")
        if not details:
            return
        if not in_http_scope(self.shared_state.get("target_url", ""), details["url"]):
            self.log_panel.log("Set the original target in Target before running this check.", LogLevel.ERROR)
            return
        self.worker = FindingRecheckWorker(self.shared_state, finding)
        self.worker.result_ready.connect(self._show_recheck)
        self.worker.log_signal.connect(self._log_recheck)
        self.worker.finished.connect(self._refresh_finding_actions)
        self.scan_started.emit(self.worker)
        self.worker.start()
        self._refresh_finding_actions()

    def _log_recheck(self, message, level):
        self.log_panel.log(message, LogLevel[level])

    def _show_recheck(self, result):
        before, after = result["before"], result["after"]
        verdict = "Signal reproduced" if after else "Signal not reproduced in this run"
        current = after.get("evidence", "") if after else "No matching evidence"
        self._show_plain(before.get("title", "Retest"),
                         f"{verdict}\n\nBefore\n{before.get('evidence', '')[:1500]}"
                         f"\n\nAfter\n{current[:1500]}")


    def add_inventory(self, entries):
        observed = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        for entry in entries:
            url = entry["url"]
            if not is_valid_url(url):
                continue
            parts = urlsplit(url)
            address = parts._replace(query="", fragment="").geturl()
            key = (entry["method"], address)
            if key not in self.inventory and len(self.inventory) >= 1000:
                continue
            node = self.inventory.setdefault(key, {"fields": set(), "sources": set()})
            node["fields"].update(entry.get("parameters", ()))
            node["sources"].add(entry.get("source", "Crawl form" if entry.get("form") else "Crawl link"))
            node["observed"] = observed

    def _overview_text(self) -> str:
        fa = self.shared_state.get("lang") == "fa"
        target = self.shared_state.get("target_url", "")
        if not is_valid_url(target):
            return "ابتدا هدف را در تب Target ثبت کن." if fa else "Set a target in the Target tab."
        origin = url_origin(target)
        items = [finding for finding in self.findings
                 if is_valid_url(finding.get("source_url", "")) and url_origin(finding["source_url"]) == origin]
        ports = sorted({(item["port"], item.get("protocol", "tcp"), item.get("service", "?"))
                        for item in items if item.get("vuln_type") == "OPEN_PORT" and "port" in item})
        hints = sorted({item["os_hint"] for item in items if item.get("os_hint")})
        high = [item for item in items if item.get("severity") == "High"
                and item.get("vuln_type") != "OPEN_PORT"]
        confidence = {"high": 3, "medium": 2, "low": 1, "unrated": 0}
        high.sort(key=lambda item: confidence.get(item.get("confidence"), 0), reverse=True)
        lines = [
            target, "",
            ("سرنخ سیستم‌عامل از سرویس" if fa else "Service-reported OS hint")
            + " — " + (", ".join(hints) or ("نامشخص" if fa else "Unknown")),
            "",
            "پورت‌های مشاهده‌شده" if fa else "Observed open ports",
        ]
        lines.extend(f"• {port}/{protocol} — {service}" for port, protocol, service in ports[:25])
        if len(ports) > 25:
            lines.append(f"… +{len(ports) - 25}")
        if not ports:
            lines.append("پورت بازی در نتایج ثبت نشده است. برای بررسی از Recon استفاده کن."
                         if fa else "No open ports recorded. Run a port check in Recon.")
        lines.extend(("", "یافته‌های High برای بازآزمایی" if fa else "High findings to verify"))
        lines.extend(f"• {item.get('title', '')} [{item.get('confidence', 'unrated')}]"
                     for item in high[:8])
        if len(high) > 8:
            lines.append(f"… +{len(high) - 8}")
        if not high:
            lines.append("یافتهٔ High برای این هدف ثبت نشده است."
                         if fa else "No High findings recorded for this target.")
        lines.extend(("", "ورودی‌های مشاهده‌شده" if fa else "Observed request inputs"))
        nodes = [(key, node) for key, node in self.inventory.items() if url_origin(key[1]) == origin]
        for (method, address), node in nodes[:15]:
            fields = ", ".join(sorted(node["fields"])[:6])
            sources = ", ".join(sorted(node["sources"]))
            lines.append(f"• {method} {address} [{sources}] {node['observed']}" + (f" | {fields}" if fields else ""))
        if len(nodes) > 15:
            lines.append(f"… +{len(nodes) - 15}")
        if not nodes:
            lines.append("برای جمع‌آوری ورودی‌ها از Crawl یا بررسی درخواست استفاده کن."
                         if fa else "Use Crawl or Request Review to collect inputs.")
        return "\n".join(lines)

    def _show_overview(self):
        title = "نمای کلی هدف" if self.shared_state.get("lang") == "fa" else "Target overview"
        self._show_plain(title, self._overview_text())
