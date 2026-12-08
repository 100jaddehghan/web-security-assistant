# -*- coding: utf-8 -*-
"""
history_tab.py
================
تب «تاریخچه»: فهرست اسکن‌های قبلی ذخیره‌شده (از تب گزارش)، امکان
مشاهده‌ی جزئیات هرکدام، حذف، و مقایسه‌ی دو اسکن برای دیدن این‌که چه
یافته‌هایی جدید هستند، کدام رفع شده‌اند، و کدام همچنان باقی مانده‌اند.
"""

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QLabel, QGroupBox, QMessageBox,
    QAbstractItemView
)
from PyQt5.QtGui import QColor
from PyQt5.QtCore import Qt

from core.i18n import tr


class HistoryTab(QWidget):
    """تب مرور و مقایسه‌ی تاریخچه‌ی اسکن‌ها."""

    def __init__(self, shared_state: dict, log_panel):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        self._scans = []
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))
        self.refresh_list()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        self.hint_label = QLabel()
        self.hint_label.setStyleSheet("color:#888888; font-size:11px;")
        self.hint_label.setWordWrap(True)
        layout.addWidget(self.hint_label)

        self.scans_table = QTableWidget(0, 3)
        self.scans_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.scans_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.scans_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.scans_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        layout.addWidget(self.scans_table)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton()
        self.compare_btn = QPushButton()
        self.delete_btn = QPushButton()
        self.refresh_btn.clicked.connect(self.refresh_list)
        self.compare_btn.clicked.connect(self.compare_selected)
        self.delete_btn.clicked.connect(self.delete_selected)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addWidget(self.compare_btn)
        btn_row.addWidget(self.delete_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        # --- نتیجه‌ی مقایسه ---
        self.compare_group = QGroupBox()
        compare_layout = QVBoxLayout()
        self.compare_summary = QLabel()
        self.compare_summary.setWordWrap(True)
        compare_layout.addWidget(self.compare_summary)

        self.compare_table = QTableWidget(0, 3)
        self.compare_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.compare_table.setEditTriggers(QTableWidget.NoEditTriggers)
        compare_layout.addWidget(self.compare_table)

        self.compare_group.setLayout(compare_layout)
        self.compare_group.setVisible(False)
        layout.addWidget(self.compare_group)

    def retranslate(self, lang: str) -> None:
        self.header.setText(tr("history_header", lang))
        self.hint_label.setText(tr("history_hint", lang))
        self.scans_table.setHorizontalHeaderLabels([
            tr("history_col_target", lang), tr("history_col_time", lang), tr("history_col_count", lang),
        ])
        self.refresh_btn.setText(tr("history_refresh_btn", lang))
        self.compare_btn.setText(tr("history_compare_btn", lang))
        self.delete_btn.setText(tr("history_delete_btn", lang))
        self.compare_group.setTitle(tr("history_compare_group", lang))
        self.compare_table.setHorizontalHeaderLabels([
            tr("history_compare_status", lang), tr("col_finding", lang), tr("col_severity", lang),
        ])

    def refresh_list(self) -> None:
        """بارگذاری مجدد فهرست اسکن‌های ذخیره‌شده از دیسک."""
        from core.scan_history import list_scans
        self._scans = list_scans()

        self.scans_table.setRowCount(0)
        for scan in self._scans:
            row = self.scans_table.rowCount()
            self.scans_table.insertRow(row)
            self.scans_table.setItem(row, 0, QTableWidgetItem(scan["target_url"]))
            self.scans_table.setItem(row, 1, QTableWidgetItem(scan["timestamp"][:19].replace("T", " ")))
            self.scans_table.setItem(row, 2, QTableWidgetItem(str(scan["findings_count"])))
            # ذخیره‌ی filepath در UserRole برای دسترسی بعدی
            self.scans_table.item(row, 0).setData(Qt.UserRole, scan["filepath"])

    def _selected_filepaths(self):
        rows = sorted({idx.row() for idx in self.scans_table.selectedIndexes()})
        return [self.scans_table.item(r, 0).data(Qt.UserRole) for r in rows]

    def compare_selected(self) -> None:
        lang = self.shared_state.get("lang", "en")
        filepaths = self._selected_filepaths()

        if len(filepaths) != 2:
            QMessageBox.information(self, tr("history_compare_group", lang), tr("history_select_two", lang))
            return

        from core.scan_history import load_scan, compare_scans

        # فایل با timestamp قدیمی‌تر = old، جدیدتر = new (نام فایل با timestamp شروع می‌شود)
        filepaths.sort()
        try:
            old_data = load_scan(filepaths[0])
            new_data = load_scan(filepaths[1])
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("history_compare_group", lang), str(exc))
            return

        if old_data.get("target_url") != new_data.get("target_url"):
            QMessageBox.warning(self, tr("history_compare_group", lang),
                                "Select two scans of the same target. | دو اسکن از یک هدف انتخاب کنید.")
            return

        diff = compare_scans(old_data.get("findings", []), new_data.get("findings", []))

        self.compare_summary.setText(
            f"{tr('history_compare_new', lang)}: {len(diff['new_findings'])}   |   "
            f"{tr('history_compare_fixed', lang)}: {len(diff['fixed_findings'])}   |   "
            f"{tr('history_compare_persisting', lang)}: {len(diff['persisting_findings'])}"
        )

        self.compare_table.setRowCount(0)
        status_labels = {
            "new": (tr("history_compare_new", lang), "#FF5252"),
            "fixed": (tr("history_compare_fixed", lang), "#00E676"),
            "persisting": (tr("history_compare_persisting", lang), "#FFD54F"),
        }

        for status_key, findings_list in (
            ("new", diff["new_findings"]),
            ("fixed", diff["fixed_findings"]),
            ("persisting", diff["persisting_findings"]),
        ):
            label, color = status_labels[status_key]
            for finding in findings_list:
                row = self.compare_table.rowCount()
                self.compare_table.insertRow(row)
                status_item = QTableWidgetItem(label)
                status_item.setForeground(QColor(color))
                self.compare_table.setItem(row, 0, status_item)
                self.compare_table.setItem(row, 1, QTableWidgetItem(finding.get("title", "")))
                self.compare_table.setItem(row, 2, QTableWidgetItem(finding.get("severity", "")))

        self.compare_group.setVisible(True)

    def delete_selected(self) -> None:
        filepaths = self._selected_filepaths()
        if not filepaths:
            return

        from core.scan_history import delete_scan
        for fp in filepaths:
            delete_scan(fp)

        self.refresh_list()
