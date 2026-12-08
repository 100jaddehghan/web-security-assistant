"""Exercise the normal desktop entry points against the generated SQLite lab."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtWidgets import QApplication

from gui.main_window import MainWindow
from sql_lab import SqlLabHandler
from test_regressions import local_site


class SqlWorkbenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = MainWindow()

    def tearDown(self):
        for tab in (self.window.sqli_tab, self.window.request_tab):
            if tab.worker is not None and tab.worker.isRunning():
                tab.worker.stop()
                tab.worker.wait(10000)
        self.window.close()

    def finish(self, tab):
        self.assertTrue(tab.worker.wait(10000))
        self.app.processEvents()

    def test_json_workbench_matrix_repeat_and_private_coverage_export(self):
        with local_site(SqlLabHandler) as base:
            self.window.shared_state["target_url"] = base
            tab = self.window.request_tab
            raw = (f"POST {base}/vulnerable?private=hidden HTTP/1.1\n"
                   "Content-Type: application/json\nAuthorization: Bearer secret\n\n"
                   '{"filters":{"id":"1"},"token":"secret-body-value"}')
            tab.raw.setPlainText(raw)
            tab.load.click()
            self.assertEqual(tab.fields.count(), 2)
            tab.profile.setCurrentIndex(tab.profile.findData("generic"))
            tab.probe.click()
            self.finish(tab)
            self.assertEqual(tab.matrix.item(0, 1).text(), "signal")
            self.assertIn("1/6 (17%)", tab.coverage.text())
            self.assertEqual(len(self.window.report_tab.findings), 1)
            self.window.report_tab.table.setCurrentCell(0, 0)
            self.window.report_tab.retest_btn.click()
            self.finish(tab)
            self.assertIn("Previous run", tab.output.toPlainText())
            self.assertIn("Current run", tab.output.toPlainText())

            tab._select_cell(0, 2)
            tab.probe.click()
            self.finish(tab)
            self.assertEqual(tab.matrix.item(0, 2).text(), "signal")
            tab._select_cell(0, 3)
            tab.probe.click()
            self.finish(tab)
            self.assertEqual(tab.matrix.item(0, 3).text(), "skipped")
            self.assertIn("2/6 (33%)", tab.coverage.text())

            with tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "coverage.json"
                with patch("gui.tabs.request_review_tab.QFileDialog.getSaveFileName",
                           return_value=(str(output), "")):
                    tab.export_btn.click()
                text = output.read_text(encoding="utf-8")
                self.assertNotIn("hidden", text)
                self.assertNotIn("secret-body-value", text)
                self.assertNotIn("Bearer", text)
                saved = json.loads(text)
                self.assertEqual(len(saved["checks"]), 24)
                self.assertEqual(saved["endpoint"], base + "/vulnerable")

            tab.profile.setCurrentIndex(tab.profile.findData("postgresql"))
            self.assertIn("0/6 (0%)", tab.coverage.text())

    def test_query_workbench_profile_and_report_retest_preserve_occurrence(self):
        with local_site(SqlLabHandler) as base:
            self.window.shared_state["target_url"] = base + "/vulnerable?id=1"
            tab = self.window.sqli_tab
            tab.profile_combo.setCurrentIndex(tab.profile_combo.findData("generic"))
            tab.start_btn.click()
            self.finish(tab)
            self.assertIn("2/3 (67%)", tab.coverage_label.text())
            report = self.window.report_tab
            index = next(index for index, item in enumerate(report.findings)
                         if item["retest"]["technique"] == "error")
            finding = report.findings[index]
            self.assertEqual(finding["retest"]["profile"], "generic")
            self.assertEqual(finding["retest"]["path"], [0])
            report.table.setCurrentCell(index, 0)
            report.retest_btn.click()
            self.finish(tab)
            self.assertIn("Signal reproduced", tab.comparison_view.toPlainText())
            self.assertEqual(tab.selection["profile"], "generic")

    def test_form_import_and_blocked_request_do_not_inflate_coverage(self):
        with local_site(SqlLabHandler) as base:
            self.window.shared_state["target_url"] = base
            tab = self.window.request_tab
            tab.raw.setPlainText(f"POST {base}/blocked HTTP/1.1\n"
                                 "Content-Type: application/x-www-form-urlencoded\n\nid=1")
            tab.load.click()
            tab.probe.click()
            self.finish(tab)
            self.assertEqual(tab.matrix.item(0, 1).text(), "incomplete")
            self.assertIn("0/3 (0%)", tab.coverage.text())
            self.assertEqual(len(self.window.report_tab.findings), 0)
            self.assertLess(self.window.progress_bar.value(), 100)
