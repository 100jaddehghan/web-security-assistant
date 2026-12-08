# -*- coding: utf-8 -*-
"""
settings_tab.py
=================
تب «تنظیمات»: تعیین تاخیر بین درخواست‌ها، تعداد تردها، تایم‌اوت،
ذخیره/بارگذاری کل تنظیمات در/از یک فایل JSON، و **انتخاب زبان رابط
کاربری (انگلیسی/فارسی)**.

تغییر زبان از این تب، بلافاصله و در همان لحظه (بدون نیاز به ری‌استارت)
روی کل برنامه اعمال می‌شود؛ چون MainWindow متد retranslate_ui() را در
اختیار دارد که همه‌ی تب‌ها را بازترجمه می‌کند.
"""

import json

from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QFormLayout, QDoubleSpinBox, QSpinBox,
    QPushButton, QHBoxLayout, QGroupBox, QFileDialog, QMessageBox, QLabel,
    QComboBox, QCheckBox
)

from gui.widgets.custom_logger import LogLevel
from core.i18n import tr


class SettingsTab(QWidget):
    """تب تنظیمات پیشرفته‌ی اسکن + انتخاب زبان."""

    def __init__(self, shared_state: dict, log_panel, main_window=None):
        super().__init__()
        self.shared_state = shared_state
        self.log_panel = log_panel
        # ارجاع به پنجره‌ی اصلی برای اطلاع‌رسانی تغییر زبان به کل برنامه.
        # اختیاری است تا این تب به‌تنهایی هم قابل تست/استفاده باشد.
        self.main_window = main_window
        self._build_ui()
        self.retranslate(self.shared_state.get("lang", "en"))

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        self.header = QLabel()
        self.header.setStyleSheet("font-size:17px; font-weight:bold; color:#00E676; padding:4px;")
        layout.addWidget(self.header)

        # --- گروه زبان (مهم‌ترین بخش این تب طبق درخواست کاربر) ---
        self.lang_group = QGroupBox()
        lang_form = QFormLayout()

        self.lang_combo = QComboBox()
        self.lang_combo.addItem("English", userData="en")
        self.lang_combo.addItem("فارسی", userData="fa")
        current_lang = self.shared_state.get("lang", "en")
        self.lang_combo.setCurrentIndex(0 if current_lang == "en" else 1)
        self.lang_combo.currentIndexChanged.connect(self._on_language_changed)

        self.lang_row_label = QLabel()
        lang_form.addRow(self.lang_row_label, self.lang_combo)

        self.lang_group.setLayout(lang_form)
        layout.addWidget(self.lang_group)

        # --- گروه اجرای اسکن ---
        self.exec_group = QGroupBox()
        form = QFormLayout()

        self.delay_input = QDoubleSpinBox()
        self.delay_input.setRange(0.0, 60.0)
        self.delay_input.setSingleStep(0.5)
        self.delay_input.setSuffix(" sec")
        self.delay_input.setValue(self.shared_state.get("delay", 0.0))
        self.delay_row_label = QLabel()
        form.addRow(self.delay_row_label, self.delay_input)

        self.threads_input = QSpinBox()
        self.threads_input.setRange(1, 50)
        self.threads_input.setValue(self.shared_state.get("threads", 5))
        self.threads_row_label = QLabel()
        form.addRow(self.threads_row_label, self.threads_input)

        self.timeout_input = QSpinBox()
        self.timeout_input.setRange(1, 120)
        self.timeout_input.setSuffix(" sec")
        self.timeout_input.setValue(self.shared_state.get("timeout", 10))
        self.timeout_row_label = QLabel()
        form.addRow(self.timeout_row_label, self.timeout_input)

        self.exec_group.setLayout(form)
        layout.addWidget(self.exec_group)

        # --- گروه CVE Lookup ---
        self.cve_group = QGroupBox()
        cve_layout = QVBoxLayout()
        self.cve_checkbox = QCheckBox()
        self.cve_checkbox.setChecked(self.shared_state.get("cve_lookup", False))
        self.cve_checkbox.toggled.connect(self._on_cve_toggled)
        self.cve_hint_label = QLabel()
        self.cve_hint_label.setStyleSheet("color:#888888; font-size:11px;")
        self.cve_hint_label.setWordWrap(True)
        cve_layout.addWidget(self.cve_checkbox)
        cve_layout.addWidget(self.cve_hint_label)
        self.cve_group.setLayout(cve_layout)
        layout.addWidget(self.cve_group)

        btn_row = QHBoxLayout()
        self.apply_btn = QPushButton()
        self.apply_btn.setObjectName("primaryButton")
        self.save_btn = QPushButton()
        self.load_btn = QPushButton()

        self.apply_btn.clicked.connect(self.apply_settings)
        self.save_btn.clicked.connect(self.save_settings_to_file)
        self.load_btn.clicked.connect(self.load_settings_from_file)

        btn_row.addWidget(self.apply_btn)
        btn_row.addWidget(self.save_btn)
        btn_row.addWidget(self.load_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        layout.addStretch()

    def retranslate(self, lang: str) -> None:
        self.header.setText(tr("settings_header", lang))
        self.lang_group.setTitle(tr("settings_group_lang", lang))
        self.lang_row_label.setText(tr("settings_lang_label", lang))
        self.exec_group.setTitle(tr("settings_group_exec", lang))
        self.delay_row_label.setText(tr("settings_delay_label", lang))
        self.threads_row_label.setText(tr("settings_threads_label", lang))
        self.timeout_row_label.setText(tr("settings_timeout_label", lang))
        self.apply_btn.setText(tr("settings_apply_btn", lang))
        self.save_btn.setText(tr("settings_save_btn", lang))
        self.load_btn.setText(tr("settings_load_btn", lang))
        self.cve_group.setTitle(tr("settings_cve_group", lang))
        self.cve_checkbox.setText(tr("settings_cve_checkbox", lang))
        self.cve_hint_label.setText(tr("settings_cve_hint", lang))

    def _on_cve_toggled(self, checked: bool) -> None:
        self.shared_state["cve_lookup"] = checked

    def _on_language_changed(self) -> None:
        """رویداد تغییر زبان از کومبوباکس: بلافاصله کل برنامه را بازترجمه می‌کند."""
        new_lang = self.lang_combo.currentData()
        old_lang = self.shared_state.get("lang", "en")
        if new_lang == old_lang:
            return

        self.shared_state["lang"] = new_lang

        if self.main_window is not None:
            self.main_window.retranslate_ui(new_lang)
        else:
            # اگر main_window در دسترس نبود، حداقل همین تب را بازترجمه کن
            self.retranslate(new_lang)

        lang_name = "English" if new_lang == "en" else "فارسی"
        self.log_panel.log(f"{tr('settings_log_lang_changed', new_lang)} {lang_name}", LogLevel.SUCCESS)

    def apply_settings(self) -> None:
        """اعمال مقادیر فرم روی shared_state."""
        lang = self.shared_state.get("lang", "en")
        self.shared_state["delay"] = self.delay_input.value()
        self.shared_state["threads"] = self.threads_input.value()
        self.shared_state["timeout"] = self.timeout_input.value()
        self.log_panel.log(tr("settings_log_applied", lang), LogLevel.SUCCESS)

    def save_settings_to_file(self) -> None:
        """ذخیره‌ی کل shared_state (بدون هدرهای حساس در صورت نیاز) در JSON."""
        lang = self.shared_state.get("lang", "en")
        self.apply_settings()

        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Settings" if lang == "en" else "ذخیره تنظیمات",
            "settings.json", "JSON Files (*.json)"
        )
        if not file_path:
            return

        try:
            # کلیدهای داخلی/غیرقابل‌سریالایز (مثل _session_pool که یک
            # آبجکت requests.Session است) باید قبل از ذخیره حذف شوند
            serializable_state = {
                k: v for k, v in self.shared_state.items() if not k.startswith("_")
            }
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(serializable_state, f, ensure_ascii=False, indent=2)
            self.log_panel.log(f"{tr('settings_log_saved', lang)} '{file_path}'.", LogLevel.SUCCESS)
        except OSError as exc:
            self.log_panel.log(f"Error saving settings: {exc}", LogLevel.ERROR)

    def load_settings_from_file(self) -> None:
        """بارگذاری shared_state از یک فایل JSON."""
        lang = self.shared_state.get("lang", "en")
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Load Settings" if lang == "en" else "بارگذاری تنظیمات",
            "", "JSON Files (*.json)"
        )
        if not file_path:
            return

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            QMessageBox.warning(self, "Error", f"Failed to load settings file:\n{exc}")
            return

        self.shared_state.update(loaded)

        self.delay_input.setValue(self.shared_state.get("delay", 0.0))
        self.threads_input.setValue(self.shared_state.get("threads", 5))
        self.timeout_input.setValue(self.shared_state.get("timeout", 10))

        # اگر فایل تنظیمات شامل زبان متفاوتی بود، رابط کاربری را هم به‌روز کن
        loaded_lang = self.shared_state.get("lang", "en")
        self.lang_combo.setCurrentIndex(0 if loaded_lang == "en" else 1)
        if self.main_window is not None:
            self.main_window.retranslate_ui(loaded_lang)

        self.log_panel.log(f"{tr('settings_log_loaded', loaded_lang)} '{file_path}'.", LogLevel.SUCCESS)
