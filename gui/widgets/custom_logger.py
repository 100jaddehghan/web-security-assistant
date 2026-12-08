# -*- coding: utf-8 -*-
"""
custom_logger.py
==================
ویجت پنل نمایش لاگ با رنگ‌بندی بر اساس سطح پیام:
    - سبز  : موفقیت (SUCCESS)
    - قرمز : خطا (ERROR)
    - زرد  : هشدار (WARNING)
    - آبی  : اطلاعات (INFO)

این ویجت هم‌زمان امکان ذخیره‌ی کل لاگ در فایل متنی را فراهم می‌کند.
"""

from datetime import datetime
from enum import Enum

from PyQt5.QtWidgets import QTextEdit, QWidget, QVBoxLayout, QHBoxLayout, QPushButton
from PyQt5.QtGui import QTextCursor, QColor
from PyQt5.QtCore import Qt


class LogLevel(Enum):
    """سطوح مختلف پیام‌های لاگ."""
    INFO = "INFO"
    SUCCESS = "SUCCESS"
    WARNING = "WARNING"
    ERROR = "ERROR"


# نگاشت هر سطح لاگ به رنگ متناظر آن (هماهنگ با تم دارک مشکی/سبز برنامه)
LOG_COLORS = {
    LogLevel.INFO: "#4FC3F7",     # آبی روشن
    LogLevel.SUCCESS: "#00E676",  # سبز
    LogLevel.WARNING: "#FFD54F",  # زرد
    LogLevel.ERROR: "#FF5252",    # قرمز
}


class LogPanel(QWidget):
    """
    ویجت کامل پنل لاگ شامل ناحیه‌ی نمایش متن رنگی و دکمه‌های
    پاک‌کردن / ذخیره‌ی لاگ.
    """

    def __init__(self, parent: QWidget = None):
        super().__init__(parent)
        self._entries = []  # نگه‌داری متن خام لاگ برای ذخیره در فایل
        self._build_ui()

    def retranslate(self, lang: str) -> None:
        """بازترجمه‌ی دکمه‌های این پنل (فراخوانی‌شده از MainWindow)."""
        from core.i18n import tr
        self.clear_btn.setText(tr("logs_clear_btn", lang))
        self.save_btn.setText(tr("logs_save_btn", lang))

    def _build_ui(self) -> None:
        """ساخت اجزای گرافیکی پنل لاگ."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.text_edit = QTextEdit()
        self.text_edit.setReadOnly(True)
        self.text_edit.setObjectName("logTextEdit")
        self.text_edit.setLineWrapMode(QTextEdit.NoWrap)
        layout.addWidget(self.text_edit)

        btn_row = QHBoxLayout()
        self.clear_btn = QPushButton("Clear Log  |  پاک کردن لاگ")
        self.save_btn = QPushButton("Save to File  |  ذخیره لاگ در فایل")
        btn_row.addWidget(self.clear_btn)
        btn_row.addWidget(self.save_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.clear_btn.clicked.connect(self.clear)
        self.save_btn.clicked.connect(self.save_to_file)

    def log(self, message: str, level: LogLevel = LogLevel.INFO) -> None:
        """
        افزودن یک خط جدید به پنل لاگ با رنگ متناسب با سطح پیام.

        Args:
            message: متن پیام.
            level: سطح پیام (اطلاعات، موفقیت، هشدار، خطا).
        """
        timestamp = datetime.now().strftime("%H:%M:%S")
        color = LOG_COLORS.get(level, "#FFFFFF")
        line_html = (
            f'<span style="color:#888888">[{timestamp}]</span> '
            f'<span style="color:{color}; font-weight:bold">[{level.value}]</span> '
            f'<span style="color:#E0E0E0">{self._escape_html(message)}</span>'
        )

        self.text_edit.moveCursor(QTextCursor.End)
        self.text_edit.append(line_html)
        self.text_edit.moveCursor(QTextCursor.End)

        self._entries.append(f"[{timestamp}] [{level.value}] {message}")

    @staticmethod
    def _escape_html(text: str) -> str:
        """جلوگیری از شکستن قالب HTML توسط کاراکترهای خاص در متن پیام."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def clear(self) -> None:
        """پاک کردن کامل محتوای پنل لاگ."""
        self.text_edit.clear()
        self._entries.clear()

    def save_to_file(self, file_path: str = None) -> None:
        """
        ذخیره‌ی کل لاگ در یک فایل متنی.

        Args:
            file_path: مسیر فایل مقصد. اگر داده نشود، از کاربر دیالوگ
                انتخاب فایل پرسیده می‌شود (در main_window مدیریت می‌شود).
        """
        if not file_path:
            from PyQt5.QtWidgets import QFileDialog
            file_path, _ = QFileDialog.getSaveFileName(
                self, "Save Log  |  ذخیره لاگ", "scan_log.txt", "Text Files (*.txt)"
            )
            if not file_path:
                return

        with open(file_path, "w", encoding="utf-8") as f:
            f.write("\n".join(self._entries))

        self.log(f"Log saved to '{file_path}'.  |  لاگ با موفقیت در '{file_path}' ذخیره شد.",
                  LogLevel.SUCCESS)
