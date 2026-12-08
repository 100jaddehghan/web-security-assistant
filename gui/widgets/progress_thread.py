# -*- coding: utf-8 -*-
"""
progress_thread.py
=====================
کلاس پایه‌ی QThread که تمام ماژول‌های اسکن (SQLi، XSS، هدر امنیتی و ...)
از آن ارث‌بری می‌کنند تا اجرای اسکن هرگز باعث هنگ کردن رابط کاربری نشود.

ارتباط بین ترد پس‌زمینه و رابط کاربری کاملاً از طریق سیگنال/اسلات Qt
انجام می‌شود (الگوی Observer داخلی PyQt5).
"""

from PyQt5.QtCore import QThread, pyqtSignal


class ScanWorkerThread(QThread):
    """
    کلاس پایه برای اجرای هر نوع عملیات اسکن در یک ترد جداگانه.

    سیگنال‌ها:
        log_signal(str, str): پیام لاگ و سطح آن (مثلاً "INFO", "SUCCESS").
        progress_signal(int): درصد پیشرفت اسکن (۰ تا ۱۰۰).
        finding_signal(dict): یک یافته‌ی جدید (مثلاً آسیب‌پذیری احتمالی).
        finished_signal(bool): پایان اسکن؛ True یعنی موفق، False یعنی
            متوقف‌شده یا با خطا مواجه شده.
    """

    log_signal = pyqtSignal(str, str)
    progress_signal = pyqtSignal(int)
    finding_signal = pyqtSignal(dict)
    finished_signal = pyqtSignal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._is_stopped = False

    def stop(self) -> None:
        """درخواست توقف امن اسکن (باید در حلقه‌ی run توسط زیرکلاس چک شود)."""
        self._is_stopped = True
        self.log_signal.emit("درخواست توقف اسکن ثبت شد...", "WARNING")

    @property
    def is_stopped(self) -> bool:
        return self._is_stopped

    def run(self) -> None:
        """
        متد اصلی اجرای ترد. زیرکلاس‌ها باید این متد را بازنویسی (override)
        کرده و منطق اسکن خود را داخل آن با بررسی دوره‌ای self.is_stopped
        پیاده‌سازی کنند.
        """
        raise NotImplementedError(
            "زیرکلاس‌های ScanWorkerThread باید متد run() را پیاده‌سازی کنند."
        )
