#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main.py
=========
نقطه‌ی ورود اصلی برنامه‌ی «دستیار ارزیابی امنیت وب» (Web Security Assessment Assistant).

این برنامه یک ابزار **تشخیصی** برای شناسایی نشانه‌های اولیه‌ی ضعف‌های امنیتی
در برنامه‌های وب است (مانند نبود هدرهای امنیتی، رفتار غیرعادی پارامترها در
برابر ورودی‌های آزمایشی و ...). این ابزار داده‌ای را از دیتابیس استخراج
نمی‌کند و اقدام تهاجمی (Exploitation) انجام نمی‌دهد؛ فقط گزارش می‌دهد که
کجا باید بررسی دقیق‌تر انجام شود.

نکته‌ی مهم قانونی:
    استفاده از این ابزار فقط روی وب‌سایت‌ها و سیستم‌هایی مجاز است که شما
    مالک آن‌ها هستید یا مجوز کتبی صریح برای تست دارید. استفاده‌ی غیرمجاز
    از ابزارهای اسکن امنیتی روی سیستم‌های دیگران در بسیاری از کشورها جرم
    است.
"""

import sys
import os

# اطمینان از این‌که مسیر ریشه‌ی پروژه در sys.path قرار دارد
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PyQt5.QtWidgets import QApplication
from PyQt5.QtGui import QIcon

from gui.main_window import MainWindow


def load_stylesheet(app: QApplication) -> None:
    """بارگذاری استایل QSS دارک‌تم (مشکی/سبز) برنامه."""
    qss_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "resources", "style.qss")
    try:
        with open(qss_path, "r", encoding="utf-8") as f:
            app.setStyleSheet(f.read())
    except FileNotFoundError:
        # اگر فایل استایل پیدا نشد، برنامه با استایل پیش‌فرض Qt اجرا می‌شود
        print(f"[هشدار] فایل استایل پیدا نشد: {qss_path}")


def main() -> int:
    """تابع اصلی اجرای برنامه."""
    app = QApplication(sys.argv)
    app.setApplicationName("Web Security Scanner | اسکنر امنیت وب")
    app.setOrganizationName("100jaddehghan")

    load_stylesheet(app)

    icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "resources", "icon.ico")
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))

    window = MainWindow()
    window.show()

    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
