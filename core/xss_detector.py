# -*- coding: utf-8 -*-
"""
xss_detector.py
==================
تشخیص احتمال **Reflected XSS** با ارسال یک رشته‌ی نشانه‌گذاری‌شده
(marker string) در هر پارامتر GET و بررسی این‌که آیا همان رشته بدون
Encode شدن در HTML پاسخ بازتاب داده می‌شود یا نه.

این ماژول:
    - هیچ کد جاوااسکریپت واقعی را در مرورگر اجرا نمی‌کند (اجرایی نیست)
    - فقط رفتار Encode/Escape سرور را بررسی می‌کند
    - نتیجه صرفاً یک «یافته‌ی احتمالی» است، نه اثبات صد‌درصدی بهره‌برداری
"""

import uuid
from typing import List, Dict
from urllib.parse import urlparse, parse_qs

from core.utils import build_session, get_request_timeout
from core.vuln_classification import bi, get_vuln_info
from core.sqli_detector import _set_query_param, _get_params  # noqa: reuse helpers


def detect_xss(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    اجرای تست تشخیصی Reflected XSS روی تمام پارامترهای GET موجود در URL هدف.

    روش: یک رشته‌ی یکتا و بی‌خطر شامل کاراکترهای خاص HTML (< >) ارسال
    می‌شود. اگر همان رشته‌ی دقیق (بدون Encode) در پاسخ HTML دیده شود،
    یعنی سرور خروجی را escape نمی‌کند و احتمال XSS وجود دارد.

    Args:
        shared_state: وضعیت مشترک شامل target_url و تنظیمات session.
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌های احتمالی XSS.
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    params = _get_params(url)
    if not params:
        if log_callback:
            log_callback(
                "هیچ پارامتر GET در URL یافت نشد. تست XSS نیاز به حداقل یک "
                "پارامتر دارد.",
                "WARNING",
            )
        return []

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    findings: List[Dict] = []
    vuln_info = get_vuln_info("XSS")

    for param in params:
        # یک نشانگر یکتا برای اطمینان از این‌که واقعاً همان payload بازتاب یافته
        marker = uuid.uuid4().hex[:8]
        probe = f'<xss-{marker}>"\'</xss-{marker}>'

        try:
            test_url = _set_query_param(url, param, probe)
            resp = session.get(test_url, timeout=timeout)

            media_type = resp.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if media_type in ("text/html", "application/xhtml+xml") and probe in resp.text:
                findings.append({
                    "title": bi(
                        f"Possible Reflected XSS in parameter '{param}'",
                        f"احتمال XSS بازتابی در پارامتر '{param}'",
                    ),
                    "severity": "High",
                    "description": bi(
                        f"An unescaped HTML marker was reflected verbatim in the "
                        f"response for parameter '{param}', indicating missing output encoding.",
                        f"یک نشانگر HTML بدون Encode، عیناً در پاسخ برای پارامتر "
                        f"'{param}' بازتاب یافت که نشان‌دهنده‌ی نبود Encode خروجی است.",
                    ),
                    "evidence": f"GET {test_url}  ->  marker '<xss-{marker}>' found unescaped in response body",
                    "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                    "vuln_type": "XSS",
                    "owasp": vuln_info["owasp"],
                    "cwe": vuln_info["cwe"],
                    "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                })
                if log_callback:
                    log_callback(f"XSS احتمالی در پارامتر '{param}' یافت شد.", "WARNING")
            else:
                if log_callback:
                    log_callback(f"پارامتر '{param}' بازتاب خام در HTML نشان نداد.", "INFO")

        except Exception as exc:  # noqa: BLE001
            if log_callback:
                log_callback(f"خطا در تست XSS روی '{param}': {exc}", "ERROR")

    if log_callback:
        log_callback(
            f"بررسی XSS پایان یافت. {len(findings)} یافته‌ی احتمالی ثبت شد.",
            "SUCCESS",
        )

    return findings
