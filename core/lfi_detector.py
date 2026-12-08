# -*- coding: utf-8 -*-
"""
lfi_detector.py
==================
تشخیص احتمال **Local File Inclusion / Path Traversal** با ارسال چند
payload استاندارد پیمایش مسیر (مانند ../../../../etc/passwd) در
پارامترهایی که به‌نظر می‌رسد نام فایل دریافت می‌کنند، و بررسی این‌که
آیا امضای شناخته‌شده‌ی یک فایل سیستمی (مثلاً الگوی 'root:x:0:0:') در
پاسخ دیده می‌شود یا نه.

نکته‌ی مهم: این ماژول **محتوای فایل را در گزارش نمایش نمی‌دهد** و فقط
اعلام می‌کند که «امضای فایل سیستمی شناسایی شد»؛ یعنی صرفاً تشخیص
می‌دهد، نه این‌که داده استخراج/دامپ کند.
"""

from typing import List, Dict

from core.utils import build_session, get_request_timeout
from core.vuln_classification import bi, get_vuln_info
from core.sqli_detector import _set_query_param, _get_params  # noqa: reuse helpers


# payloadهای استاندارد و کاملاً شناخته‌شده‌ی پیمایش مسیر (فقط برای تشخیص)
TRAVERSAL_PAYLOADS = [
    "../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//....//etc/passwd",
]

# امضای شناخته‌شده‌ی محتوای فایل /etc/passwd در سیستم‌های یونیکس‌مانند
UNIX_PASSWD_SIGNATURE = "root:x:0:0:"

# پارامترهایی که معمولاً نام/مسیر فایل دریافت می‌کنند (برای اولویت‌بندی)
LIKELY_FILE_PARAM_HINTS = ("file", "page", "path", "doc", "include", "template", "view")


def detect_lfi(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    اجرای تست تشخیصی LFI/Path Traversal روی پارامترهای GET موجود در URL هدف.

    Args:
        shared_state: وضعیت مشترک شامل target_url و تنظیمات session.
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌های احتمالی LFI (بدون محتوای فایل).
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    params = _get_params(url)
    if not params:
        if log_callback:
            log_callback(
                "هیچ پارامتر GET در URL یافت نشد. تست LFI نیاز به حداقل یک "
                "پارامتر دارد.",
                "WARNING",
            )
        return []

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    findings: List[Dict] = []
    vuln_info = get_vuln_info("LFI")

    for param in params:
        for payload in TRAVERSAL_PAYLOADS:
            try:
                test_url = _set_query_param(url, param, payload)
                resp = session.get(test_url, timeout=timeout)

                if UNIX_PASSWD_SIGNATURE in resp.text:
                    findings.append({
                        "title": bi(
                            f"Possible LFI / Path Traversal in parameter '{param}'",
                            f"احتمال LFI / Path Traversal در پارامتر '{param}'",
                        ),
                        "severity": "High",
                        "description": bi(
                            f"A path-traversal payload in '{param}' caused a known "
                            f"system-file signature to appear in the response. "
                            f"(File content is intentionally NOT shown here.)",
                            f"ارسال payload پیمایش مسیر در پارامتر '{param}' باعث "
                            f"ظاهر شدن امضای شناخته‌شده‌ی یک فایل سیستمی در پاسخ شد. "
                            f"(محتوای فایل عمداً در این گزارش نمایش داده نمی‌شود.)",
                        ),
                        "evidence": f"GET {test_url}  ->  system file signature detected in response",
                        "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                        "vuln_type": "LFI",
                        "owasp": vuln_info["owasp"],
                        "cwe": vuln_info["cwe"],
                        "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                    })
                    if log_callback:
                        log_callback(f"LFI احتمالی در پارامتر '{param}' یافت شد.", "WARNING")
                    break  # یک یافته برای این پارامتر کافی است؛ برو سراغ پارامتر بعدی

            except Exception as exc:  # noqa: BLE001
                if log_callback:
                    log_callback(f"خطا در تست LFI روی '{param}' با payload '{payload}': {exc}", "ERROR")

    if log_callback:
        log_callback(
            f"بررسی LFI پایان یافت. {len(findings)} یافته‌ی احتمالی ثبت شد.",
            "SUCCESS",
        )

    return findings
