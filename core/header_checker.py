# -*- coding: utf-8 -*-
"""
header_checker.py
====================
بررسی هدرهای امنیتی پاسخ HTTP سرور هدف. این یک عملیات کاملاً غیرتهاجمی
است (فقط یک درخواست GET معمولی ارسال می‌شود) و نتیجه‌ی آن فهرستی از
هدرهای امنیتی موجود/غیرموجود به همراه سطح ریسک است.

هیچ داده‌ای از سرور استخراج نمی‌شود؛ فقط پاسخ‌های استاندارد HTTP بررسی
می‌گردد.
"""

from typing import List, Dict
import requests

from core.utils import build_session, get_request_timeout
from core.vuln_classification import bi, get_vuln_info


# فهرست هدرهای امنیتی مهم به همراه توضیح دوزبانه و سطح ریسک در صورت نبود آن‌ها
SECURITY_HEADERS_SPEC = [
    {
        "header": "Content-Security-Policy",
        "risk": "Medium",
        "desc_en": "Missing CSP increases the likelihood of successful XSS attacks.",
        "desc_fa": "نبود CSP می‌تواند احتمال موفقیت حملات XSS را افزایش دهد.",
    },
    {
        "header": "X-Frame-Options",
        "risk": "Medium",
        "desc_en": "Missing this header makes the site vulnerable to Clickjacking.",
        "desc_fa": "نبود این هدر سایت را مستعد حملات Clickjacking می‌کند.",
    },
    {
        "header": "X-Content-Type-Options",
        "risk": "Low",
        "desc_en": "Missing this header allows the browser to MIME-sniff responses.",
        "desc_fa": "نبود این هدر امکان MIME-sniffing توسط مرورگر را می‌دهد.",
    },
    {
        "header": "Strict-Transport-Security",
        "risk": "Medium",
        "desc_en": "Missing HSTS leaves the connection vulnerable to protocol downgrade to HTTP.",
        "desc_fa": "نبود HSTS باعث می‌شود اتصال در برابر downgrade به HTTP آسیب‌پذیر بماند.",
    },
    {
        "header": "Referrer-Policy",
        "risk": "Low",
        "desc_en": "Missing this header may leak URL information via the Referer header.",
        "desc_fa": "نبود این هدر ممکن است باعث نشت اطلاعات URL از طریق هدر Referer شود.",
    },
    {
        "header": "Permissions-Policy",
        "risk": "Low",
        "desc_en": "Missing this header does not restrict access to browser features (camera, location, etc.).",
        "desc_fa": "نبود این هدر کنترل دسترسی به قابلیت‌های مرورگر (دوربین، مکان و ...) را محدود نمی‌کند.",
    },
]


def check_security_headers(shared_state: dict) -> List[Dict]:
    """
    ارسال یک درخواست GET ساده به هدف و بررسی وجود هدرهای امنیتی استاندارد.

    Args:
        shared_state: دیکشنری وضعیت مشترک شامل target_url و تنظیمات session.

    Returns:
        لیستی از دیکشنری‌های یافته (finding) با کلیدهای:
            title, severity, description, evidence

    Raises:
        requests.RequestException: در صورت بروز خطا در برقراری اتصال.
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    response = session.get(url, timeout=timeout)
    response_headers = {k.lower(): v for k, v in response.headers.items()}

    findings = []
    vuln_info = get_vuln_info("SECURITY_HEADER")
    for spec in SECURITY_HEADERS_SPEC:
        header_name_lower = spec["header"].lower()
        if header_name_lower == "strict-transport-security" and not response.url.startswith("https://"):
            continue
        if header_name_lower not in response_headers:
            findings.append({
                "title": bi(
                    f"Missing Security Header: {spec['header']}",
                    f"نبود هدر امنیتی: {spec['header']}",
                ),
                "severity": spec["risk"],
                "description": bi(spec["desc_en"], spec["desc_fa"]),
                "evidence": f"GET {url} -> no '{spec['header']}' header in response",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "SECURITY_HEADER",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })

    # بررسی افشای نسخه‌ی سرور (Server / X-Powered-By) که می‌تواند
    # اطلاعات شناسایی فناوری به مهاجم بدهد
    info_vuln = get_vuln_info("INFO_DISCLOSURE")
    for leaky_header in ("Server", "X-Powered-By"):
        if leaky_header.lower() in response_headers:
            value = response_headers[leaky_header.lower()]
            findings.append({
                "title": bi(
                    f"Technology Disclosure via '{leaky_header}' Header",
                    f"افشای اطلاعات فناوری از طریق هدر '{leaky_header}'",
                ),
                "severity": "Info",
                "description": bi(
                    f"{leaky_header} header value: {value}",
                    f"مقدار هدر {leaky_header}: {value}",
                ),
                "evidence": f"GET {url} -> {leaky_header}: {value}",
                "category": bi(info_vuln["name_en"], info_vuln["name_fa"]),
                "vuln_type": "INFO_DISCLOSURE",
                "owasp": info_vuln["owasp"],
                "cwe": info_vuln["cwe"],
                "remediation": bi(info_vuln["remediation_en"], info_vuln["remediation_fa"]),
            })

    return findings
