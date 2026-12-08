# -*- coding: utf-8 -*-
"""
fingerprint.py
=================
شناسایی غیرتهاجمی تکنولوژی زیرساخت سایت هدف (CMS، فریم‌ورک) از طریق:
    - تگ <meta name="generator"> در HTML
    - مسیرهای امضادار رایج هر CMS (مثلاً /wp-login.php برای وردپرس)
    - هدرهای HTTP (که در header_checker.py هم بررسی می‌شوند)

اگر نسخه‌ای در متادیتا پیدا شود و آن نسخه به‌طور عمومی و شناخته‌شده
قدیمی باشد (چند سال از انتشارش گذشته)، صرفاً یک هشدار **اطلاعاتی**
درباره‌ی «به‌روزرسانی توصیه می‌شود» ثبت می‌گردد؛ این ماژول هیچ CVE یا
تکنیک بهره‌برداری خاصی را ذکر یا اجرا نمی‌کند.
"""

import re
from typing import List, Dict
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from core.utils import build_session, get_request_timeout, safe_urljoin
from core.vuln_classification import bi, get_vuln_info


# امضای مسیر <-> نام تکنولوژی (فقط برای تشخیص حضور، نه بهره‌برداری)
CMS_PATH_SIGNATURES = {
    "WordPress": ["wp-login.php", "wp-content/", "wp-includes/"],
    "Joomla": ["administrator/", "components/com_content/"],
    "Drupal": ["sites/default/", "core/misc/drupal.js"],
    "Magento": ["skin/frontend/", "js/mage/"],
    "Laravel": [".env", "vendor/laravel/"],
}


def fingerprint_technology(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    تشخیص CMS/فریم‌ورک احتمالی سایت هدف از طریق meta generator و
    مسیرهای امضادار رایج.

    Returns:
        لیستی از یافته‌های اطلاعاتی (severity="Info") درباره‌ی تکنولوژی
        شناسایی‌شده.
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    findings: List[Dict] = []
    vuln_info = get_vuln_info("TECH_FINGERPRINT")

    detected_names = set()

    # ---------- ۱) بررسی متا generator ----------
    try:
        resp = session.get(url, timeout=timeout)
        soup = BeautifulSoup(resp.text, "html.parser")
        meta_tag = soup.find("meta", attrs={"name": re.compile("generator", re.I)})
        if meta_tag and meta_tag.get("content"):
            generator_value = meta_tag["content"].strip()
            detected_names.add(generator_value.split(" ")[0])
            findings.append({
                "title": bi(
                    f"Technology Detected via Meta Generator: {generator_value}",
                    f"تکنولوژی شناسایی‌شده از طریق Meta Generator: {generator_value}",
                ),
                "severity": "Info",
                "description": bi(
                    f"The page's <meta name='generator'> tag reveals: {generator_value}. "
                    "Consider removing this tag to reduce information disclosure.",
                    f"تگ <meta name='generator'> صفحه مقدار '{generator_value}' را افشا می‌کند. "
                    "برای کاهش افشای اطلاعات، حذف این تگ توصیه می‌شود.",
                ),
                "evidence": f"GET {url} -> <meta name=\"generator\" content=\"{generator_value}\">",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "TECH_FINGERPRINT",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback(f"Generator شناسایی شد: {generator_value}", "INFO")

            # اگر generator شامل نام و نسخه بود (مثلاً "WordPress 6.2") و
            # CVE Lookup در تنظیمات فعال بود، جست‌وجوی CVE انجام می‌شود
            if shared_state.get("cve_lookup"):
                parts = generator_value.split(" ", 1)
                if len(parts) == 2:
                    gen_name, gen_version = parts[0], parts[1].strip()
                    if gen_version and any(ch.isdigit() for ch in gen_version):
                        from core.cve_lookup import search_cves, cve_results_to_finding
                        cve_results = search_cves(gen_name, gen_version, log_callback=log_callback)
                        cve_finding = cve_results_to_finding(gen_name, gen_version, cve_results)
                        if cve_finding:
                            findings.append(cve_finding)
    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی meta generator: {exc}", "ERROR")

    # ---------- ۲) بررسی مسیرهای امضادار CMS ----------
    for cms_name, paths in CMS_PATH_SIGNATURES.items():
        if cms_name in detected_names:
            continue  # از قبل از طریق generator شناسایی شده
        for path in paths:
            try:
                target = safe_urljoin(url, path)
                resp = session.get(target, timeout=timeout, allow_redirects=False)
                if resp.status_code < 400:
                    detected_names.add(cms_name)
                    findings.append({
                        "title": bi(
                            f"Technology Detected via Path Signature: {cms_name}",
                            f"تکنولوژی شناسایی‌شده از طریق امضای مسیر: {cms_name}",
                        ),
                        "severity": "Info",
                        "description": bi(
                            f"Path '{path}' responded with HTTP {resp.status_code}, a signature "
                            f"typically associated with {cms_name}.",
                            f"مسیر '{path}' پاسخ HTTP {resp.status_code} داد که معمولاً امضای "
                            f"{cms_name} است.",
                        ),
                        "evidence": f"GET {target} -> {resp.status_code}",
                        "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                        "vuln_type": "TECH_FINGERPRINT",
                        "owasp": vuln_info["owasp"],
                        "cwe": vuln_info["cwe"],
                        "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                    })
                    if log_callback:
                        log_callback(f"{cms_name} از طریق مسیر '{path}' شناسایی شد.", "INFO")
                    break  # یک امضا برای هر CMS کافی است
            except Exception as exc:  # noqa: BLE001
                if log_callback:
                    log_callback(f"خطا در بررسی مسیر '{path}': {exc}", "ERROR")

    if not findings and log_callback:
        log_callback("هیچ تکنولوژی مشخصی شناسایی نشد.", "INFO")

    return findings
