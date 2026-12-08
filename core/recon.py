# -*- coding: utf-8 -*-
"""
recon.py
==========
ماژول شناسایی (Reconnaissance) غیرتهاجمی شامل دو قابلیت:

    ۱. Directory Discovery: بررسی وجود مسیرهای رایج و عمومی (مانند
       /admin، /robots.txt، /.git/) با ارسال درخواست GET و بررسی
       کد وضعیت پاسخ. هیچ تلاشی برای ورود یا دور زدن احراز هویت
       انجام نمی‌شود.

    ۲. Subdomain Discovery: بررسی وجود زیردامنه‌های رایج از طریق
       Resolve کردن نام دامنه (DNS) - یک عملیات کاملاً passive و
       عمومی که هیچ فشاری به سرور هدف وارد نمی‌کند.

توجه مهم: این ماژول عمداً **هیچ قابلیت Brute-Force پسورد یا فرم لاگین
را پیاده‌سازی نمی‌کند**، چون چنین قابلیتی ابزار حمله محسوب می‌شود، نه
ابزار تشخیصی. برای بررسی امنیت احراز هویت، از روش‌های دستی و مجاز
(مانند بررسی سیاست قفل حساب، طول رمز عبور و ...) استفاده کنید.
"""

import socket
from typing import List, Dict
from urllib.parse import urlparse

from core.utils import build_session, get_request_timeout, safe_urljoin
from core.vuln_classification import bi, get_vuln_info


# فهرست کوتاه و عمومی از مسیرهای رایج که در اکثر سایت‌ها بی‌خطر است
# بررسی کردن (صرفاً کد وضعیت HTTP، بدون تلاش برای دسترسی غیرمجاز)
COMMON_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".env",
    "admin/",
    "login/",
    "backup/",
    "api/",
    "config.php.bak",
    ".well-known/security.txt",
]

# فهرست کوتاه از پیشوندهای رایج زیردامنه برای بررسی DNS
COMMON_SUBDOMAINS = [
    "www", "api", "dev", "staging", "test", "admin",
    "mail", "portal", "vpn", "cdn",
]


def discover_paths(shared_state: dict, wordlist: List[str] = None,
                    log_callback=None) -> List[Dict]:
    """
    بررسی وجود مسیرهای رایج روی سرور هدف (فقط GET و بررسی کد وضعیت).

    Args:
        shared_state: وضعیت مشترک شامل target_url و تنظیمات session.
        wordlist: فهرست دلخواه مسیرها (در صورت None از COMMON_PATHS استفاده می‌شود).
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌ها برای مسیرهایی که پاسخ غیر ۴۰۴ داشته‌اند.
    """
    base_url = shared_state.get("target_url")
    if not base_url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    paths = wordlist or COMMON_PATHS
    findings = []
    vuln_info = get_vuln_info("RECON_PATH")

    parsed = urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}/"

    for path in paths:
        target = safe_urljoin(root_url, path)
        try:
            resp = session.get(target, timeout=timeout, allow_redirects=False)
            if log_callback:
                log_callback(f"{target} -> HTTP {resp.status_code}", "INFO")

            if resp.status_code < 400 or resp.status_code in (401, 403):
                if resp.status_code in (401, 403):
                    observation_en, observation_fa = "access restricted", "دسترسی محدود است"
                elif resp.is_redirect:
                    observation_en, observation_fa = "redirect response", "پاسخ تغییرمسیر"
                else:
                    observation_en, observation_fa = "HTTP response observed", "پاسخ HTTP مشاهده شد"
                findings.append({
                    "title": bi(
                        f"Path '{path}': {observation_en} (HTTP {resp.status_code})",
                        f"مسیر '{path}': {observation_fa} (HTTP {resp.status_code})",
                    ),
                    "severity": "Info",
                    "confidence": "high",
                    "http_status": resp.status_code,
                    "validation": "content_not_validated",
                    "description": bi(
                        f"GET request to '{target}' returned {resp.status_code}. "
                        "File existence and sensitive content have not been validated.",
                        f"درخواست GET به '{target}' پاسخ {resp.status_code} دریافت کرد. "
                        "وجود فایل و محتوای حساس بررسی و تأیید نشده است.",
                    ),
                    "evidence": f"GET {target} -> {resp.status_code}",
                    "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                    "vuln_type": "RECON_PATH",
                    "owasp": vuln_info["owasp"],
                    "cwe": vuln_info["cwe"],
                    "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                })
        except Exception as exc:  # noqa: BLE001
            if log_callback:
                log_callback(f"خطا در بررسی '{target}': {exc}", "ERROR")

    return findings


def discover_subdomains(shared_state: dict, wordlist: List[str] = None,
                         log_callback=None) -> List[Dict]:
    """
    بررسی passive وجود زیردامنه‌های رایج از طریق Resolve کردن DNS.

    Args:
        shared_state: وضعیت مشترک (برای استخراج دامنه‌ی اصلی از target_url).
        wordlist: فهرست دلخواه پیشوندها (پیش‌فرض COMMON_SUBDOMAINS).
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌ها برای زیردامنه‌هایی که Resolve شده‌اند.
    """
    base_url = shared_state.get("target_url")
    if not base_url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    parsed = urlparse(base_url)
    domain = parsed.netloc.split(":")[0]
    # حذف زیردامنه‌ی احتمالی www. برای رسیدن به دامنه ریشه
    root_domain = domain[4:] if domain.startswith("www.") else domain

    prefixes = wordlist or COMMON_SUBDOMAINS
    findings = []
    vuln_info = get_vuln_info("RECON_SUBDOMAIN")

    for prefix in prefixes:
        candidate = f"{prefix}.{root_domain}"
        try:
            ip_address = socket.gethostbyname(candidate)
            if log_callback:
                log_callback(f"{candidate} -> {ip_address}", "SUCCESS")
            findings.append({
                "title": bi(
                    f"Subdomain '{candidate}' discovered",
                    f"زیردامنه‌ی '{candidate}' یافت شد",
                ),
                "severity": "Info",
                "description": bi(
                    f"The subdomain resolved to IP address {ip_address}.",
                    f"زیردامنه به آدرس IP {ip_address} resolve شد.",
                ),
                "evidence": f"DNS lookup: {candidate} -> {ip_address}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "RECON_SUBDOMAIN",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
        except socket.gaierror:
            if log_callback:
                log_callback(f"{candidate} -> یافت نشد", "INFO")
        except Exception as exc:  # noqa: BLE001
            if log_callback:
                log_callback(f"خطا در بررسی '{candidate}': {exc}", "ERROR")

    return findings


def check_robots_disclosure(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    دریافت robots.txt سایت و بررسی این‌که آیا مسیرهای Disallow شده
    (که owner سعی کرده مخفی نگه دارد) به‌طور بالقوه حساس به‌نظر می‌رسند
    یا نه (مثلاً شامل admin/backup/config). این ماژول فقط robots.txt
    را می‌خواند؛ خودِ مسیرهای افشاشده را درخواست نمی‌کند.
    """
    base_url = shared_state.get("target_url")
    if not base_url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"

    sensitive_hints = ("admin", "backup", "config", "secret", "private", "internal", ".env", "db")

    findings = []
    vuln_info = get_vuln_info("ROBOTS_DISCLOSURE")

    try:
        resp = session.get(robots_url, timeout=timeout)
        if resp.status_code != 200:
            if log_callback:
                log_callback("robots.txt یافت نشد.", "INFO")
            return []

        disallowed_paths = []
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    disallowed_paths.append(path)

        sensitive_paths = [
            p for p in disallowed_paths if any(hint in p.lower() for hint in sensitive_hints)
        ]

        if sensitive_paths:
            sample = ", ".join(sensitive_paths[:8])
            findings.append({
                "title": bi(
                    f"Sensitive Paths Disclosed via robots.txt ({len(sensitive_paths)})",
                    f"افشای مسیرهای حساس از طریق robots.txt ({len(sensitive_paths)} مورد)",
                ),
                "severity": "Low",
                "description": bi(
                    f"robots.txt lists potentially sensitive paths meant to be hidden: {sample}. "
                    "robots.txt is publicly readable and does not enforce access control.",
                    f"robots.txt مسیرهایی که ظاهراً قرار بوده مخفی بمانند را افشا می‌کند: {sample}. "
                    "robots.txt عمومی و قابل‌خواندن است و کنترل دسترسی واقعی اعمال نمی‌کند.",
                ),
                "evidence": f"GET {robots_url} -> Disallow: {sample}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "ROBOTS_DISCLOSURE",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback(f"{len(sensitive_paths)} مسیر حساس در robots.txt یافت شد.", "WARNING")
        elif log_callback:
            log_callback(f"robots.txt بررسی شد؛ {len(disallowed_paths)} مسیر Disallow (بدون نشانه‌ی حساس).", "INFO")

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی robots.txt: {exc}", "ERROR")

    return findings
