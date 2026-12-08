# -*- coding: utf-8 -*-
"""
vuln_classification.py
=========================
طبقه‌بندی مرکزی و دوزبانه (EN/FA) انواع آسیب‌پذیری‌هایی که این ابزار
تشخیص می‌دهد. هر یافته (finding) به یک "vuln_type" در این فایل نگاشت
می‌شود تا اطلاعات زیر به‌صورت یکپارچه در سراسر برنامه (جدول نتایج،
گزارش HTML/PDF/JSON) در دسترس باشد:

    - نام دوزبانه‌ی آسیب‌پذیری (name_en / name_fa)
    - دسته‌بندی OWASP Top 10 (2021)
    - شناسه‌ی CWE مرتبط
    - توصیه‌ی رفع دوزبانه (remediation_en / remediation_fa)

این فایل صرفاً اطلاعات طبقه‌بندی و آموزشی است و شامل هیچ payload
تهاجمی یا تکنیک بهره‌برداری نیست.
"""

from typing import Dict


def bi(en: str, fa: str) -> str:
    """
    ترکیب یک متن انگلیسی و فارسی در یک رشته‌ی نمایشی دوزبانه.
    مثال خروجی: "SQL Injection  |  تزریق SQL"
    """
    return f"{en}  |  {fa}"


# نگاشت هر نوع آسیب‌پذیری به اطلاعات طبقه‌بندی کامل آن
VULN_INFO: Dict[str, Dict] = {
    "SQLI": {
        "name_en": "SQL Injection",
        "name_fa": "تزریق SQL",
        "owasp": "A03:2021 – Injection",
        "cwe": "CWE-89",
        "remediation_en": "Use parameterized queries / prepared statements; never concatenate user input into SQL.",
        "remediation_fa": "از Prepared Statement و Parameterized Query استفاده کنید؛ هرگز ورودی کاربر را مستقیم در SQL نچسبانید.",
    },
    "XSS": {
        "name_en": "Cross-Site Scripting (XSS)",
        "name_fa": "اسکریپت‌نویسی بین‌سایتی (XSS)",
        "owasp": "A03:2021 – Injection",
        "cwe": "CWE-79",
        "remediation_en": "Encode/escape all user-controlled output; apply a strict Content-Security-Policy.",
        "remediation_fa": "خروجی کنترل‌شده توسط کاربر را همیشه Encode کنید و یک Content-Security-Policy سخت‌گیرانه اعمال کنید.",
    },
    "LFI": {
        "name_en": "Local File Inclusion / Path Traversal",
        "name_fa": "شمول فایل محلی / پیمایش مسیر",
        "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-22",
        "remediation_en": "Never build file paths from raw user input; use an allow-list of file identifiers.",
        "remediation_fa": "هرگز مسیر فایل را مستقیم از ورودی کاربر نسازید؛ از allow-list شناسه‌های مجاز استفاده کنید.",
    },
    "SECURITY_HEADER": {
        "name_en": "Missing Security Header",
        "name_fa": "نبود هدر امنیتی",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-693",
        "remediation_en": "Add the missing header with a properly scoped, restrictive policy.",
        "remediation_fa": "هدر امنیتی مربوطه را با یک سیاست محدودکننده و دقیق اضافه کنید.",
    },
    "INFO_DISCLOSURE": {
        "name_en": "Information Disclosure",
        "name_fa": "افشای اطلاعات",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-200",
        "remediation_en": "Suppress version banners (Server / X-Powered-By) at the web server / framework level.",
        "remediation_fa": "نمایش نسخه‌ی سرور و فریم‌ورک (هدرهای Server / X-Powered-By) را در سطح وب‌سرور غیرفعال کنید.",
    },
    "INSECURE_COOKIE": {
        "name_en": "Insecure Cookie Configuration",
        "name_fa": "پیکربندی ناامن کوکی",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-1004",
        "remediation_en": "Set HttpOnly, Secure and SameSite attributes on all session/sensitive cookies.",
        "remediation_fa": "برای تمام کوکی‌های نشست/حساس، ویژگی‌های HttpOnly، Secure و SameSite را تنظیم کنید.",
    },
    "CORS_MISCONFIG": {
        "name_en": "CORS Misconfiguration",
        "name_fa": "پیکربندی نادرست CORS",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-942",
        "remediation_en": "Never combine 'Access-Control-Allow-Origin: *' with 'Allow-Credentials: true'; use an explicit origin allow-list.",
        "remediation_fa": "هرگز 'Access-Control-Allow-Origin: *' را با 'Allow-Credentials: true' ترکیب نکنید؛ از یک allow-list صریح دامنه استفاده کنید.",
    },
    "OPEN_REDIRECT": {
        "name_en": "Open Redirect",
        "name_fa": "تغییرمسیر باز (Open Redirect)",
        "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-601",
        "remediation_en": "Validate redirect targets against an allow-list of internal paths/domains.",
        "remediation_fa": "مقصد ریدایرکت را حتماً در برابر یک allow-list از مسیرها/دامنه‌های داخلی اعتبارسنجی کنید.",
    },
    "MIXED_CONTENT": {
        "name_en": "Mixed Content",
        "name_fa": "محتوای مختلط (Mixed Content)",
        "owasp": "A02:2021 – Cryptographic Failures",
        "cwe": "CWE-319",
        "remediation_en": "Serve all page resources (scripts, images, styles) over HTTPS only.",
        "remediation_fa": "تمام منابع صفحه (اسکریپت، تصویر، استایل) را فقط از طریق HTTPS بارگذاری کنید.",
    },
    "TLS_ISSUE": {
        "name_en": "TLS / Certificate Issue",
        "name_fa": "مشکل TLS / گواهی دیجیتال",
        "owasp": "A02:2021 – Cryptographic Failures",
        "cwe": "CWE-295",
        "remediation_en": "Renew the certificate before expiry and disable outdated TLS protocol versions.",
        "remediation_fa": "گواهی را قبل از انقضا تمدید کنید و نسخه‌های قدیمی و ناامن TLS را غیرفعال کنید.",
    },
    "RECON_PATH": {
        "name_en": "Exposed Path / Endpoint",
        "name_fa": "مسیر/Endpoint در معرض دید",
        "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-538",
        "remediation_en": "Restrict access to administrative/sensitive paths and remove unused files (e.g. .git, .env).",
        "remediation_fa": "دسترسی به مسیرهای مدیریتی/حساس را محدود کرده و فایل‌های بلااستفاده (مانند .git، .env) را حذف کنید.",
    },
    "RECON_SUBDOMAIN": {
        "name_en": "Exposed Subdomain",
        "name_fa": "زیردامنه‌ی در معرض دید",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-200",
        "remediation_en": "Ensure every discovered subdomain is intentionally exposed, patched and monitored.",
        "remediation_fa": "اطمینان حاصل کنید هر زیردامنه‌ی کشف‌شده عمداً منتشر شده، پچ‌خورده و مانیتور می‌شود.",
    },
    "TECH_FINGERPRINT": {
        "name_en": "Technology Fingerprint",
        "name_fa": "فینگرپرینت تکنولوژی",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-200",
        "remediation_en": "Remove version banners/generator tags and keep the underlying CMS/framework updated.",
        "remediation_fa": "تگ‌های نسخه/generator را حذف کرده و CMS/فریم‌ورک زیرساخت را به‌روز نگه دارید.",
    },
    "HTTP_METHODS": {
        "name_en": "Dangerous HTTP Methods Enabled",
        "name_fa": "متدهای خطرناک HTTP فعال است",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-650",
        "remediation_en": "Disable unused HTTP methods (PUT, DELETE, TRACE, CONNECT) at the web server level.",
        "remediation_fa": "متدهای بلااستفاده‌ی HTTP (PUT، DELETE، TRACE، CONNECT) را در سطح وب‌سرور غیرفعال کنید.",
    },
    "DIR_LISTING": {
        "name_en": "Directory Listing Enabled",
        "name_fa": "لیست‌گیری از دایرکتوری فعال است",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-548",
        "remediation_en": "Disable directory autoindex/listing on the web server for all public folders.",
        "remediation_fa": "قابلیت autoindex/لیست‌گیری دایرکتوری را در وب‌سرور برای تمام پوشه‌های عمومی غیرفعال کنید.",
    },
    "HTTPS_REDIRECT": {
        "name_en": "Missing HTTP → HTTPS Redirect",
        "name_fa": "نبود ریدایرکت HTTP به HTTPS",
        "owasp": "A02:2021 – Cryptographic Failures",
        "cwe": "CWE-319",
        "remediation_en": "Force all HTTP traffic to redirect to HTTPS (e.g. via a 301 redirect + HSTS).",
        "remediation_fa": "تمام ترافیک HTTP را با ریدایرکت (مثلاً 301) به‌همراه HSTS به HTTPS هدایت کنید.",
    },
    "ERROR_DISCLOSURE": {
        "name_en": "Verbose Error / Stack Trace Disclosure",
        "name_fa": "افشای خطای فنی / Stack Trace",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-209",
        "remediation_en": "Disable debug/verbose error pages in production; show generic error pages instead.",
        "remediation_fa": "حالت debug/نمایش خطای دقیق را در محیط Production غیرفعال کرده و صفحه‌ی خطای عمومی نشان دهید.",
    },
    "CSP_WEAK": {
        "name_en": "Weak Content-Security-Policy",
        "name_fa": "سیاست ضعیف Content-Security-Policy",
        "owasp": "A03:2021 – Injection",
        "cwe": "CWE-79",
        "remediation_en": "Remove 'unsafe-inline' / 'unsafe-eval' from the CSP and use nonces/hashes instead.",
        "remediation_fa": "'unsafe-inline' و 'unsafe-eval' را از CSP حذف کرده و به‌جای آن از nonce/hash استفاده کنید.",
    },
    "TLS_WEAK_PROTOCOL": {
        "name_en": "Outdated TLS Protocol Supported",
        "name_fa": "پشتیبانی از نسخه‌ی قدیمی TLS",
        "owasp": "A02:2021 – Cryptographic Failures",
        "cwe": "CWE-327",
        "remediation_en": "Disable SSLv3/TLS 1.0/TLS 1.1 on the server; only allow TLS 1.2+.",
        "remediation_fa": "SSLv3/TLS 1.0/TLS 1.1 را در سرور غیرفعال کرده و فقط TLS 1.2 به بالا را مجاز کنید.",
    },
    "SECRET_EXPOSURE": {
        "name_en": "Possible Exposed API Key / Secret",
        "name_fa": "احتمال افشای API Key / Secret",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-798",
        "remediation_en": "Remove hardcoded secrets from client-side code; use server-side proxies/env vars instead.",
        "remediation_fa": "Secret های hardcode شده را از کد سمت کلاینت حذف کرده و از پروکسی سمت سرور/متغیر محیطی استفاده کنید.",
    },
    "ROBOTS_DISCLOSURE": {
        "name_en": "Sensitive Path Disclosed via robots.txt",
        "name_fa": "افشای مسیر حساس از طریق robots.txt",
        "owasp": "A01:2021 – Broken Access Control",
        "cwe": "CWE-200",
        "remediation_en": "Do not rely on robots.txt to hide sensitive paths; enforce real access control instead.",
        "remediation_fa": "برای مخفی‌کردن مسیرهای حساس به robots.txt تکیه نکنید؛ کنترل دسترسی واقعی اعمال کنید.",
    },
    "OPEN_PORT": {
        "name_en": "Open Network Port",
        "name_fa": "پورت شبکه‌ی باز",
        "owasp": "A05:2021 – Security Misconfiguration",
        "cwe": "CWE-668",
        "remediation_en": "Close unnecessary ports at the firewall; restrict admin/DB ports to internal networks or VPN only.",
        "remediation_fa": "پورت‌های غیرضروری را در فایروال ببندید؛ پورت‌های مدیریتی/دیتابیس را فقط به شبکه‌ی داخلی یا VPN محدود کنید.",
    },
    "KNOWN_CVE": {
        "name_en": "Known CVE (Version Match)",
        "name_fa": "CVE شناخته‌شده (تطبیق نسخه)",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
        "cwe": "CWE-1104",
        "remediation_en": "Update the affected component to a patched version; review the linked CVE for details.",
        "remediation_fa": "کامپوننت متأثر را به نسخه‌ی patch‌شده به‌روزرسانی کنید؛ برای جزئیات، CVE مرتبط را بررسی کنید.",
    },
}


def get_vuln_info(vuln_type: str) -> Dict:
    """بازگرداندن اطلاعات طبقه‌بندی یک نوع آسیب‌پذیری (یا مقدار پیش‌فرض عمومی)."""
    return VULN_INFO.get(vuln_type, {
        "name_en": "General Finding",
        "name_fa": "یافته‌ی عمومی",
        "owasp": "-",
        "cwe": "-",
        "remediation_en": "-",
        "remediation_fa": "-",
    })
