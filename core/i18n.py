# -*- coding: utf-8 -*-
"""
i18n.py
=========
سیستم مرکزی ترجمه‌ی رابط کاربری. تمام متن‌های ثابت UI (منو، تب‌ها،
دکمه‌ها، برچسب‌ها، هدر جدول‌ها) از این فایل خوانده می‌شوند تا با تغییر
زبان از تب «تنظیمات»، کل رابط کاربری بین انگلیسی و فارسی سوییچ کند.

نکته: محتوای «یافته‌ها»ی اسکن (عنوان آسیب‌پذیری، توضیح، evidence) و
پیام‌های لحظه‌ای لاگ اسکن عمداً همیشه دوزبانه (EN | FA) در یک رشته
باقی می‌مانند، چون این خروجی معمولاً برای گزارش/اشتراک‌گذاری استفاده
می‌شود و داشتن هر دو زبان همزمان در آن‌جا مفیدتر از حذف یکی است.
"""

STRINGS = {
    # ---------- عمومی ----------
    "app_title": {"en": "🛡  Web Security Scanner", "fa": "🛡  اسکنر امنیت وب"},
    "status_ready": {"en": "Ready", "fa": "آماده"},

    # ---------- تب‌ها ----------
    "tab_target": {"en": "🎯 Target", "fa": "🎯 هدف"},
    "tab_scanner": {"en": "🔍 Scanner", "fa": "🔍 اسکنر"},
    "tab_sqli": {"en": "🧬 SQLi", "fa": "🧬 تشخیص SQLi"},
    "tab_recon": {"en": "📁 Recon", "fa": "📁 شناسایی"},
    "tab_settings": {"en": "⚙️ Settings", "fa": "⚙️ تنظیمات"},
    "tab_logs": {"en": "📜 Logs", "fa": "📜 لاگ‌ها"},
    "tab_report": {"en": "📊 Report", "fa": "📊 گزارش"},

    # ---------- منو ----------
    "menu_file": {"en": "File", "fa": "فایل"},
    "menu_scan": {"en": "Scan", "fa": "اسکن"},
    "menu_tools": {"en": "Tools", "fa": "ابزارها"},
    "menu_report": {"en": "Report", "fa": "گزارش"},
    "menu_help": {"en": "Help", "fa": "راهنما"},

    "action_save_settings": {"en": "Save Settings...", "fa": "ذخیره تنظیمات..."},
    "action_load_settings": {"en": "Load Settings...", "fa": "بارگذاری تنظیمات..."},
    "action_exit": {"en": "Exit", "fa": "خروج"},
    "action_start_scan": {"en": "Start Full Scan", "fa": "شروع اسکن کامل"},
    "action_stop_scan": {"en": "Stop Current Scan", "fa": "توقف اسکن جاری"},
    "action_goto_sqli": {"en": "SQL Injection Detector", "fa": "تشخیص SQL Injection"},
    "action_goto_recon": {"en": "Path / Subdomain Recon", "fa": "شناسایی مسیر / زیردامنه"},
    "action_export_html": {"en": "Export HTML", "fa": "خروجی HTML"},
    "action_export_pdf": {"en": "Export PDF", "fa": "خروجی PDF"},
    "action_export_json": {"en": "Export JSON", "fa": "خروجی JSON"},
    "action_scope_notice": {"en": "Scope && Legal Notice", "fa": "محدوده و هشدار قانونی"},

    "scope_notice_title": {"en": "Scope & Legal Notice", "fa": "محدوده و هشدار قانونی"},
    "scope_notice_text": {
        "en": (
            "This tool is DETECTION-ONLY: it identifies likely vulnerabilities "
            "(SQLi, XSS, LFI, headers, cookies, CORS, redirects, TLS) but never "
            "extracts/dumps data, bypasses WAFs, or brute-forces credentials.\n\n"
            "Use only on systems you own or are explicitly authorized to test."
        ),
        "fa": (
            "این ابزار فقط «تشخیصی» است: آسیب‌پذیری‌های محتمل (SQLi، XSS، LFI، "
            "هدرها، کوکی‌ها، CORS، ریدایرکت، TLS) را شناسایی می‌کند اما هرگز داده "
            "استخراج/دامپ نمی‌کند، WAF دور نمی‌زند و پسورد بروت‌فورس نمی‌کند.\n\n"
            "فقط روی سامانه‌های متعلق به خود یا دارای مجوز صریح استفاده کنید."
        ),
    },

    "log_app_started": {
        "en": "Application started. This tool is detection-only and never exploits or extracts real data.",
        "fa": "برنامه با موفقیت راه‌اندازی شد. این ابزار فقط جنبه‌ی تشخیصی دارد و اقدام به بهره‌برداری یا استخراج داده نمی‌کند.",
    },

    # ---------- تب هدف (Target) ----------
    "target_header": {"en": "🎯  Target Configuration", "fa": "🎯  تنظیمات هدف"},
    "target_group_address": {"en": "Target Address", "fa": "آدرس هدف"},
    "target_url_label": {"en": "Target URL:", "fa": "URL هدف:"},
    "target_ssl_checkbox": {"en": "Ignore SSL Certificate Errors", "fa": "نادیده گرفتن خطاهای گواهی SSL"},
    "target_group_headers": {"en": "Custom HTTP Headers", "fa": "هدرهای سفارشی HTTP"},
    "target_extra_headers_label": {"en": "Other Headers:", "fa": "سایر هدرها:"},
    "target_group_proxy": {
        "en": "Proxy (optional - for manual review via Burp Suite / OWASP ZAP)",
        "fa": "پروکسی (اختیاری - برای بازبینی دستی با Burp Suite یا OWASP ZAP)",
    },
    "target_proxy_enable": {"en": "Enable Proxy", "fa": "فعال‌سازی پروکسی"},
    "target_proxy_host": {"en": "Proxy Host:", "fa": "آدرس پروکسی:"},
    "target_proxy_port": {"en": "Proxy Port:", "fa": "پورت پروکسی:"},
    "target_proxy_hint": {
        "en": "Tip: default port is 8080 for Burp Suite and 8080/8081 for OWASP ZAP.",
        "fa": "نکته: پورت پیش‌فرض BurpSuite برابر 8080 و OWASP ZAP برابر 8080/8081 است.",
    },
    "target_apply_btn": {"en": "Apply & Save", "fa": "اعمال و ذخیره تنظیمات هدف"},
    "target_log_invalid_url": {"en": "Please enter a valid target URL.", "fa": "لطفاً یک URL هدف معتبر وارد کنید."},
    "target_log_invalid_scheme": {
        "en": "Target URL must start with http:// or https://.",
        "fa": "آدرس هدف باید با http:// یا https:// شروع شود.",
    },
    "target_log_applied": {"en": "Target settings applied:", "fa": "تنظیمات هدف اعمال شد:"},
    "target_log_proxy_enabled": {"en": "Proxy enabled:", "fa": "پروکسی فعال است:"},

    # ---------- تب اسکنر ----------
    "scanner_header": {"en": "🔍  Vulnerability Scanner", "fa": "🔍  اسکنر آسیب‌پذیری"},
    "scanner_group_checks": {"en": "Checks to Run", "fa": "بررسی‌های قابل‌اجرا"},
    "scanner_profile_label": {"en": "Scan Profile:", "fa": "پروفایل اسکن:"},
    "scanner_profile_quick": {"en": "⚡ Quick (fast, single-request checks)", "fa": "⚡ سریع (چک‌های تک‌درخواستی)"},
    "scanner_profile_standard": {"en": "🛡 Standard (balanced, default)", "fa": "🛡 استاندارد (متعادل، پیش‌فرض)"},
    "scanner_profile_full": {"en": "🔬 Full (all checks, slower)", "fa": "🔬 کامل (همه‌ی چک‌ها، کندتر)"},
    "scanner_profile_custom": {"en": "⚙ Custom (manual selection)", "fa": "⚙ سفارشی (انتخاب دستی)"},
    "scanner_start_btn": {"en": "▶ Start Scan", "fa": "▶ شروع اسکن"},
    "scanner_stop_btn": {"en": "⏹ Stop", "fa": "⏹ توقف"},
    "scanner_select_all_btn": {"en": "Select All", "fa": "انتخاب همه"},
    "scanner_select_none_btn": {"en": "Select None", "fa": "لغو انتخاب همه"},
    "scanner_info_label": {
        "en": "This scanner is detection-only: it never extracts or dumps real data.",
        "fa": "این اسکنر صرفاً تشخیصی است و هیچ داده‌ی واقعی استخراج یا دامپ نمی‌کند.",
    },
    "scanner_log_invalid_url": {
        "en": "Set a valid target URL in the Target tab first.",
        "fa": "ابتدا یک URL هدف معتبر را در تب «هدف» تنظیم و اعمال کنید.",
    },
    "scanner_log_select_check": {"en": "Select at least one check.", "fa": "حداقل یک نوع بررسی را انتخاب کنید."},
    "scanner_log_finished_ok": {"en": "Scan completed.", "fa": "اسکن کامل شد."},
    "scanner_log_finished_bad": {"en": "Scan stopped/errored.", "fa": "اسکن متوقف یا با خطا مواجه شد."},

    "check_headers": {"en": "Security Headers", "fa": "هدرهای امنیتی"},
    "check_sqli": {"en": "SQL Injection (Detection)", "fa": "تشخیص SQL Injection"},
    "check_xss": {"en": "Cross-Site Scripting (XSS)", "fa": "تشخیص XSS"},
    "check_lfi": {"en": "LFI / Path Traversal", "fa": "تشخیص LFI"},
    "check_cookies": {"en": "Insecure Cookies", "fa": "کوکی‌های ناامن"},
    "check_cors": {"en": "CORS Misconfiguration", "fa": "پیکربندی نادرست CORS"},
    "check_redirect": {"en": "Open Redirect", "fa": "تغییرمسیر باز"},
    "check_mixed": {"en": "Mixed Content", "fa": "محتوای مختلط"},
    "check_tls": {"en": "TLS Certificate", "fa": "گواهی TLS"},
    "check_forms": {"en": "Form Discovery & Testing", "fa": "کشف و تست فرم‌ها"},
    "check_fingerprint": {"en": "Technology Fingerprint", "fa": "فینگرپرینت تکنولوژی"},
    "check_http_methods": {"en": "Dangerous HTTP Methods", "fa": "متدهای خطرناک HTTP"},
    "check_dir_listing": {"en": "Directory Listing", "fa": "لیست‌گیری دایرکتوری"},
    "check_https_redirect": {"en": "HTTP→HTTPS Redirect", "fa": "ریدایرکت HTTP به HTTPS"},
    "check_error_disclosure": {"en": "Verbose Error Disclosure", "fa": "افشای خطای فنی"},
    "check_csp_quality": {"en": "CSP Quality (unsafe-inline/eval)", "fa": "کیفیت CSP"},
    "check_tls_weak": {"en": "Outdated TLS Protocols", "fa": "نسخه‌ی قدیمی TLS"},
    "check_secrets": {"en": "Secret/API Key Exposure in JS", "fa": "افشای Secret/API Key در JS"},
    "check_robots": {"en": "robots.txt Disclosure", "fa": "افشای robots.txt"},

    "col_finding": {"en": "Finding", "fa": "یافته"},
    "col_severity": {"en": "Severity", "fa": "شدت"},
    "col_type": {"en": "Type", "fa": "نوع آسیب‌پذیری"},
    "col_description": {"en": "Description", "fa": "توضیحات"},
    "col_evidence": {"en": "Evidence", "fa": "شاهد"},
    "col_category": {"en": "Category", "fa": "دسته‌بندی"},

    # ---------- تب SQLi ----------
    "sqli_header": {"en": "🧬  SQL Injection Detector", "fa": "🧬  تشخیص‌گر SQL Injection"},
    "sqli_info_label": {
        "en": "⚠️ Detection-only: identifies likely SQLi, never extracts or dumps database data.\n"
              "Set a target URL with a GET parameter (e.g. ?id=1) in the Target tab first.",
        "fa": "⚠️ فقط تشخیصی: احتمال SQLi را شناسایی می‌کند و هیچ داده‌ای از دیتابیس استخراج/دامپ نمی‌کند.\n"
              "قبل از اجرا، URL هدف را با پارامتر GET (مانند ?id=1) در تب «هدف» تنظیم کنید.",
    },
    "sqli_start_btn": {"en": "▶ Start Detection", "fa": "▶ شروع تشخیص"},
    "sqli_log_finished_ok": {"en": "SQLi detection completed.", "fa": "تشخیص SQLi کامل شد."},
    "sqli_log_finished_bad": {"en": "SQLi detection stopped/errored.", "fa": "تشخیص SQLi متوقف یا با خطا مواجه شد."},

    # ---------- تب Recon ----------
    "recon_header": {"en": "📁  Recon: Paths & Subdomains", "fa": "📁  شناسایی مسیر و زیردامنه"},
    "recon_notice": {
        "en": "Only discovers common/public paths and subdomains. Password/login brute-force is "
              "intentionally NOT implemented (that's an attack tool, not a diagnostic one).",
        "fa": "فقط مسیرها و زیردامنه‌های رایج و عمومی را شناسایی می‌کند. قابلیت Brute-Force پسورد/فرم "
              "ورود عمداً پیاده‌سازی نشده (آن یک ابزار حمله است، نه تشخیصی).",
    },
    "recon_group_type": {"en": "Discovery Type", "fa": "نوع شناسایی"},
    "recon_paths_radio": {"en": "Directory Discovery", "fa": "شناسایی مسیرهای رایج"},
    "recon_subdomains_radio": {"en": "Subdomain Discovery", "fa": "شناسایی زیردامنه‌های رایج"},
    "recon_crawl_radio": {"en": "Site Crawl (list pages)", "fa": "خزیدن سایت (لیست صفحات)"},
    "recon_ports_radio": {"en": "Port Scan", "fa": "اسکن پورت"},
    "recon_ports_options_group": {"en": "Port Scan Options", "fa": "گزینه‌های اسکن پورت"},
    "recon_ports_common": {"en": "Common Ports (~30)", "fa": "پورت‌های رایج (~۳۰)"},
    "recon_ports_custom": {"en": "Custom Range:", "fa": "بازه‌ی سفارشی:"},
    "recon_ports_invalid_range": {"en": "Invalid port range", "fa": "بازه‌ی پورت نامعتبر"},
    "recon_nmap_radio": {"en": "Nmap Scan (accurate)", "fa": "اسکن Nmap (دقیق)"},
    "recon_nmap_options_group": {"en": "Nmap Options", "fa": "گزینه‌های Nmap"},
    "recon_nmap_version_detection": {"en": "Service/Version Detection (-sV)", "fa": "تشخیص سرویس/نسخه (-sV)"},
    "recon_nmap_available": {"en": "✓ nmap detected on this system", "fa": "✓ nmap روی این سیستم شناسایی شد"},
    "recon_nmap_unavailable": {
        "en": "✗ nmap not found — install it to use this mode",
        "fa": "✗ nmap یافت نشد — برای استفاده از این حالت نصبش کنید",
    },
    "recon_nmap_unavailable_log": {
        "en": "nmap is not installed on this system. Install it: Windows→nmap.org | "
              "macOS→brew install nmap | Linux→sudo apt install nmap",
        "fa": "nmap روی این سیستم نصب نیست. نصب: ویندوز→nmap.org | مک→brew install nmap | "
              "لینوکس→sudo apt install nmap",
    },
    "recon_start_btn": {"en": "▶ Start", "fa": "▶ شروع شناسایی"},
    "recon_log_finished_ok": {"en": "Recon completed.", "fa": "شناسایی کامل شد."},
    "recon_log_finished_bad": {"en": "Recon stopped/errored.", "fa": "شناسایی متوقف یا با خطا مواجه شد."},

    # ---------- تب تنظیمات ----------
    "settings_header": {"en": "⚙️  Scan Settings", "fa": "⚙️  تنظیمات اجرای اسکن"},
    "settings_group_exec": {"en": "Execution Settings", "fa": "تنظیمات اجرای اسکن"},
    "settings_delay_label": {"en": "Delay Between Requests:", "fa": "تاخیر بین درخواست‌ها:"},
    "settings_threads_label": {"en": "Concurrent Threads:", "fa": "تعداد تردهای همزمان:"},
    "settings_timeout_label": {"en": "Request Timeout:", "fa": "تایم‌اوت درخواست:"},
    "settings_apply_btn": {"en": "Apply", "fa": "اعمال تنظیمات"},
    "settings_save_btn": {"en": "Save to JSON...", "fa": "ذخیره در فایل JSON..."},
    "settings_load_btn": {"en": "Load from JSON...", "fa": "بارگذاری از فایل JSON..."},
    "settings_group_lang": {"en": "Language", "fa": "زبان"},
    "settings_lang_label": {"en": "Interface Language:", "fa": "زبان رابط کاربری:"},
    "settings_lang_en": {"en": "English", "fa": "انگلیسی"},
    "settings_lang_fa": {"en": "Persian (فارسی)", "fa": "فارسی"},
    "settings_log_applied": {"en": "Scan settings applied.", "fa": "تنظیمات اجرای اسکن اعمال شد."},
    "settings_log_saved": {"en": "Settings saved to", "fa": "تنظیمات ذخیره شد در"},
    "settings_log_loaded": {"en": "Settings loaded from", "fa": "تنظیمات بارگذاری شد از"},
    "settings_log_lang_changed": {"en": "Interface language switched to", "fa": "زبان رابط کاربری تغییر کرد به"},
    "settings_cve_group": {"en": "Vulnerability Intelligence", "fa": "اطلاعات آسیب‌پذیری"},
    "settings_cve_checkbox": {"en": "Enable CVE Lookup (queries public NVD database)", "fa": "فعال‌سازی جست‌وجوی CVE (پرس‌وجو از دیتابیس عمومی NVD)"},
    "settings_cve_hint": {
        "en": "When enabled, detected software versions (via nmap/fingerprint) are checked against "
              "public NVD records. Adds network delay (~6s per lookup) due to rate limiting.",
        "fa": "در صورت فعال بودن، نسخه‌های نرم‌افزاری شناسایی‌شده (از طریق nmap/fingerprint) با رکوردهای "
              "عمومی NVD تطبیق داده می‌شوند. به دلیل rate limit، حدود ۶ ثانیه تاخیر به هر جست‌وجو اضافه می‌کند.",
    },

    # ---------- تب تاریخچه ----------
    "tab_history": {"en": "🕘 History", "fa": "🕘 تاریخچه"},
    "history_header": {"en": "🕘  Scan History", "fa": "🕘  تاریخچه‌ی اسکن‌ها"},
    "history_hint": {
        "en": "Scans saved from the Report tab appear here. Select two scans and click Compare to see what changed.",
        "fa": "اسکن‌های ذخیره‌شده از تب گزارش این‌جا نمایش داده می‌شوند. دو اسکن را انتخاب و روی مقایسه کلیک کنید.",
    },
    "history_col_target": {"en": "Target", "fa": "هدف"},
    "history_col_time": {"en": "Date/Time", "fa": "تاریخ/زمان"},
    "history_col_count": {"en": "Findings", "fa": "تعداد یافته"},
    "history_refresh_btn": {"en": "Refresh", "fa": "بروزرسانی"},
    "history_compare_btn": {"en": "Compare Selected (2)", "fa": "مقایسه‌ی انتخاب‌شده‌ها (۲ مورد)"},
    "history_delete_btn": {"en": "Delete Selected", "fa": "حذف انتخاب‌شده‌ها"},
    "history_compare_group": {"en": "Comparison Result", "fa": "نتیجه‌ی مقایسه"},
    "history_compare_status": {"en": "Status", "fa": "وضعیت"},
    "history_compare_new": {"en": "New", "fa": "جدید"},
    "history_compare_fixed": {"en": "Fixed", "fa": "رفع‌شده"},
    "history_compare_persisting": {"en": "Persisting", "fa": "باقی‌مانده"},
    "history_select_two": {"en": "Select exactly 2 scans to compare.", "fa": "دقیقاً ۲ اسکن برای مقایسه انتخاب کنید."},

    # ---------- گزارش: ریسک اسکور و وضعیت یافته‌ها ----------
    "report_risk_score_label": {"en": "Risk Score:", "fa": "امتیاز ریسک:"},
    "report_save_history_btn": {"en": "Save to History", "fa": "ذخیره در تاریخچه"},
    "report_save_history_log": {"en": "Scan saved to history.", "fa": "اسکن در تاریخچه ذخیره شد."},
    "report_save_history_empty": {"en": "No findings to save.", "fa": "یافته‌ای برای ذخیره وجود ندارد."},
    "col_status": {"en": "Status", "fa": "وضعیت"},
    "status_open": {"en": "Open", "fa": "باز"},
    "status_confirmed": {"en": "Confirmed", "fa": "تایید شده"},
    "status_false_positive": {"en": "False Positive", "fa": "مثبت کاذب"},
    "status_fixed": {"en": "Fixed", "fa": "رفع شده"},

    # ---------- تب لاگ‌ها ----------
    "logs_header": {"en": "📜  Live Log", "fa": "📜  لاگ زنده"},
    "logs_clear_btn": {"en": "Clear Log", "fa": "پاک کردن لاگ"},
    "logs_save_btn": {"en": "Save to File", "fa": "ذخیره لاگ در فایل"},

    # ---------- تب گزارش ----------
    "report_header": {"en": "📊  Report", "fa": "📊  گزارش"},
    "report_summary_prefix": {"en": "Findings:", "fa": "تعداد یافته‌ها:"},
    "report_export_html_btn": {"en": "Export HTML", "fa": "خروجی HTML"},
    "report_export_pdf_btn": {"en": "Export PDF", "fa": "خروجی PDF"},
    "report_export_json_btn": {"en": "Export JSON", "fa": "خروجی JSON"},
    "report_clear_btn": {"en": "Clear Findings", "fa": "پاک‌کردن یافته‌ها"},
    "report_empty_title": {"en": "Empty Report", "fa": "گزارش خالی"},
    "report_empty_text": {"en": "No findings recorded yet.", "fa": "هنوز هیچ یافته‌ای ثبت نشده است."},
    "report_log_cleared": {"en": "Report findings cleared.", "fa": "لیست یافته‌های گزارش پاک شد."},
    "col_owasp": {"en": "OWASP Category", "fa": "دسته‌بندی OWASP"},
    "col_cwe": {"en": "CWE ID", "fa": "شناسه CWE"},
}


def tr(key: str, lang: str) -> str:
    """
    بازگرداندن متن ترجمه‌شده برای یک کلید مشخص در زبان داده‌شده.

    Args:
        key: کلید متن در دیکشنری STRINGS.
        lang: "en" یا "fa".

    Returns:
        متن ترجمه‌شده؛ اگر کلید پیدا نشود خودِ کلید بازگردانده می‌شود.
    """
    entry = STRINGS.get(key)
    if entry is None:
        return key
    return entry.get(lang, entry.get("en", key))
