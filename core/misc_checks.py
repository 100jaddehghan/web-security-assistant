# -*- coding: utf-8 -*-
"""
misc_checks.py
================
مجموعه‌ای از بررسی‌های تشخیصی سریع و کاملاً غیرتهاجمی که هرکدام فقط با
یک یا چند درخواست HTTP معمولی (یا بررسی گواهی TLS) قابل انجام‌اند:

    - insecure_cookies : کوکی‌های بدون HttpOnly / Secure / SameSite
    - cors_misconfig    : ترکیب خطرناک Access-Control-Allow-Origin: *
                           با Access-Control-Allow-Credentials: true
    - open_redirect      : بررسی این‌که آیا یک پارامتر ریدایرکت، کاربر را
                           به دامنه‌ی دلخواه مهاجم هدایت می‌کند یا نه
    - mixed_content      : بارگذاری منابع HTTP داخل صفحه‌ی HTTPS
    - tls_info           : بررسی تاریخ انقضای گواهی TLS
"""

import re
import ssl
import socket
from datetime import datetime
from typing import List, Dict
from urllib.parse import urlparse, urljoin

from core.utils import build_session, ScanSession, url_origin, get_request_timeout
from core.vuln_classification import bi, get_vuln_info
from core.sqli_detector import _set_query_param, _get_params  # noqa: reuse helpers


def check_insecure_cookies(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی وجود ویژگی‌های HttpOnly / Secure / SameSite روی کوکی‌های پاسخ."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    resp = session.get(url, timeout=timeout)

    findings = []
    vuln_info = get_vuln_info("INSECURE_COOKIE")

    for cookie in resp.cookies:
        missing = []
        attributes = {name.lower() for name in cookie._rest}
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if not cookie.secure:
            missing.append("Secure")
        if "samesite" not in attributes:
            missing.append("SameSite")

        if missing:
            findings.append({
                "title": bi(
                    f"Cookie '{cookie.name}' missing: {', '.join(missing)}",
                    f"کوکی '{cookie.name}' فاقد: {', '.join(missing)}",
                ),
                "severity": "Medium" if "HttpOnly" in missing or "Secure" in missing else "Low",
                "description": bi(
                    f"This cookie is missing recommended security attributes: {', '.join(missing)}.",
                    f"این کوکی فاقد ویژگی‌های امنیتی توصیه‌شده است: {', '.join(missing)}.",
                ),
                "evidence": f"Set-Cookie: {cookie.name}=... (missing: {', '.join(missing)})",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "INSECURE_COOKIE",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback(f"کوکی '{cookie.name}' فاقد {', '.join(missing)} است.", "WARNING")

    if not findings and log_callback:
        log_callback("هیچ کوکی ناامنی یافت نشد (یا سایت کوکی‌ای تنظیم نکرد).", "INFO")

    return findings


def check_cors_misconfig(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی ترکیب خطرناک هدرهای CORS."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    # ارسال هدر Origin دلخواه برای مشاهده‌ی رفتار سرور در بازتاب آن
    probe_origin = "https://attacker-controlled-origin.example"
    resp = session.get(url, timeout=timeout, headers={"Origin": probe_origin})

    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

    findings = []
    vuln_info = get_vuln_info("CORS_MISCONFIG")

    if acao == probe_origin and acac == "true":
        findings.append({
            "title": bi(
                "Dangerous CORS Configuration (reflected origin + credentials)",
                "پیکربندی خطرناک CORS (Origin بازتابی + Credentials)",
            ),
            "severity": "High",
            "description": bi(
                f"The server reflects the test Origin ('{acao}') while also allowing "
                "credentials. Verify whether authenticated responses are exposed to arbitrary origins.",
                f"سرور Origin آزمایشی ('{acao}') را مجاز/بازتاب می‌کند و هم‌زمان Credentials را "
                "نیز مجاز می‌داند؛ دسترسی Originهای دلخواه به پاسخ احراز‌هویت‌شده را بررسی کنید.",
            ),
            "evidence": (
                f"GET {url}  Origin:{probe_origin}  -> "
                f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}"
            ),
            "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
            "vuln_type": "CORS_MISCONFIG",
            "owasp": vuln_info["owasp"],
            "cwe": vuln_info["cwe"],
            "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
        })
        if log_callback:
            log_callback("پیکربندی خطرناک CORS شناسایی شد.", "WARNING")
    elif log_callback:
        log_callback("پیکربندی CORS مشکل واضحی نداشت.", "INFO")

    return findings


def check_open_redirect(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی این‌که آیا پارامترهای رایج ریدایرکت، کاربر را به دامنه‌ی دلخواه هدایت می‌کنند."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    params = _get_params(url)
    redirect_param_hints = ("redirect", "url", "next", "return", "returnurl", "dest", "continue")
    candidate_params = [p for p in params if any(h in p.lower() for h in redirect_param_hints)]

    if not candidate_params:
        if log_callback:
            log_callback(
                "پارامتر مرتبط با ریدایرکت (مثل redirect/url/next) در URL یافت نشد.",
                "INFO",
            )
        return []

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    findings = []
    vuln_info = get_vuln_info("OPEN_REDIRECT")
    probe_domain = "attacker-controlled-domain.example"

    for param in candidate_params:
        try:
            test_url = _set_query_param(url, param, f"https://{probe_domain}/")
            resp = session.get(test_url, timeout=timeout, allow_redirects=False)
            location = resp.headers.get("Location", "")

            if probe_domain in location:
                findings.append({
                    "title": bi(
                        f"Open Redirect in parameter '{param}'",
                        f"تغییرمسیر باز (Open Redirect) در پارامتر '{param}'",
                    ),
                    "severity": "Medium",
                    "description": bi(
                        f"Setting '{param}' to an external URL caused the server to "
                        f"redirect (HTTP {resp.status_code}) to that external domain.",
                        f"تنظیم پارامتر '{param}' روی یک URL خارجی باعث شد سرور "
                        f"(HTTP {resp.status_code}) به همان دامنه‌ی خارجی ریدایرکت کند.",
                    ),
                    "evidence": f"GET {test_url} -> Location: {location}",
                    "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                    "vuln_type": "OPEN_REDIRECT",
                    "owasp": vuln_info["owasp"],
                    "cwe": vuln_info["cwe"],
                    "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                })
                if log_callback:
                    log_callback(f"Open Redirect در پارامتر '{param}' یافت شد.", "WARNING")
        except Exception as exc:  # noqa: BLE001
            if log_callback:
                log_callback(f"خطا در تست Open Redirect روی '{param}': {exc}", "ERROR")

    return findings


def check_mixed_content(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی بارگذاری منابع HTTP در یک صفحه‌ی HTTPS."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    if not url.startswith("https://"):
        if log_callback:
            log_callback("هدف روی HTTPS نیست؛ بررسی Mixed Content رد شد.", "INFO")
        return []

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    resp = session.get(url, timeout=timeout)

    http_refs = set(re.findall(r'(?:src|href)=["\']http://[^"\']+', resp.text, re.IGNORECASE))

    findings = []
    vuln_info = get_vuln_info("MIXED_CONTENT")
    if http_refs:
        sample = "; ".join(list(http_refs)[:5])
        findings.append({
            "title": bi(
                f"Mixed Content Detected ({len(http_refs)} resource(s))",
                f"محتوای مختلط شناسایی شد ({len(http_refs)} منبع)",
            ),
            "severity": "Medium",
            "description": bi(
                "The HTTPS page loads one or more resources over plain HTTP, "
                "which can be intercepted or tampered with on the network.",
                "صفحه‌ی HTTPS یک یا چند منبع را از طریق HTTP ساده بارگذاری می‌کند "
                "که می‌تواند در شبکه رهگیری یا دستکاری شود.",
            ),
            "evidence": sample,
            "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
            "vuln_type": "MIXED_CONTENT",
            "owasp": vuln_info["owasp"],
            "cwe": vuln_info["cwe"],
            "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
        })
        if log_callback:
            log_callback(f"{len(http_refs)} منبع HTTP در صفحه‌ی HTTPS یافت شد.", "WARNING")
    elif log_callback:
        log_callback("محتوای مختلطی یافت نشد.", "INFO")

    return findings


def check_tls_certificate(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی تاریخ انقضای گواهی TLS سرور هدف."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    parsed = urlparse(url)
    if parsed.scheme != "https":
        if log_callback:
            log_callback("هدف HTTPS نیست؛ بررسی گواهی TLS رد شد.", "INFO")
        return []

    host = parsed.hostname
    port = parsed.port or 443

    findings = []
    vuln_info = get_vuln_info("TLS_ISSUE")

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=get_request_timeout(shared_state)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()

        expiry_str = cert.get("notAfter")
        expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_date - datetime.utcnow()).days

        if log_callback:
            log_callback(f"گواهی TLS تا {days_left} روز دیگر معتبر است.", "INFO")

        if days_left < 0:
            severity, msg_en, msg_fa = "High", "The TLS certificate has already expired.", "گواهی TLS منقضی شده است."
        elif days_left < 15:
            severity, msg_en, msg_fa = (
                "Medium",
                f"The TLS certificate expires very soon ({days_left} day(s) left).",
                f"گواهی TLS به‌زودی منقضی می‌شود (فقط {days_left} روز باقی مانده).",
            )
        else:
            severity, msg_en, msg_fa = None, None, None

        if severity:
            findings.append({
                "title": bi("TLS Certificate Expiry Warning", "هشدار انقضای گواهی TLS"),
                "severity": severity,
                "description": bi(msg_en, msg_fa),
                "evidence": f"Certificate notAfter: {expiry_str}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "TLS_ISSUE",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی گواهی TLS: {exc}", "ERROR")

    return findings


def check_tls_weak_protocols(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    بررسی این‌که آیا سرور هدف هنوز نسخه‌های قدیمی و ناامن TLS
    (TLS 1.0 / TLS 1.1) را می‌پذیرد یا نه. فقط یک handshake آزمایشی
    انجام می‌شود؛ هیچ داده‌ای رد و بدل نمی‌شود.
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    parsed = urlparse(url)
    if parsed.scheme != "https":
        if log_callback:
            log_callback("هدف HTTPS نیست؛ بررسی نسخه‌ی TLS رد شد.", "INFO")
        return []

    host = parsed.hostname
    port = parsed.port or 443
    timeout = get_request_timeout(shared_state)

    findings = []
    vuln_info = get_vuln_info("TLS_WEAK_PROTOCOL")

    # فقط نسخه‌های منسوخ و ناامن را می‌آزماییم (نه SSLv2 که در پایتون مدرن اصلاً پشتیبانی نمی‌شود)
    legacy_protocols = []
    for attr_name in ("TLSv1", "TLSv1_1"):
        proto = getattr(ssl, f"PROTOCOL_{attr_name}", None)
        if proto is not None:
            legacy_protocols.append((attr_name.replace("_", "."), proto))

    for label, proto_const in legacy_protocols:
        try:
            ctx = ssl.SSLContext(proto_const)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    negotiated = ssock.version()

            findings.append({
                "title": bi(
                    f"Server Accepts Outdated Protocol: {negotiated or label}",
                    f"سرور نسخه‌ی قدیمی را می‌پذیرد: {negotiated or label}",
                ),
                "severity": "Medium",
                "description": bi(
                    f"The server successfully completed a handshake using {label}, "
                    "a deprecated and insecure TLS version.",
                    f"سرور با موفقیت handshake را با نسخه‌ی {label} کامل کرد؛ این نسخه "
                    "منسوخ و ناامن است.",
                ),
                "evidence": f"TLS handshake with {label} succeeded against {host}:{port}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "TLS_WEAK_PROTOCOL",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback(f"سرور {label} را می‌پذیرد (ناامن).", "WARNING")

        except (ssl.SSLError, OSError, AttributeError):
            # handshake رد شد یعنی این نسخه پذیرفته نمی‌شود -> خوب است
            if log_callback:
                log_callback(f"سرور {label} را نمی‌پذیرد (مطلوب).", "INFO")

    return findings


def check_csp_quality(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    اگر Content-Security-Policy وجود داشته باشد، بررسی می‌کند که آیا
    شامل دایرکتیوهای پرخطر 'unsafe-inline' یا 'unsafe-eval' هست یا نه
    (که عملاً بخش زیادی از محافظت CSP در برابر XSS را خنثی می‌کنند).
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    resp = session.get(url, timeout=timeout)

    csp = resp.headers.get("Content-Security-Policy")
    findings = []
    vuln_info = get_vuln_info("CSP_WEAK")

    if not csp:
        if log_callback:
            log_callback("هدر CSP وجود ندارد؛ بررسی کیفیت CSP رد شد.", "INFO")
        return []

    risky_directives = [d for d in ("unsafe-inline", "unsafe-eval") if d in csp]
    if risky_directives:
        findings.append({
            "title": bi(
                f"Weak CSP: contains {', '.join(risky_directives)}",
                f"CSP ضعیف: شامل {', '.join(risky_directives)}",
            ),
            "severity": "Medium",
            "description": bi(
                f"The Content-Security-Policy header includes {', '.join(risky_directives)}, "
                "which significantly weakens protection against XSS.",
                f"هدر Content-Security-Policy شامل {', '.join(risky_directives)} است که "
                "محافظت در برابر XSS را به‌شدت ضعیف می‌کند.",
            ),
            "evidence": f"Content-Security-Policy: {csp[:200]}",
            "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
            "vuln_type": "CSP_WEAK",
            "owasp": vuln_info["owasp"],
            "cwe": vuln_info["cwe"],
            "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
        })
        if log_callback:
            log_callback(f"CSP ضعیف شناسایی شد: {', '.join(risky_directives)}", "WARNING")
    elif log_callback:
        log_callback("CSP موجود شامل دایرکتیو پرخطر نیست.", "INFO")

    return findings


def check_http_methods(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی متدهای HTTP فعال روی سرور از طریق یک درخواست OPTIONS ساده."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    findings = []
    vuln_info = get_vuln_info("HTTP_METHODS")
    dangerous_methods = {"PUT", "DELETE", "TRACE", "CONNECT"}

    try:
        resp = session.options(url, timeout=timeout)
        allow_header = resp.headers.get("Allow", "")
        enabled = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
        risky_found = enabled & dangerous_methods

        if risky_found:
            findings.append({
                "title": bi(
                    f"Dangerous HTTP Methods Enabled: {', '.join(sorted(risky_found))}",
                    f"متدهای خطرناک HTTP فعال است: {', '.join(sorted(risky_found))}",
                ),
                "severity": "Medium",
                "description": bi(
                    f"The server's OPTIONS response advertises: {allow_header}. "
                    f"Methods like {', '.join(sorted(risky_found))} are rarely needed "
                    "and increase attack surface.",
                    f"پاسخ OPTIONS سرور این متدها را اعلام می‌کند: {allow_header}. "
                    f"متدهایی مانند {', '.join(sorted(risky_found))} به‌ندرت لازم‌اند و "
                    "سطح حمله را افزایش می‌دهند.",
                ),
                "evidence": f"OPTIONS {url} -> Allow: {allow_header}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "HTTP_METHODS",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback(f"متدهای خطرناک فعال: {', '.join(sorted(risky_found))}", "WARNING")
        elif log_callback:
            log_callback(f"متدهای فعال (بی‌خطر): {allow_header or 'نامشخص'}", "INFO")

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی متدهای HTTP: {exc}", "ERROR")

    return findings


def check_directory_listing(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی فعال‌بودن Directory Listing (autoindex) روی چند مسیر رایج."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    parsed = urlparse(url)
    root_url = f"{parsed.scheme}://{parsed.netloc}/"

    candidate_dirs = ["images/", "uploads/", "assets/", "backup/", "files/", "static/"]
    listing_signatures = ("Index of /", "<title>Index of", "Directory listing for")

    findings = []
    vuln_info = get_vuln_info("DIR_LISTING")

    for directory in candidate_dirs:
        try:
            target = root_url + directory
            resp = session.get(target, timeout=timeout)
            if resp.status_code == 200 and any(sig in resp.text for sig in listing_signatures):
                findings.append({
                    "title": bi(
                        f"Directory Listing Enabled: /{directory}",
                        f"لیست‌گیری دایرکتوری فعال است: /{directory}",
                    ),
                    "severity": "Medium",
                    "description": bi(
                        f"The path '/{directory}' returns a browsable directory index, "
                        "exposing the file structure to visitors.",
                        f"مسیر '/{directory}' یک لیست قابل‌مرور از فایل‌ها را نشان می‌دهد و "
                        "ساختار فایل‌ها را به بازدیدکنندگان افشا می‌کند.",
                    ),
                    "evidence": f"GET {target} -> directory listing signature found",
                    "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                    "vuln_type": "DIR_LISTING",
                    "owasp": vuln_info["owasp"],
                    "cwe": vuln_info["cwe"],
                    "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                })
                if log_callback:
                    log_callback(f"Directory Listing فعال است در /{directory}", "WARNING")
        except Exception as exc:  # noqa: BLE001
            if log_callback:
                log_callback(f"خطا در بررسی '/{directory}': {exc}", "ERROR")

    if not findings and log_callback:
        log_callback("Directory Listing در مسیرهای بررسی‌شده یافت نشد.", "INFO")

    return findings


def check_https_redirect(shared_state: dict, log_callback=None) -> List[Dict]:
    """بررسی این‌که آیا نسخه‌ی HTTP سایت به HTTPS ریدایرکت می‌شود یا نه."""
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    scheme, host, port = url_origin(url)
    if scheme != "https" or port != 443:
        return []

    parsed = urlparse(url)
    authority = f"[{host}]" if ":" in host else host
    http_url = f"http://{authority}{parsed.path or '/'}"
    timeout = get_request_timeout(shared_state)
    findings = []
    vuln_info = get_vuln_info("HTTPS_REDIRECT")

    try:
        # Check the first hop using a fresh session without target credentials.
        with ScanSession(http_url, shared_state.get("_cancelled")) as session:
            session.trust_env = False
            session.proxies.update(shared_state.get("proxy") or {})
            with session.get(http_url, timeout=timeout, allow_redirects=False, stream=True) as resp:
                location = resp.headers.get("Location", "") if resp.is_redirect else ""
                final_scheme = urlparse(urljoin(http_url, location)).scheme
                status = resp.status_code
                location_display = location or "-"

        if final_scheme != "https":
            findings.append({
                "title": bi("Missing HTTP → HTTPS Redirect", "نبود ریدایرکت HTTP به HTTPS"),
                "severity": "Medium",
                "description": bi(
                    f"Requesting '{http_url}' did not redirect to HTTPS "
                    f"(first-hop scheme: {final_scheme}). Traffic may be sent unencrypted.",
                    f"درخواست '{http_url}' به HTTPS ریدایرکت نشد (scheme نهایی: {final_scheme}). "
                    "ترافیک ممکن است رمزنگاری‌نشده ارسال شود.",
                ),
                "evidence": f"GET {http_url} -> HTTP {status}; Location: {location_display}",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "HTTPS_REDIRECT",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback("HTTP به HTTPS ریدایرکت نمی‌شود.", "WARNING")
        elif log_callback:
            log_callback("HTTP به‌درستی به HTTPS ریدایرکت می‌شود.", "INFO")

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی ریدایرکت HTTPS: {exc}", "ERROR")

    return findings


def check_error_disclosure(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    بررسی افشای اطلاعات فنی (Stack Trace، مسیر فایل سرور، نسخه‌ی فریم‌ورک)
    با درخواست یک مسیر ناموجود عمداً بدشکل و بررسی الگوهای رایج خطای
    verbose در پاسخ.
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    parsed = urlparse(url)
    probe_url = f"{parsed.scheme}://{parsed.netloc}/__nonexistent_diag_probe__%00/"

    # امضاهای رایج پیام خطای verbose در فریم‌ورک‌های محبوب (بدون افشای مسیر واقعی سیستم کاربر)
    error_signatures = [
        "traceback (most recent call last)",
        "at System.",
        "stack trace:",
        "fatal error:",
        "warning: include(",
        "django.core.exceptions",
        "org.springframework",
        "unhandled exception",
    ]

    findings = []
    vuln_info = get_vuln_info("ERROR_DISCLOSURE")

    try:
        resp = session.get(probe_url, timeout=timeout)
        body_lower = resp.text.lower()
        matched = next((sig for sig in error_signatures if sig in body_lower), None)

        if matched:
            findings.append({
                "title": bi("Verbose Error Message Disclosed", "افشای پیام خطای فنی (Verbose)"),
                "severity": "Medium",
                "description": bi(
                    f"An intentionally malformed request triggered a verbose error page "
                    f"containing a signature similar to '{matched}', which can leak internal details.",
                    f"یک درخواست عمداً بدشکل باعث نمایش یک صفحه‌ی خطای verbose شامل الگویی "
                    f"مشابه '{matched}' شد که می‌تواند جزئیات داخلی سیستم را لو بدهد.",
                ),
                "evidence": f"GET {probe_url} -> HTTP {resp.status_code}, verbose error signature detected",
                "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                "vuln_type": "ERROR_DISCLOSURE",
                "owasp": vuln_info["owasp"],
                "cwe": vuln_info["cwe"],
                "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
            })
            if log_callback:
                log_callback("پیام خطای verbose شناسایی شد.", "WARNING")
        elif log_callback:
            log_callback("نشانه‌ای از افشای خطای verbose یافت نشد.", "INFO")

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی افشای خطا: {exc}", "ERROR")

    return findings


def check_secret_exposure(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    اسکن فایل‌های JavaScript عمومیِ بارگذاری‌شده در صفحه برای الگوهای
    رایج Secret/API Key که سهواً hardcode شده باشند (فقط pattern matching
    روی محتوای عمومی که مرورگر هر بازدیدکننده‌ای هم می‌بیند).
    """
    from bs4 import BeautifulSoup

    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)

    # الگوهای رایج Secret (نام الگو -> regex)؛ فقط برای تشخیص وجود، نه استخراج کامل کلید
    SECRET_PATTERNS = {
        "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
        "Generic API Key Assignment": re.compile(
            r"""(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]""",
            re.IGNORECASE,
        ),
        "Private Key Header": re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    }

    findings = []
    vuln_info = get_vuln_info("SECRET_EXPOSURE")

    try:
        resp = session.get(url, timeout=timeout)
        soup = BeautifulSoup(resp.text, "html.parser")
        script_srcs = [tag["src"] for tag in soup.find_all("script", src=True)]

        # محدودیت سقف تا فشار زیاد به سرور هدف وارد نشود
        for src in script_srcs[:15]:
            js_url = urljoin(resp.url, src)
            try:
                js_resp = session.get(js_url, timeout=timeout)
            except Exception:
                continue

            for pattern_name, pattern in SECRET_PATTERNS.items():
                if pattern.search(js_resp.text):
                    findings.append({
                        "title": bi(
                            f"Possible Exposed Secret in JS: {pattern_name}",
                            f"احتمال افشای Secret در فایل JS: {pattern_name}",
                        ),
                        "severity": "High",
                        "description": bi(
                            f"A pattern matching '{pattern_name}' was found in a publicly "
                            f"loaded JavaScript file. The matched value is not shown here.",
                            f"الگویی مشابه '{pattern_name}' در یک فایل JS بارگذاری‌شده‌ی عمومی "
                            "یافت شد. مقدار پیداشده در این‌جا نمایش داده نمی‌شود.",
                        ),
                        "evidence": f"GET {js_url} -> pattern '{pattern_name}' matched (value redacted)",
                        "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
                        "vuln_type": "SECRET_EXPOSURE",
                        "owasp": vuln_info["owasp"],
                        "cwe": vuln_info["cwe"],
                        "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
                    })
                    if log_callback:
                        log_callback(f"Secret احتمالی یافت شد ({pattern_name}) در {js_url}", "WARNING")

        if not findings and log_callback:
            log_callback(f"{len(script_srcs)} فایل JS بررسی شد؛ Secret آشکاری یافت نشد.", "INFO")

    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطا در بررسی افشای Secret: {exc}", "ERROR")

    return findings
