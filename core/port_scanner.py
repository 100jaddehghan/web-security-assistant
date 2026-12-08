# -*- coding: utf-8 -*-
"""
port_scanner.py
==================
اسکن پورت سبک و غیرتهاجمی از نوع **TCP Connect Scan**: برای هر پورت
فقط یک اتصال TCP سه‌مرحله‌ای استاندارد برقرار و بلافاصله بسته می‌شود
تا مشخص شود پورت باز است یا نه. هیچ SYN scan مخفیانه، هیچ اسکن
سرعت‌بالا/agressive، و هیچ سوءاستفاده از سرویس‌های شناسایی‌شده
انجام نمی‌شود.

برای پورت‌های باز، فقط یک «banner grab» بسیار سبک (خواندن چند بایت
اولیه‌ای که خودِ سرویس داوطلبانه هنگام اتصال می‌فرستد) انجام می‌شود؛
هیچ درخواست دستکاری‌شده یا payload خاصی ارسال نمی‌شود.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional
from urllib.parse import urlparse

from core.vuln_classification import bi, get_vuln_info


# نگاشت پورت‌های رایج -> (نام سرویس، شدت در صورت باز/عمومی بودن)
# شدت بر اساس این‌که سرویس معمولاً نباید مستقیم روی اینترنت باز باشد تعیین شده،
# نه بر اساس وجود یک آسیب‌پذیری خاص در نسخه‌ی آن.
COMMON_PORTS = {
    21: ("FTP", "Medium"),
    22: ("SSH", "Info"),
    23: ("Telnet", "High"),
    25: ("SMTP", "Info"),
    53: ("DNS", "Info"),
    80: ("HTTP", "Info"),
    110: ("POP3", "Medium"),
    111: ("RPCbind", "Medium"),
    135: ("MS-RPC", "High"),
    139: ("NetBIOS", "High"),
    143: ("IMAP", "Medium"),
    443: ("HTTPS", "Info"),
    445: ("SMB", "High"),
    465: ("SMTPS", "Info"),
    587: ("SMTP Submission", "Info"),
    993: ("IMAPS", "Info"),
    995: ("POP3S", "Info"),
    1433: ("MSSQL", "High"),
    1521: ("Oracle DB", "High"),
    2049: ("NFS", "High"),
    3306: ("MySQL", "High"),
    3389: ("RDP", "High"),
    5432: ("PostgreSQL", "High"),
    5900: ("VNC", "High"),
    6379: ("Redis", "High"),
    8080: ("HTTP-Alt", "Info"),
    8443: ("HTTPS-Alt", "Info"),
    9200: ("Elasticsearch", "High"),
    11211: ("Memcached", "High"),
    27017: ("MongoDB", "High"),
}

MAX_PORTS_PER_SCAN = 2000  # سقف ایمنی برای جلوگیری از اسکن‌های خیلی سنگین/کند


def parse_port_spec(spec: str) -> List[int]:
    """
    پارس یک رشته‌ی بازه/لیست پورت مثل "22,80,443,8000-8100" به لیست
    اعداد صحیح یکتا و مرتب.

    Args:
        spec: رشته‌ی ورودی کاربر.

    Returns:
        لیست پورت‌های معتبر (۱ تا ۶۵۵۳۵)، حداکثر MAX_PORTS_PER_SCAN مورد.

    Raises:
        ValueError: اگر spec خالی یا کاملاً نامعتبر باشد.
    """
    ports: set = set()
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if not parts:
        raise ValueError("بازه‌ی پورت خالی است.")

    for part in parts:
        if "-" in part:
            start_str, _, end_str = part.partition("-")
            start, end = int(start_str), int(end_str)
            if start > end:
                start, end = end, start
            ports.update(range(max(start, 1), min(end, 65535) + 1))
        else:
            port = int(part)
            if 1 <= port <= 65535:
                ports.add(port)

    if not ports:
        raise ValueError("هیچ پورت معتبری در بازه‌ی وارد‌شده یافت نشد.")

    sorted_ports = sorted(ports)
    if len(sorted_ports) > MAX_PORTS_PER_SCAN:
        sorted_ports = sorted_ports[:MAX_PORTS_PER_SCAN]

    return sorted_ports


def _extract_host(shared_state: dict) -> str:
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")
    host = urlparse(url).hostname
    if not host:
        raise ValueError("امکان استخراج نام میزبان از URL هدف وجود ندارد.")
    return host


def _grab_banner(sock: socket.socket) -> str:
    """خواندن چند بایت اولیه‌ای که سرویس داوطلبانه پس از اتصال می‌فرستد (بدون ارسال هیچ payload)."""
    try:
        sock.settimeout(0.8)
        data = sock.recv(128)
        return data.decode(errors="ignore").strip().replace("\r", " ").replace("\n", " ")
    except Exception:
        return ""


def _check_port(host: str, port: int, timeout: float) -> Optional[str]:
    """تلاش برای اتصال TCP به یک پورت؛ اگر باز بود banner (در صورت وجود) برمی‌گرداند، وگرنه None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = _grab_banner(sock)
            return banner or ""
    except Exception:
        return None


def scan_ports(shared_state: dict, ports: List[int] = None, log_callback=None) -> List[Dict]:
    """
    اجرای TCP Connect Scan روی لیست پورت‌های داده‌شده (یا COMMON_PORTS
    به‌صورت پیش‌فرض) با استفاده از ThreadPoolExecutor برای موازی‌سازی.

    Args:
        shared_state: وضعیت مشترک شامل target_url، threads، timeout.
        ports: لیست پورت‌ها؛ اگر None باشد از COMMON_PORTS استفاده می‌شود.
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌ها فقط برای پورت‌های باز، مرتب‌شده بر اساس شماره پورت.
    """
    host = _extract_host(shared_state)
    port_list = ports if ports else list(COMMON_PORTS.keys())

    # timeout کوتاه و مستقل برای هر پورت تا اسکن کلی طولانی نشود
    per_port_timeout = min(float(shared_state.get("timeout", 10) or 10), 2.0)
    max_workers = max(1, min(int(shared_state.get("threads", 10) or 10), 50))

    results: List[Dict] = []
    generic_vuln = get_vuln_info("OPEN_PORT")

    if log_callback:
        log_callback(f"شروع اسکن {len(port_list)} پورت روی {host} ...", "INFO")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(_check_port, host, port, per_port_timeout): port for port in port_list
        }
        cancelled = shared_state.get("_cancelled", lambda: False)
        for future in as_completed(future_to_port):
            if cancelled():
                for pending in future_to_port:
                    pending.cancel()
                break
            port = future_to_port[future]
            try:
                banner = future.result()
            except Exception:
                banner = None

            if banner is None:
                continue  # پورت بسته/فیلترشده

            service_name, severity = COMMON_PORTS.get(port, ("Unknown", "Low"))

            if log_callback:
                log_callback(f"پورت باز: {port}/tcp ({service_name})", "SUCCESS")

            desc_en = f"Port {port}/tcp ({service_name}) is open and reachable."
            desc_fa = f"پورت {port}/tcp ({service_name}) باز و در دسترس است."
            if banner:
                safe_banner = banner[:80]
                desc_en += f" Banner: {safe_banner}"
                desc_fa += f" Banner: {safe_banner}"

            results.append({
                "port": port,
                "protocol": "tcp",
                "service": service_name,
                "title": bi(
                    f"Open Port: {port}/tcp ({service_name})",
                    f"پورت باز: {port}/tcp ({service_name})",
                ),
                "severity": severity,
                "description": bi(desc_en, desc_fa),
                "evidence": f"TCP connect to {host}:{port} succeeded"
                            + (f", banner: {banner[:80]}" if banner else ""),
                "category": bi(generic_vuln["name_en"], generic_vuln["name_fa"]),
                "vuln_type": "OPEN_PORT",
                "owasp": generic_vuln["owasp"],
                "cwe": generic_vuln["cwe"],
                "remediation": bi(generic_vuln["remediation_en"], generic_vuln["remediation_fa"]),
            })

    if log_callback:
        log_callback(f"اسکن پورت پایان یافت. {len(results)} پورت باز از {len(port_list)} بررسی‌شده.", "SUCCESS")

    results.sort(key=lambda f: f["port"])

    return results
