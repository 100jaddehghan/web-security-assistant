# -*- coding: utf-8 -*-
"""
nmap_scanner.py
==================
یکپارچه‌سازی با nmap (در صورت نصب‌بودن روی سیستم کاربر) برای تشخیص
دقیق‌تر سرویس/نسخه‌ی نرم‌افزار روی پورت‌های باز، به‌جای banner-grab
ساده‌ی core/port_scanner.py.

محدودیت‌های عمدی این ماژول:
    - فقط از پرچم‌های '-sT' (TCP Connect، بدون نیاز به دسترسی root/raw
      socket) و '-sV' (تشخیص نسخه‌ی سرویس - استاندارد و غیرتهاجمی) استفاده
      می‌شود.
    - هیچ NSE script از دسته‌ی 'vuln' یا 'exploit' اجرا نمی‌شود؛ این
      دسته‌ها عملاً چک‌های بهره‌برداری فعال هستند، نه تشخیص ساده.
    - '-O' (تشخیص سیستم‌عامل) استفاده نمی‌شود چون نیاز به دسترسی
      raw-socket/root دارد و این ابزار عمداً بدون نیاز به دسترسی بالا
      طراحی شده است.
    - همیشه فقط روی یک host واحد (استخراج‌شده از URL هدف) اجرا می‌شود؛
      هرگز روی یک بازه/subnet.
"""

import ipaddress
import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from typing import List, Dict, Optional
from urllib.parse import urlparse

from core.vuln_classification import bi, get_vuln_info
from core.port_scanner import COMMON_PORTS


def is_nmap_available() -> bool:
    """بررسی این‌که آیا nmap روی سیستم کاربر نصب و در PATH قابل‌دسترسی است."""
    return shutil.which("nmap") is not None


def _extract_host(shared_state: dict) -> str:
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")
    host = urlparse(url).hostname
    if not host:
        raise ValueError("امکان استخراج نام میزبان از URL هدف وجود ندارد.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        host = host.encode("idna").decode("ascii")
        labels = host.removesuffix(".").split(".")
        if any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
               for label in labels):
            raise ValueError("Invalid Nmap target hostname")
        return host


def _ports_to_nmap_spec(ports: Optional[List[int]]) -> str:
    """تبدیل لیست پورت‌ها به رشته‌ی قابل‌فهم برای پرچم -p ی nmap."""
    port_list = ports if ports else list(COMMON_PORTS.keys())
    if any(type(port) is not int or not 1 <= port <= 65535 for port in port_list):
        raise ValueError("Nmap ports must be integers from 1 to 65535")
    return ",".join(str(port) for port in sorted(set(port_list)))


def run_nmap_scan(shared_state: dict, ports: List[int] = None,
                   version_detection: bool = True, log_callback=None) -> List[Dict]:
    """
    اجرای nmap روی host هدف با پرچم‌های ایمن و پارس خروجی XML.

    Args:
        shared_state: وضعیت مشترک شامل target_url و timeout.
        ports: لیست پورت‌ها (None = پورت‌های رایج COMMON_PORTS).
        version_detection: اگر True باشد از -sV برای تشخیص نسخه استفاده می‌شود
            (کمی کندتر ولی دقیق‌تر).
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌ها برای پورت‌های باز، شامل نام سرویس و نسخه
        (در صورت تشخیص).

    Raises:
        RuntimeError: اگر nmap روی سیستم نصب نباشد.
    """
    if not is_nmap_available():
        raise RuntimeError(
            "nmap روی سیستم شما نصب نیست. برای نصب: "
            "Windows: nmap.org  |  macOS: brew install nmap  |  "
            "Linux (Debian/Ubuntu): sudo apt install nmap"
        )

    host = _extract_host(shared_state)
    port_spec = _ports_to_nmap_spec(ports)
    # Pass a single resolved address so Nmap never interprets hostname text
    # as a range, option, or other target expression.
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            endpoints = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise RuntimeError(f"Could not resolve Nmap target {host}") from exc
        address = ipaddress.ip_address(endpoints[0][4][0])
    timeout_sec = int(shared_state.get("timeout", 10) or 10)
    host_timeout = max(30, timeout_sec * 3)

    cmd = ["nmap", "-sT", "-Pn", "-p", port_spec, "--host-timeout", f"{host_timeout}s", "-oX", "-"]
    if version_detection:
        cmd.insert(1, "-sV")
    if address.version == 6:
        cmd.insert(1, "-6")
    cmd.append(str(address))

    if log_callback:
        log_callback(f"اجرای: {' '.join(cmd)}", "INFO")

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=host_timeout + 15
        )
    except subprocess.TimeoutExpired:
        if log_callback:
            log_callback("اسکن nmap به دلیل timeout متوقف شد.", "ERROR")
        return []
    except FileNotFoundError:
        raise RuntimeError("nmap یافت نشد؛ لطفاً از نصب بودن آن مطمئن شوید.")

    if proc.returncode != 0 and not proc.stdout:
        if log_callback:
            log_callback(f"nmap با خطا مواجه شد: {proc.stderr.strip()[:300]}", "ERROR")
        return []

    return _parse_nmap_xml(proc.stdout, host, shared_state=shared_state, log_callback=log_callback)


def _parse_nmap_xml(xml_text: str, host: str, shared_state: dict = None, log_callback=None) -> List[Dict]:
    """پارس خروجی XML استاندارد nmap و تبدیل هر پورت باز به یک finding."""
    findings: List[Dict] = []
    generic_vuln = get_vuln_info("OPEN_PORT")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        if log_callback:
            log_callback(f"خطا در پارس خروجی nmap: {exc}", "ERROR")
        return []

    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        port_id = int(port_el.get("portid"))
        protocol = port_el.get("protocol", "tcp")

        service_el = port_el.find("service")
        service_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
        product = service_el.get("product", "") if service_el is not None else ""
        version = service_el.get("version", "") if service_el is not None else ""
        os_hint = service_el.get("ostype", "") if service_el is not None else ""
        extra_info = service_el.get("extrainfo", "") if service_el is not None else ""

        version_str = " ".join(filter(None, [product, version, f"({extra_info})" if extra_info else ""])).strip()

        _, severity = COMMON_PORTS.get(port_id, (service_name, "Low"))

        if log_callback:
            log_callback(
                f"پورت باز: {port_id}/{protocol} - {service_name}"
                + (f" [{version_str}]" if version_str else ""),
                "SUCCESS",
            )

        desc_en = f"Port {port_id}/{protocol} is open, service detected as '{service_name}'."
        desc_fa = f"پورت {port_id}/{protocol} باز است، سرویس '{service_name}' تشخیص داده شد."
        if version_str:
            desc_en += f" Version info: {version_str}"
            desc_fa += f" اطلاعات نسخه: {version_str}"

        findings.append({
            "title": bi(
                f"Open Port (nmap): {port_id}/{protocol} - {service_name}",
                f"پورت باز (nmap): {port_id}/{protocol} - {service_name}",
            ),
            "severity": severity,
            "description": bi(desc_en, desc_fa),
            "evidence": f"nmap -sT -sV {host} -p {port_id} -> {service_name}"
                        + (f" {version_str}" if version_str else ""),
            "category": bi(generic_vuln["name_en"], generic_vuln["name_fa"]),
            "vuln_type": "OPEN_PORT",
            "owasp": generic_vuln["owasp"],
            "cwe": generic_vuln["cwe"],
            "remediation": bi(generic_vuln["remediation_en"], generic_vuln["remediation_fa"]),
            "product": product,
            "product_version": version,
            "port": port_id,
            "protocol": protocol,
            "service": service_name,
            "os_hint": os_hint,
        })

        # در صورت فعال‌بودن CVE Lookup در تنظیمات و وجود نام/نسخه‌ی محصول
        if shared_state and shared_state.get("cve_lookup") and product and version:
            from core.cve_lookup import search_cves, cve_results_to_finding
            cve_results = search_cves(product, version, log_callback=log_callback)
            cve_finding = cve_results_to_finding(product, version, cve_results)
            if cve_finding:
                findings.append(cve_finding)

    if log_callback:
        log_callback(f"nmap پایان یافت. {len(findings)} پورت باز یافت شد.", "SUCCESS")

    return findings
