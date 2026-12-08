# -*- coding: utf-8 -*-
"""
cve_lookup.py
===============
تطبیق نام/نسخه‌ی یک نرم‌افزار شناسایی‌شده (مثلاً از nmap یا fingerprint)
با دیتابیس عمومی CVE از طریق NVD REST API رسمی (services.nvd.nist.gov).

این ماژول:
    - فقط داده‌ی **عمومی و منتشرشده** (شناسه‌ی CVE، خلاصه، امتیاز CVSS) را
      بازمی‌گرداند؛ هیچ کد اکسپلویت یا جزئیات فنی بهره‌برداری ارائه نمی‌دهد.
    - نتیجه صرفاً برای اطلاع‌رسانی «این نسخه با این CVE(ها) مرتبط است»
      است تا کاربر بداند باید patch/upgrade کند؛ ادعای قطعی «این سیستم
      آسیب‌پذیر است» نمی‌کند (چون match فقط بر اساس نام/نسخه است).
    - به نرخ درخواست NVD (بدون API key: هر ۶ ثانیه یک درخواست) احترام
      می‌گذارد تا IP کاربر بلاک نشود.
"""

import time
from typing import List, Dict, Optional

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_DELAY_SECONDS = 6.0  # محدودیت نرخ NVD بدون API key
MAX_RESULTS_DEFAULT = 5

_last_request_time = 0.0


def _respect_rate_limit() -> None:
    """اطمینان از فاصله‌ی زمانی کافی بین درخواست‌های متوالی به NVD."""
    global _last_request_time
    elapsed = time.monotonic() - _last_request_time
    if elapsed < REQUEST_DELAY_SECONDS:
        time.sleep(REQUEST_DELAY_SECONDS - elapsed)
    _last_request_time = time.monotonic()


def _parse_nvd_response(data: dict, max_results: int) -> List[Dict]:
    """
    استخراج فیلدهای مفید از پاسخ JSON استاندارد NVD API 2.0.

    این تابع عمداً از سایر منطق شبکه جدا شده تا بدون نیاز به اتصال
    واقعی، با یک نمونه‌ی JSON ساختگی هم قابل تست باشد.
    """
    results = []
    vulnerabilities = data.get("vulnerabilities", [])[:max_results]

    for item in vulnerabilities:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        summary = ""
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                summary = desc.get("value", "")
                break

        score = None
        severity_label = "UNKNOWN"
        metrics = cve.get("metrics", {})
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key)
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity_label = (
                    cvss_data.get("baseSeverity")
                    or metric_list[0].get("baseSeverity")
                    or "UNKNOWN"
                )
                break

        results.append({
            "cve_id": cve_id,
            "summary": summary[:280],
            "cvss_score": score,
            "severity_label": str(severity_label).upper(),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    return results


def search_cves(product: str, version: str, max_results: int = MAX_RESULTS_DEFAULT,
                 timeout: float = 10.0, log_callback=None) -> List[Dict]:
    """
    جست‌وجوی CVEهای مرتبط با یک نام محصول + نسخه در NVD.

    Returns:
        لیستی از دیکشنری‌های CVE (ممکن است خالی باشد؛ خالی‌بودن به‌معنای
        «آسیب‌پذیری نیست» نیست، فقط یعنی matchی در جست‌وجوی keyword پیدا
        نشد).
    """
    if not product or not product.strip():
        return []

    keyword = f"{product.strip()} {version.strip()}".strip()

    try:
        _respect_rate_limit()
        resp = requests.get(
            NVD_API_URL,
            params={"keywordSearch": keyword, "resultsPerPage": max_results},
            timeout=timeout,
            headers={"User-Agent": "WebSecurityScanner/1.0 (educational, detection-only)"},
        )

        if resp.status_code == 403:
            if log_callback:
                log_callback("NVD درخواست را رد کرد (احتمالاً rate limit). بعداً دوباره امتحان کنید.", "WARNING")
            return []

        if resp.status_code != 200:
            if log_callback:
                log_callback(f"NVD با کد {resp.status_code} پاسخ داد.", "WARNING")
            return []

        results = _parse_nvd_response(resp.json(), max_results)

        if log_callback:
            if results:
                log_callback(f"{len(results)} CVE مرتبط با '{keyword}' یافت شد.", "WARNING")
            else:
                log_callback(f"هیچ CVE مرتبطی برای '{keyword}' یافت نشد.", "INFO")

        return results

    except requests.RequestException as exc:
        if log_callback:
            log_callback(f"خطا در اتصال به NVD: {exc}", "ERROR")
        return []
    except Exception as exc:  # noqa: BLE001
        if log_callback:
            log_callback(f"خطای غیرمنتظره در جست‌وجوی CVE: {exc}", "ERROR")
        return []


def cve_results_to_finding(product: str, version: str, cve_results: List[Dict]) -> Optional[Dict]:
    """تبدیل نتایج search_cves به یک finding استاندارد قابل‌نمایش در جدول‌های برنامه."""
    if not cve_results:
        return None

    from core.vuln_classification import bi, get_vuln_info
    vuln_info = get_vuln_info("KNOWN_CVE")

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    top = max(cve_results, key=lambda r: severity_rank.get(r["severity_label"], 0))
    severity_map = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    severity = severity_map.get(top["severity_label"], "Info")

    cve_list_str = ", ".join(r["cve_id"] for r in cve_results)
    evidence_lines = "; ".join(
        f"{r['cve_id']} (CVSS {r['cvss_score'] if r['cvss_score'] is not None else 'N/A'})"
        for r in cve_results
    )

    return {
        "title": bi(
            f"Known CVEs Found for {product} {version}: {cve_list_str}",
            f"CVEهای شناخته‌شده برای {product} {version}: {cve_list_str}",
        ),
        "severity": severity,
        "description": bi(
            f"Public NVD records reference {len(cve_results)} CVE(s) potentially related to "
            f"'{product} {version}'. This is a keyword match, not confirmed exploitation — "
            f"verify the exact version and applicability before acting.",
            f"رکوردهای عمومی NVD به {len(cve_results)} مورد CVE مرتبط با '{product} {version}' "
            f"اشاره می‌کنند. این یک تطبیق keyword است، نه تایید بهره‌برداری — قبل از اقدام، "
            f"نسخه‌ی دقیق و کاربردی‌بودن را بررسی کنید.",
        ),
        "evidence": f"NVD keyword search '{product} {version}' -> {evidence_lines}",
        "category": bi(vuln_info["name_en"], vuln_info["name_fa"]),
        "vuln_type": "KNOWN_CVE",
        "owasp": vuln_info["owasp"],
        "cwe": vuln_info["cwe"],
        "remediation": bi(vuln_info["remediation_en"], vuln_info["remediation_fa"]),
    }
