# -*- coding: utf-8 -*-
"""
form_scanner.py
==================
کشف فرم‌های HTML موجود در صفحه‌ی هدف (تگ <form>) و اجرای همان تست‌های
تشخیصی SQLi/XSS که در sqli_detector.py و xss_detector.py برای پارامترهای
GET وجود دارد، این‌بار روی پارامترهای POST هر فرم.

فرم‌های کشف‌شده با ارسال درخواست آزمایشی بررسی می‌شوند. SQLi از موتور مشترک استفاده می‌کند.
"""

import uuid
from typing import List, Dict
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from core.utils import build_session, in_http_scope, get_request_timeout
from core.vuln_classification import bi, get_vuln_info
from core.sqli_engine import RequestSpec, SqlTransport, check_field, finding_from_result


def discover_forms(shared_state: dict, log_callback=None) -> List[Dict]:
    """
    استخراج تمام فرم‌های HTML موجود در صفحه‌ی هدف.

    Returns:
        لیستی از دیکشنری‌های فرم با کلیدهای:
            action (URL کامل), method ("get"/"post"), inputs (لیست دیکشنری name/type/value)
    """
    url = shared_state.get("target_url")
    if not url:
        raise ValueError("آدرس هدف تنظیم نشده است.")

    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    resp = session.get(url, timeout=timeout)
    soup = BeautifulSoup(resp.text, "html.parser")

    forms = []
    for form_tag in soup.find_all("form"):
        action = urljoin(resp.url, form_tag.get("action") or resp.url)
        if not in_http_scope(resp.url, action):
            continue
        method = (form_tag.get("method") or "get").lower()
        if method not in ("get", "post"):
            continue

        inputs = []
        for input_tag in form_tag.find_all(["input", "textarea", "select"]):
            name = input_tag.get("name")
            if not name:
                continue
            input_type = input_tag.get("type", "text")
            value = input_tag.get("value", "")
            inputs.append({"name": name, "type": input_type, "value": value})

        if inputs:
            forms.append({"action": action, "method": method, "inputs": inputs})

    if log_callback:
        log_callback(f"{len(forms)} فرم در صفحه یافت شد.", "INFO" if forms else "WARNING")

    return forms


def _build_payload_data(inputs: List[Dict], target_field: str, payload: str) -> Dict[str, str]:
    """ساخت دیکشنری داده‌ی فرم؛ فقط target_field با payload پر می‌شود، بقیه مقدار پیش‌فرض/بی‌خطر می‌گیرند."""
    data = {}
    for field in inputs:
        name = field["name"]
        ftype = field.get("type", "text")
        if name == target_field:
            data[name] = payload
        elif ftype in ("submit", "button", "hidden"):
            data[name] = field.get("value", "")
        elif ftype == "checkbox" or ftype == "radio":
            data[name] = field.get("value", "on")
        elif ftype == "email":
            data[name] = "test@example.com"
        else:
            data[name] = field.get("value") or "test"
    return data


def test_forms(shared_state: dict, forms: List[Dict], log_callback=None) -> List[Dict]:
    """
    اجرای تست‌های تشخیصی SQLi (Error-based) و XSS (Reflected) روی هر
    فیلد قابل‌ویرایش (text/textarea/search/...) از فرم‌های کشف‌شده.

    Args:
        shared_state: وضعیت مشترک شامل تنظیمات session.
        forms: خروجی discover_forms().
        log_callback: تابع اختیاری برای ارسال پیام لاگ.

    Returns:
        لیستی از یافته‌های احتمالی (SQLi و/یا XSS در پارامترهای فرم).
    """
    session = build_session(shared_state)
    timeout = get_request_timeout(shared_state)
    findings: List[Dict] = []
    shared_state["_form_sqli_incomplete"] = False

    xss_vuln = get_vuln_info("XSS")

    testable_types = {"text", "search", "textarea", "url", "tel", "password"}

    for form in forms:
        editable_fields = [f["name"] for f in form["inputs"] if f.get("type", "text") in testable_types]

        for field_name in editable_fields:
            if shared_state.get("_cancelled", lambda: False)():
                return findings
            # ---------- تست SQLi (Error-based) ----------
            try:
                control_data = _build_payload_data(form["inputs"], field_name,
                                                   next(item for item in form["inputs"]
                                                        if item["name"] == field_name).get("value") or "test")
                spec = RequestSpec(form["method"], form["action"], "form", control_data)
                path = next(path for path in spec.fields() if spec.label(path) == field_name)
                transport = SqlTransport(shared_state, spec)
                try:
                    result = check_field(transport, path, "error", shared_state.get("sqli_profile", "mysql"))
                finally:
                    transport.close()
                if result["status"] == "incomplete":
                    shared_state["_form_sqli_incomplete"] = True
                if result["status"] == "signal":
                    findings.append(finding_from_result(result))
                if log_callback:
                    log_callback(f"{field_name}: {result['status']} — {result['reason']}", "INFO")
            except Exception as exc:  # noqa: BLE001
                if log_callback:
                    log_callback(f"خطا در تست SQLi روی فیلد فرم '{field_name}': {exc}", "ERROR")

            # ---------- تست XSS (Reflected) ----------
            try:
                marker = uuid.uuid4().hex[:8]
                probe = f'<xss-{marker}>"\'</xss-{marker}>'
                xss_data = _build_payload_data(form["inputs"], field_name, probe)

                if form["method"] == "post":
                    resp = session.post(form["action"], data=xss_data, timeout=timeout)
                else:
                    resp = session.get(form["action"], params=xss_data, timeout=timeout)

                if probe in resp.text:
                    findings.append({
                        "title": bi(
                            f"Possible Reflected XSS (form field '{field_name}')",
                            f"احتمال XSS بازتابی (فیلد فرم '{field_name}')",
                        ),
                        "severity": "High",
                        "description": bi(
                            f"An unescaped HTML marker was reflected verbatim after submitting "
                            f"'{field_name}' via {form['method'].upper()} {form['action']}.",
                            f"یک نشانگر HTML بدون Encode، عیناً پس از ارسال فیلد '{field_name}' از طریق "
                            f"{form['method'].upper()} {form['action']} بازتاب یافت.",
                        ),
                        "evidence": f"{form['method'].upper()} {form['action']}  field={field_name}",
                        "category": bi(xss_vuln["name_en"], xss_vuln["name_fa"]),
                        "vuln_type": "XSS",
                        "owasp": xss_vuln["owasp"],
                        "cwe": xss_vuln["cwe"],
                        "remediation": bi(xss_vuln["remediation_en"], xss_vuln["remediation_fa"]),
                    })
                    if log_callback:
                        log_callback(f"XSS احتمالی در فیلد فرم '{field_name}' یافت شد.", "WARNING")
            except Exception as exc:  # noqa: BLE001
                if log_callback:
                    log_callback(f"خطا در تست XSS روی فیلد فرم '{field_name}': {exc}", "ERROR")

    return findings


def discover_and_test_forms(shared_state: dict, log_callback=None) -> List[Dict]:
    """میان‌بر: کشف فرم‌ها و بلافاصله تست تشخیصی آن‌ها در یک فراخوانی."""
    forms = discover_forms(shared_state, log_callback=log_callback)
    if not forms:
        return []
    return test_forms(shared_state, forms, log_callback=log_callback)
