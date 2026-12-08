# -*- coding: utf-8 -*-
"""
scan_history.py
==================
ذخیره‌ی خودکار/دستی نتیجه‌ی هر اسکن (لیست یافته‌ها + هدف + زمان) در یک
پوشه‌ی محلی در دایرکتوری خانگی کاربر، به‌همراه امکان فهرست‌کردن اسکن‌های
قبلی و مقایسه‌ی دو اسکن برای دیدن «چی جدید اومده / چی رفع شده / چی هنوز
هست».

مسیر ذخیره‌سازی: ~/.web_security_scanner/history/*.json
"""

import json
import os
from datetime import datetime
from typing import List, Dict

HISTORY_DIR = os.path.join(os.path.expanduser("~"), ".web_security_scanner", "history")


def _ensure_history_dir() -> None:
    os.makedirs(HISTORY_DIR, exist_ok=True)


def _finding_key(finding: Dict) -> str:
    """
    ساخت یک کلید یکتا و پایدار برای هر یافته، جهت مقایسه‌ی بین دو اسکن.
    ترکیب vuln_type + evidence چون این دو معمولاً مشخصه‌ی یکتای یک یافته‌ی
    خاص هستند (بر خلاف title/description که ممکن است جزئی تغییر کنند).
    """
    return f"{finding.get('vuln_type', '')}|{finding.get('evidence', '')}"


def save_scan(target_url: str, findings: List[Dict]) -> str:
    """
    ذخیره‌ی نتیجه‌ی یک اسکن کامل در یک فایل JSON جدید با timestamp.

    Returns:
        مسیر کامل فایل ذخیره‌شده.
    """
    _ensure_history_dir()

    timestamp = datetime.now()
    safe_host = "".join(c if c.isalnum() else "_" for c in target_url)[:60]
    # میکروثانیه در نام فایل لحاظ می‌شود تا در صورت ذخیره‌ی چند اسکن در یک
    # ثانیه، فایل قبلی overwrite نشود.
    filename = f"{timestamp.strftime('%Y%m%d_%H%M%S_%f')}_{safe_host}.json"
    filepath = os.path.join(HISTORY_DIR, filename)

    payload = {
        "target_url": target_url,
        "timestamp": timestamp.isoformat(),
        "findings_count": len(findings),
        "findings": findings,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    return filepath


def list_scans() -> List[Dict]:
    """فهرست تمام اسکن‌های ذخیره‌شده، جدیدترین اول."""
    _ensure_history_dir()
    scans = []

    for filename in os.listdir(HISTORY_DIR):
        if not filename.endswith(".json"):
            continue
        filepath = os.path.join(HISTORY_DIR, filename)
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
                continue
            scans.append({
                "filename": filename,
                "filepath": filepath,
                "target_url": data.get("target_url", "?"),
                "timestamp": data.get("timestamp", ""),
                "findings_count": data.get("findings_count", len(data.get("findings", []))),
            })
        except (OSError, json.JSONDecodeError):
            continue

    scans.sort(key=lambda s: s["timestamp"], reverse=True)
    return scans


def load_scan(filepath: str) -> Dict:
    """بارگذاری کامل یک فایل اسکن ذخیره‌شده (شامل لیست findings)."""
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("Invalid scan history file")
    return data


def delete_scan(filepath: str) -> None:
    """حذف یک فایل اسکن ذخیره‌شده."""
    if os.path.exists(filepath) and os.path.dirname(filepath) == HISTORY_DIR:
        os.remove(filepath)


def compare_scans(old_findings: List[Dict], new_findings: List[Dict]) -> Dict:
    """
    مقایسه‌ی دو مجموعه یافته (قدیمی در برابر جدید) و دسته‌بندی به سه گروه:
    new_findings (جدید)، fixed_findings (رفع‌شده)، persisting_findings (باقی‌مانده).
    """
    old_keys = {_finding_key(f): f for f in old_findings}
    new_keys = {_finding_key(f): f for f in new_findings}

    new_only = [f for key, f in new_keys.items() if key not in old_keys]
    fixed = [f for key, f in old_keys.items() if key not in new_keys]
    persisting = [f for key, f in new_keys.items() if key in old_keys]

    return {
        "new_findings": new_only,
        "fixed_findings": fixed,
        "persisting_findings": persisting,
    }
