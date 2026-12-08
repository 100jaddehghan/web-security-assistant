# -*- coding: utf-8 -*-
"""
risk_score.py
===============
محاسبه‌ی یک امتیاز ریسک کلی (۰ تا ۱۰۰) و یک نمره‌ی حرفی (A تا F) بر
اساس تعداد و شدت یافته‌های ثبت‌شده، تا مدیر/کارفرما بدون نیاز به خواندن
لیست فنی، وضعیت کلی امنیت هدف را سریع بفهمد.

فرمول ساده و شفاف: از ۱۰۰ شروع می‌شود و به ازای هر یافته بر اساس شدت
آن جریمه کسر می‌شود؛ عدد نهایی بین ۰ تا ۱۰۰ محدود می‌شود.
"""

from typing import List, Dict

SEVERITY_PENALTY = {
    "High": 15,
    "Medium": 7,
    "Low": 3,
    "Info": 0,
}

GRADE_THRESHOLDS = [
    (90, "A"),
    (75, "B"),
    (60, "C"),
    (40, "D"),
    (0, "F"),
]

GRADE_COLORS = {
    "A": "#00E676",
    "B": "#8BC34A",
    "C": "#FFD54F",
    "D": "#FF9800",
    "F": "#FF5252",
}


def compute_risk_score(findings: List[Dict]) -> Dict:
    """
    محاسبه‌ی امتیاز ریسک از روی لیست یافته‌ها.

    Args:
        findings: لیست یافته‌ها؛ هرکدام باید کلید "severity" داشته باشد.

    Returns:
        دیکشنری شامل: score (int 0-100)، grade (str "A".."F")،
        color (hex str)، breakdown (دیکشنری شمارش هر severity).
    """
    breakdown = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.get("severity", "Info")
        breakdown[sev] = breakdown.get(sev, 0) + 1

    penalty = sum(SEVERITY_PENALTY.get(sev, 0) * count for sev, count in breakdown.items())
    score = max(0, min(100, 100 - penalty))

    grade = "F"
    for threshold, letter in GRADE_THRESHOLDS:
        if score >= threshold:
            grade = letter
            break

    return {
        "score": score,
        "grade": grade,
        "color": GRADE_COLORS[grade],
        "breakdown": breakdown,
    }
