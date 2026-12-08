# -*- coding: utf-8 -*-
"""
report_generator.py
======================
تولید گزارش نهایی از یافته‌های ثبت‌شده در سه قالب:
    - HTML (با جدول رنگی بر اساس شدت و خلاصه‌ی آماری)
    - PDF   (با استفاده از reportlab)
    - JSON  (برای ادغام با ابزارهای دیگر)
"""

import json
from html import escape
from datetime import datetime
from typing import List, Dict


SEVERITY_COLORS = {
    "High": "#FF5252",
    "Medium": "#FFD54F",
    "Low": "#4FC3F7",
    "Info": "#9E9E9E",
}


def _severity_counts(findings: List[Dict]) -> Dict[str, int]:
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def generate_html_report(findings: List[Dict], target_url: str) -> str:
    """ساخت محتوای HTML گزارش نهایی و بازگرداندن آن به‌صورت رشته."""
    counts = _severity_counts(findings)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # مرتب‌سازی یافته‌ها بر اساس شدت (High -> Info) برای نمایش حرفه‌ای‌تر
    severity_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    sorted_findings = sorted(
        findings, key=lambda f: severity_order.get(f.get("severity", "Info"), 4)
    )

    rows_html = []
    for f in sorted_findings:
        color = SEVERITY_COLORS.get(f.get("severity", "Info"), "#9E9E9E")
        rows_html.append(f"""
        <tr>
            <td>{escape(str(f.get('title', '')))}</td>
            <td><span style="background:{color};color:#111;padding:2px 8px;
                border-radius:4px;font-weight:bold;">{escape(str(f.get('severity', '')))}</span></td>
            <td>{escape(str(f.get('confidence', 'unrated')))}</td>
            <td>{escape(str(f.get('category', '')))}</td>
            <td style="white-space:nowrap;">{escape(str(f.get('owasp', '-')))}</td>
            <td style="white-space:nowrap;">{escape(str(f.get('cwe', '-')))}</td>
            <td>{escape(str(f.get('description', '')))}</td>
            <td style="font-family:monospace;font-size:11px;">{escape(str(f.get('evidence', '')))}</td>
            <td>{escape(str(f.get('remediation', '-')))}</td>
        </tr>""")

    html = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Web Security Assessment Report  |  گزارش ارزیابی امنیت وب</title>
<style>
    body {{ background:#0d1117; color:#e6edf3; font-family: "Segoe UI", Tahoma, sans-serif; padding:24px; }}
    h1 {{ color:#00E676; }}
    .meta {{ color:#8b949e; margin-bottom:20px; }}
    .summary {{ display:flex; gap:16px; margin-bottom:24px; }}
    .card {{ background:#161b22; border:1px solid #30363d; border-radius:8px;
             padding:12px 20px; text-align:center; min-width:80px; }}
    table {{ width:100%; border-collapse:collapse; background:#161b22; }}
    th, td {{ border:1px solid #30363d; padding:8px; text-align:left; vertical-align:top; font-size:13px; }}
    th {{ background:#21262d; color:#00E676; }}
</style>
</head>
<body>
    <h1>🔍 Web Security Assessment Report  |  گزارش ارزیابی امنیت وب</h1>
    <div class="meta">
        Target / هدف: {escape(target_url or '-')} &nbsp;|&nbsp; Generated at / تاریخ تولید: {generated_at}
    </div>
    <div class="summary">
        <div class="card"><b>{counts['High']}</b><br>High</div>
        <div class="card"><b>{counts['Medium']}</b><br>Medium</div>
        <div class="card"><b>{counts['Low']}</b><br>Low</div>
        <div class="card"><b>{counts['Info']}</b><br>Info</div>
    </div>
    <table>
        <tr>
            <th>Finding | یافته</th><th>Severity | شدت</th><th>Confidence | اطمینان</th><th>Type | نوع</th>
            <th>OWASP</th><th>CWE</th><th>Description | توضیحات</th>
            <th>Evidence | شاهد</th><th>Remediation | راهکار رفع</th>
        </tr>
        {''.join(rows_html) if findings else '<tr><td colspan="9">No findings recorded.  |  یافته‌ای ثبت نشده است.</td></tr>'}
    </table>
</body>
</html>"""
    return html


def generate_json_report(findings: List[Dict], target_url: str) -> str:
    """ساخت خروجی JSON گزارش برای ادغام با ابزارهای دیگر."""
    payload = {
        "target": target_url,
        "generated_at": datetime.now().isoformat(),
        "summary": _severity_counts(findings),
        "findings": findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def generate_pdf_report(findings: List[Dict], target_url: str, output_path: str) -> None:
    """
    ساخت خروجی PDF گزارش با استفاده از reportlab و ذخیره در output_path.

    این تابع کتابخانه‌ی reportlab را به‌صورت local import می‌کند تا در
    صورت نصب‌نبودن آن، بقیه‌ی برنامه (خروجی HTML/JSON) بدون مشکل کار کند.
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleFa", parent=styles["Title"], textColor=colors.HexColor("#00A650")
    )

    severity_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    sorted_findings = sorted(
        findings, key=lambda f: severity_order.get(f.get("severity", "Info"), 4)
    )

    doc = SimpleDocTemplate(output_path, pagesize=A4)
    elements = [
        Paragraph("Web Security Assessment Report  |  گزارش ارزیابی امنیت وب", title_style),
        Spacer(1, 6),
        Paragraph(f"Target: {escape(target_url or '-')}", styles["Normal"]),
        Paragraph(f"Generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                   styles["Normal"]),
        Spacer(1, 16),
    ]

    table_data = [["Title", "Severity / confidence", "OWASP", "CWE", "Description"]]
    for f in sorted_findings:
        values = [
            f.get("title", ""),
            f"{f.get('severity', '')} / {f.get('confidence', 'unrated')}",
            f.get("owasp", "-"),
            f.get("cwe", "-"),
            f.get("description", ""),
        ]
        table_data.append([Paragraph(escape(str(value)), styles["BodyText"]) for value in values])

    table = Table(table_data, repeatRows=1, splitInRow=1, colWidths=[doc.width * fraction for fraction in (.23, .12, .16, .12, .37)])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#21262d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#00E676")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(table)

    doc.build(elements)
