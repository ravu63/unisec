import csv
import io
import json
from collections import Counter
from xml.sax.saxutils import escape

from . import advice
from .db import FindingRow, utcnow
from .schema import SEVERITIES
from .service import finding_dict, stamp

TYPES = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}
COLUMNS = ["id", "severity", "status", "title", "asset", "kind", "location", "cve", "cvss", "exploited", "epss", "cwe", "rule_id", "source",
           "first_seen", "last_seen", "description", "remediation", "evidence"]


def render(fmt: str, rows: list[FindingRow], total: int, scope: str) -> bytes:
    data = [finding_dict(f) for f in rows]
    counts = Counter(d["severity"] for d in data)
    head = {"generated_at": stamp(utcnow()), "scope": scope, "total": total, "included": len(data),
            "by_severity": {s: counts[s] for s in SEVERITIES}}
    return _pdf(head, data, advice.suggest(rows)) if fmt == "pdf" else {"json": _json, "csv": _csv}[fmt](head, data)


def _json(head, data) -> bytes:
    return json.dumps(head | {"findings": data}, indent=2, ensure_ascii=False).encode()


def _csv(_head, data) -> bytes:
    def safe(v):  # spreadsheets run cells that start like a formula
        return "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v
    out = io.StringIO()
    w = csv.DictWriter(out, COLUMNS, extrasaction="ignore")
    w.writeheader()
    w.writerows({k: safe(v) for k, v in d.items()} for d in data)
    return out.getvalue().encode("utf-8-sig")  # the BOM makes Excel read UTF-8


COLORS = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#1d4ed8", "info": "#4b5563"}


def _printable(code: list[dict]) -> bool:
    """Text copied from a PDF breaks where a line wraps, and characters the font lacks become question marks."""
    lines = [line for c in code for line in c["content"].splitlines()]
    return all(len(line) <= 80 and line.encode("cp1252", "replace").decode("cp1252") == line for line in lines)


def _pdf(head, data, plans) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table

    css = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=css["BodyText"], fontSize=8.5, leading=11, wordWrap="CJK")  # breaks long URLs

    def text(s, limit=1500):
        # shortcut: the built-in PDF fonts cover Latin text only, bundle a Unicode font if other scripts are needed
        s = str(s if len(str(s)) <= limit else str(s)[:limit] + "...")
        return escape(s.encode("cp1252", "replace").decode("cp1252")).replace("\n", "<br/>")

    body = [Paragraph("Vulnerability report", css["Title"]),
            Paragraph(text(f"Scope: {head['scope']}. Generated {head['generated_at']}."), css["BodyText"]),
            Paragraph(f"Findings: {head['total']}" + (f" (first {head['included']} shown)"
                      if head["included"] < head["total"] else ""), css["BodyText"]), Spacer(1, 8),
            Table([SEVERITIES, [head["by_severity"][s] for s in SEVERITIES]]), Spacer(1, 12)]
    code = ParagraphStyle("code", parent=small, fontName="Courier", leftIndent=12, spaceBefore=3, spaceAfter=3)
    for p in plans:
        body.append(Paragraph(text(f"What to do first in {p['asset']}", 300), css["Heading2"]))
        for n, s in enumerate(p["steps"], 1):
            sev = f' <font color="{COLORS[s["severity"]]}">{s["severity"].upper()}</font>' if s["severity"] else ""
            sev += f' <font color="{COLORS["critical"]}">USED IN ATTACKS</font>' if s["exploited"] else ""
            step = [Paragraph(f"{n}. {text(s['title'], 300)}{sev}", css["Heading4"]), Paragraph(text(s["text"]), small)]
            if s["link"]:
                step.append(Paragraph(text(s["link"], 300), small))
            if s["places"]:
                step.append(Paragraph("<b>Where:</b> " + text("; ".join(s["places"])), small))
            if _printable(s["code"]):
                step += [Paragraph(text(f"{c['name']}\n{c['content']}", 5000), code) for c in s["code"]]
            else:
                step.append(Paragraph("<b>Copy the files and commands</b> from the Findings page of the dashboard, or from: "
                                      f"unisec suggest {p['asset_id']}", small))
            body.append(KeepTogether(step))
    if data:
        body.append(Paragraph("All findings", css["Heading2"]))
    for d in data:
        ids = ", ".join(filter(None, [d["cve"], d["cwe"], f"CVSS {d['cvss']}" if d["cvss"] is not None else None,
                                      "used in real attacks" if d["exploited"] else None]))
        body += [Paragraph(f'<font color="{COLORS[d["severity"]]}">{d["severity"].upper()}</font> {text(d["title"], 300)}',
                           css["Heading4"]),
                 Paragraph(text(f"{d['asset']} | {d['location']} | {d['status']}" + (f" | {ids}" if ids else ""), 600), small),
                 Paragraph(text(d["description"]), small),
                 Paragraph("<b>Fix:</b> " + text(d["remediation"]), small), Spacer(1, 6)]
    if not data:
        body.append(Paragraph("No findings in this scope.", css["BodyText"]))
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, title="Vulnerability report").build(body)
    return out.getvalue()
