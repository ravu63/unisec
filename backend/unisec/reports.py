import csv
import io
import json
from collections import Counter
from xml.sax.saxutils import escape

from .db import FindingRow, utcnow
from .schema import SEVERITIES
from .service import finding_dict, stamp

TYPES = {"json": "application/json", "csv": "text/csv", "pdf": "application/pdf"}
COLUMNS = ["id", "severity", "status", "title", "asset", "kind", "location", "cve", "cvss", "cwe", "rule_id", "source",
           "first_seen", "last_seen", "description", "remediation", "evidence"]


def render(fmt: str, rows: list[FindingRow], total: int, scope: str) -> bytes:
    data = [finding_dict(f) for f in rows]
    counts = Counter(d["severity"] for d in data)
    head = {"generated_at": stamp(utcnow()), "scope": scope, "total": total, "included": len(data),
            "by_severity": {s: counts[s] for s in SEVERITIES}}
    return {"json": _json, "csv": _csv, "pdf": _pdf}[fmt](head, data)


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


def _pdf(head, data) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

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
    for d in data:
        ids = ", ".join(filter(None, [d["cve"], d["cwe"], f"CVSS {d['cvss']}" if d["cvss"] is not None else None]))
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
