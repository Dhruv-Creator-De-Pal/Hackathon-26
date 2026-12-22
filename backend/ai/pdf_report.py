"""Corporate monochrome PDF renderer."""

from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

BLACK = colors.HexColor("#111111")
DARK_GRAY = colors.HexColor("#3A3A3A")
MID_GRAY = colors.HexColor("#777777")
LIGHT_GRAY = colors.HexColor("#EEEEEE")
PALE_GRAY = colors.HexColor("#F7F7F7")
WHITE = colors.white


def _paragraph(value, style):
    raw_text = str(value if value is not None else "Not provided")
    text_parts = []
    for character in raw_text:
        try:
            character.encode("cp1252")
        except UnicodeEncodeError:
            text_parts.append(f"[U+{ord(character):04X}]")
        else:
            text_parts.append(character)
    text = escape("".join(text_parts))
    return Paragraph(text.replace("\n", "<br/>"), style)


def _styles():
    base = getSampleStyleSheet()
    return {
        "eyebrow": ParagraphStyle(
            "ReportEyebrow", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=8, leading=10, textColor=MID_GRAY, spaceAfter=5,
        ),
        "title": ParagraphStyle(
            "ReportTitle", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=22, leading=26, alignment=TA_LEFT, textColor=BLACK,
            spaceAfter=5,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle", parent=base["Normal"], fontName="Helvetica",
            fontSize=9, leading=13, textColor=DARK_GRAY, spaceAfter=14,
        ),
        "section": ParagraphStyle(
            "ReportSection", parent=base["Heading2"], fontName="Helvetica-Bold",
            fontSize=12, leading=15, textColor=BLACK, spaceBefore=12,
            spaceAfter=6, keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "ReportBody", parent=base["BodyText"], fontName="Helvetica",
            fontSize=9, leading=13, textColor=BLACK, spaceAfter=5,
        ),
        "small": ParagraphStyle(
            "ReportSmall", parent=base["BodyText"], fontName="Helvetica",
            fontSize=8, leading=11, textColor=DARK_GRAY,
        ),
        "table_header": ParagraphStyle(
            "ReportTableHeader", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=8, leading=10, textColor=WHITE,
        ),
        "table_cell": ParagraphStyle(
            "ReportTableCell", parent=base["Normal"], fontName="Helvetica",
            fontSize=8, leading=11, textColor=BLACK,
        ),
    }


def _table(rows, widths, header=True):
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("GRID", (0, 0), (-1, -1), 0.35, MID_GRAY),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    if header:
        commands.extend([
            ("BACKGROUND", (0, 0), (-1, 0), BLACK),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE_GRAY]),
        ])
    else:
        commands.extend([
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_GRAY),
            ("ROWBACKGROUNDS", (1, 0), (-1, -1), [WHITE, PALE_GRAY]),
        ])
    table.setStyle(TableStyle(commands))
    return table


def _p(text, style):
    return _paragraph(text, style)


def _metadata_table(email, styles):
    location = email.get("geolocation") or {}
    location_text = ", ".join(
        str(location[key])
        for key in ("city", "country")
        if location.get(key)
    ) or "Unavailable"
    coordinates = [
        location.get("latitude"),
        location.get("longitude"),
    ]
    if all(value is not None for value in coordinates):
        location_text += f" ({coordinates[0]}, {coordinates[1]})"

    rows = [
        [_p("Field", styles["table_header"]), _p("Value", styles["table_header"])],
    ]
    metadata = [
        ("Message ID", email.get("id")),
        ("Sender", email.get("from")),
        ("Sender domain", email.get("domain")),
        ("Rule-based score / 100", email.get("score")),
        ("Candidate origin IP", email.get("origin_ip")),
        ("GeoIP location", location_text),
        ("Network organization", email.get("network_organization")),
        ("Authentication result", email.get("authentication_result")),
    ]
    rows.extend([
        [_p(label, styles["table_cell"]), _p(value, styles["table_cell"])]
        for label, value in metadata
    ])
    return _table(rows, [45 * mm, 125 * mm])


def _email_section(email, index, styles):
    story = [
        _p(f"Email {index}: {email.get('subject') or email.get('id') or 'Analysis'}", styles["section"]),
        _metadata_table(email, styles),
    ]

    findings = email.get("findings") or []
    story.append(_p("Rule-based findings", styles["section"]))
    if findings:
        rows = [[
            _p("Finding", styles["table_header"]),
            _p("Points", styles["table_header"]),
            _p("Details", styles["table_header"]),
        ]]
        for finding in findings:
            rows.append([
                _p(finding.get("code", "Finding"), styles["table_cell"]),
                _p(finding.get("points", 0), styles["table_cell"]),
                _p(finding.get("description", ""), styles["table_cell"]),
            ])
        story.append(_table(rows, [38 * mm, 20 * mm, 112 * mm]))
    else:
        story.append(_p(
            "No rule-based findings were supplied. This does not prove the email is safe.",
            styles["body"],
        ))

    links = email.get("links") or []
    story.append(_p("Extracted links", styles["section"]))
    if links:
        rows = [[
            _p("Link text", styles["table_header"]),
            _p("Destination", styles["table_header"]),
        ]]
        for link in links:
            if isinstance(link, (list, tuple)) and len(link) >= 2:
                label, target = link[0], link[1]
            elif isinstance(link, dict):
                label, target = link.get("text", ""), link.get("url", "")
            else:
                label, target = "", link
            rows.append([
                _p(label, styles["table_cell"]),
                _p(target, styles["table_cell"]),
            ])
        story.append(_table(rows, [55 * mm, 115 * mm]))
    else:
        story.append(_p("No links were supplied.", styles["body"]))
    return story


def _footer(canvas, document):
    canvas.saveState()
    width, _ = A4
    canvas.setStrokeColor(MID_GRAY)
    canvas.setLineWidth(0.5)
    canvas.line(20 * mm, 15 * mm, width - 20 * mm, 15 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(DARK_GRAY)
    canvas.drawString(20 * mm, 10 * mm, "CONFIDENTIAL | INTERNAL SECURITY REVIEW")
    canvas.drawRightString(width - 20 * mm, 10 * mm, f"PAGE {document.page}")
    canvas.restoreState()


def write_pdf(report_data, output_path):
    """Write a clean black-and-white PDF report."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = _styles()
    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=22 * mm,
        title="Email Threat Assessment",
        author="Email Security Analysis",
    )

    emails = report_data.get("email_analyses", [])
    review = report_data.get("ai_review") or {}

    story = [
        _p("EMAIL SECURITY | FORENSIC REVIEW", styles["eyebrow"]),
        _p("Email Threat Assessment", styles["title"]),
        _p(
            "Structured analysis for internal security review. "
            "AI narrative is advisory; source findings and score remain authoritative.",
            styles["subtitle"],
        ),
        _p("Executive assessment", styles["section"]),
        _p(review.get("executive_summary", "AI review was not supplied."), styles["body"]),
        _p(
            "Rule-based scores are preserved from the email checker and shown per message. "
            "They are heuristics, not calibrated probabilities.",
            styles["body"],
        ),
        _p(review.get("risk_interpretation", ""), styles["body"]),
    ]

    for index, email in enumerate(emails, start=1):
        story.extend(_email_section(email, index, styles))

    coverage = report_data.get("analysis_coverage") or {}
    story.append(_p("Analysis completeness", styles["section"]))
    for item in coverage.get("completed", []):
        story.append(_p(f"COMPLETED  |  {item}", styles["small"]))
    for item in coverage.get("not_available", []):
        story.append(_p(f"NOT AVAILABLE  |  {item}", styles["small"]))

    story.append(_p("Known scanner limitations", styles["section"]))
    for item in coverage.get("scanner_limitations", []):
        story.append(_p(f"- {item}", styles["small"]))

    if review.get("recommendations"):
        story.append(_p("Recommendations", styles["section"]))
        for item in review["recommendations"]:
            story.append(_p(f"- {item}", styles["body"]))
    if review.get("limitations"):
        story.append(_p("AI review limitations", styles["section"]))
        for item in review["limitations"]:
            story.append(_p(f"- {item}", styles["small"]))

    development_status = report_data.get("development_status")
    if development_status and development_status != {
        "note": "No separate project development-status list was supplied."
    }:
        story.append(_p("Project development status", styles["section"]))
        story.append(_p(
            json_compact(development_status),
            styles["small"],
        ))

    story.extend([
        Spacer(1, 8),
        _p(
            "This report supports triage only. GeoIP approximates network location; "
            "header-derived addresses may be untrusted. Do not treat this report as "
            "proof of sender identity or legal attribution. The companion JSON preserves "
            "the raw message; retain it with the original email and conduct analyst review.",
            styles["small"],
        ),
    ])

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return output_path


def json_compact(value):
    import json

    return json.dumps(value, ensure_ascii=False, indent=2)
