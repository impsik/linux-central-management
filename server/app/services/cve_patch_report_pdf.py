"""Render a standalone PDF from a scoped patch history report."""

from html import escape
from io import BytesIO
from threading import Lock

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from .cve_patch_report import (
    PatchHistoryReport,
    REPORT_TIME_FORMAT,
    REPORT_TIME_NOTE,
    patch_report_distribution,
    patch_report_result,
    patch_report_source,
    patch_report_timestamp,
)

_TEXT = colors.HexColor("#182538")
_BLUE = colors.HexColor("#235A86")
_MUTED = colors.HexColor("#4B5B70")
_RULE = colors.HexColor("#D6DEE8")
_PDF_LOCK = Lock()

pdfmetrics.registerFont(TTFont("ReportVera", "Vera.ttf"))
pdfmetrics.registerFont(TTFont("ReportVeraBold", "VeraBd.ttf"))
pdfmetrics.registerFontFamily("ReportVera", normal="ReportVera", bold="ReportVeraBold")

_BODY = ParagraphStyle("Patch row", fontName="ReportVera", fontSize=9, leading=13, textColor=_TEXT)
_MUTED_BODY = ParagraphStyle("Patch details", parent=_BODY, fontSize=8.5, textColor=_MUTED)
_TABLE_HEADER = ParagraphStyle("Patch heading", parent=_BODY, fontName="ReportVeraBold")
_RESULT_OK = ParagraphStyle("Patch installed", parent=_BODY, fontName="ReportVeraBold", textColor=colors.HexColor("#1F6244"))
_BRAND = ParagraphStyle("Patch brand", parent=_TABLE_HEADER, fontSize=10, textColor=_BLUE)
_TITLE = ParagraphStyle("Patch title", parent=_TABLE_HEADER, fontSize=23, leading=29, spaceBefore=4, spaceAfter=6)


def _patch_cells(row: dict, report: PatchHistoryReport) -> list[Paragraph]:
    timestamp, event = patch_report_timestamp(row)
    when = timestamp.astimezone(report.zone).strftime(REPORT_TIME_FORMAT)
    host = [f'<b>{escape(row["hostname"])}</b>']
    if row["ip_address"]:
        host.append(escape(row["ip_address"]))
    if row["host_removed"]:
        host.append("Removed from inventory")

    packages = [escape(name) for name in row["packages"]] or ["-"]
    if row.get("before_version"):
        packages.append(f'{escape(row["before_version"])} to {escape(row["after_version"])}')

    source = [escape(patch_report_source(row))]
    if row["job_id"]:
        source.append(escape(row["job_id"]))
    identifiers = [Paragraph(f'{when}<br/><font size="8">{event}</font>', _BODY)]
    if not report.cve:
        identifiers.append(Paragraph(escape(row["cve"]), _BODY))
    return identifiers + [
        Paragraph("<br/>".join(host), _BODY),
        Paragraph(escape(patch_report_distribution(row) or "-"), _BODY),
        Paragraph("<br/>".join(packages), _BODY),
        Paragraph("<br/>".join(source), _BODY),
        Paragraph(escape(row["initiated_by"]), _BODY),
        Paragraph(patch_report_result(row), _RESULT_OK if row["outcome"] == "applied" else _BODY),
    ]


def render_patch_history_pdf(report: PatchHistoryReport) -> bytes:
    headings = ("Host", "Distribution", "Packages", "Source", "Initiated by", "Result")
    if report.cve:
        headings = ("Event time",) + headings
        shares = (.145, .204, .097, .160, .137, .132, .125)
    else:
        headings = ("Event time", "CVE") + headings
        shares = (.140, .120, .181, .090, .154, .112, .112, .091)
    return render_history_pdf(
        title=report.title, zone=report.zone, generated_at=report.generated_at, scope=report.scope,
        headings=headings, shares=shares, body=[_patch_cells(row, report) for row in report.records],
        host_summary="Hosts with confirmed upgrades", hosts=report.applied_hosts, time_note=REPORT_TIME_NOTE,
        empty_message="No patch history found.", footer_title=report.cve or "CVE patch history",
    )


def history_text_cells(values: list[list[str]]) -> list[Paragraph]:
    return [Paragraph("<br/>".join(map(escape, lines)), _BODY) for lines in values]


def render_history_pdf(
    *, title, zone, generated_at, scope, headings, shares, body, host_summary, hosts,
    time_note, empty_message, footer_title,
) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output, pagesize=landscape(A4), leftMargin=32, rightMargin=32, topMargin=34, bottomMargin=47,
        title=title, author="Linux Guardian",
    )
    rows = [[Paragraph(heading, _TABLE_HEADER) for heading in headings]]
    rows.extend(body)
    if not body:
        rows.append([Paragraph(empty_message, _BODY)] + [""] * (len(headings) - 1))
    table = LongTable(
        rows,
        colWidths=[(document.width - 12) * share for share in shares],
        repeatRows=1,
        splitInRow=1,
        hAlign="LEFT",
    )
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E9EFF6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, 0), (-1, -1), 0.45, _RULE),
    ]
    if not body:
        style.append(("SPAN", (0, 1), (-1, 1)))
    table.setStyle(TableStyle(style))

    generated = generated_at.astimezone(zone).strftime(REPORT_TIME_FORMAT)
    story = [
        Paragraph("Linux Guardian", _BRAND),
        Paragraph(escape(title), _TITLE),
        Paragraph(f"Generated {generated} / Time zone {escape(zone.key)}", _MUTED_BODY),
    ]
    if scope:
        story.append(Paragraph(escape(scope), _MUTED_BODY))
    story.extend([
        Spacer(1, 15),
        Paragraph(f"{host_summary} <b>{hosts}</b> / History records <b>{len(body)}</b>", _BODY),
        Spacer(1, 9),
        table,
        Spacer(1, 7),
        Paragraph(time_note, _MUTED_BODY),
    ])

    def page_footer(canvas, doc):
        left = doc.leftMargin + 6
        right = doc.pagesize[0] - doc.rightMargin - 6
        canvas.setStrokeColor(_RULE)
        canvas.line(left, 35, right, 35)
        canvas.setFillColor(_MUTED)
        canvas.setFont("ReportVera", 8)
        canvas.drawString(left, 22, f"{footer_title} / {zone.key}")
        canvas.drawRightString(right, 22, f"Page {doc.page}")

    # ReportLab embeds dynamic TrueType subsets using shared font objects.
    with _PDF_LOCK:
        document.build(story, onFirstPage=page_footer, onLaterPages=page_footer)
    return output.getvalue()
