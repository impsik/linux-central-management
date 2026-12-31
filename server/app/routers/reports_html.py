from __future__ import annotations

import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template
from typing import Annotated, Literal
from urllib.parse import urlencode
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from io import BytesIO

from openpyxl import Workbook
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import require_ui_user
from ..models import Host, HostUser
from ..routers.reports import hosts_updates_report
from ..services.cve_patch_history import CVE_ID
from ..services.cve_patch_report import (
    REPORT_TIME_FORMAT,
    REPORT_TIME_NOTE,
    PatchHistoryReport,
    load_patch_history_report,
    patch_report_distribution,
    patch_report_result,
    patch_report_source,
    patch_report_timestamp,
)
from ..services.cve_patch_report_pdf import history_text_cells, render_history_pdf, render_patch_history_pdf
from ..services.cve_reporting import collect_high_severity_findings, merge_findings_by_package
from ..services.db_utils import transaction
from ..services.hosts import is_host_online
from ..services.job_wait import wait_for_job_run
from ..services.jobs import create_job_with_runs, push_job_to_agents
from ..services.json_utils import loads_or
from ..services.package_history import (
    PACKAGE_ACTION_LABELS, PACKAGE_HISTORY_EXPORT_LIMIT, PackageHistoryFilters, list_package_history,
)
from ..services.user_scopes import is_host_visible_to_user

router = APIRouter(prefix="/reports", tags=["reports"])


HISTORY_REPORT = Template(
    (Path(__file__).resolve().parents[1] / "templates" / "cve_patch_report.html").read_text(encoding="utf-8")
)


def _patch_report_time(value: datetime, zone: ZoneInfo) -> str:
    local = value.astimezone(zone)
    return f'<time datetime="{local.isoformat()}">{local:{REPORT_TIME_FORMAT}}</time>'


PACKAGE_HISTORY_HEADINGS = ("Event time", "Host", "Distribution", "Package", "Action", "Versions", "Source", "Initiated by")
PACKAGE_HISTORY_TIME_NOTE = (
    "APT shows the dpkg event time. DNF shows transaction completion time. "
    "Dependency counts refer to automatic installs in the same transaction."
)


def _dependency_count(count: int) -> str:
    return f"+ {count} {'dependency' if count == 1 else 'dependencies'}"


def _package_history_fields(row: dict, *, for_pdf: bool = False) -> list[list[str]]:
    versions = [f'{label} {row[key]}' for label, key in (("Before", "before_version"), ("After", "after_version")) if row[key]]
    source = [row["source"]]
    if row["transaction_id"]:
        source.append(f'Transaction {row["transaction_id"]}')
    package = [value for value in (row["package"], row["arch"]) if value]
    if for_pdf and row["dependency_count"]:
        package.append(_dependency_count(row["dependency_count"]))
    return [
        [value for value in (row["hostname"], row["ip_address"]) if value],
        [row["distribution"]],
        package,
        [row["action_label"]],
        versions,
        source,
        [row["initiated_by"]],
    ]


def _package_history_html_row(row: dict, zone: ZoneInfo) -> str:
    cells = ["<br>".join(map(escape, lines)) for lines in _package_history_fields(row)]
    count = _dependency_count(row["dependency_count"])
    if packages := row["dependencies"]:
        names = "".join(f"<li><code>{escape(package)}</code></li>" for package in packages)
        cells[2] += f"<details><summary>{count}</summary><ul>{names}</ul></details>"
    elif row["dependency_count"]:
        cells[2] += f'<div class="secondary">{count}</div>'
    return (
        f'<tr><td>{_patch_report_time(row["occurred_at"], zone)}</td>'
        + "".join(f"<td>{cell}</td>" for cell in cells)
        + "</tr>"
    )


class PackageHistoryExport(PackageHistoryFilters):
    download: bool = False


@router.get("/package-history.{format}", response_class=Response)
def export_package_history(
    format: Literal["html", "pdf"],
    filters: Annotated[PackageHistoryExport, Query()],
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    result = list_package_history(db, user, filters, limit=PACKAGE_HISTORY_EXPORT_LIMIT + 1)
    records, hosts = result["items"], result["hosts"]
    if len(records) > PACKAGE_HISTORY_EXPORT_LIMIT or result["total"] > PACKAGE_HISTORY_EXPORT_LIMIT:
        raise HTTPException(422, f"Narrow the filters to export at most {PACKAGE_HISTORY_EXPORT_LIMIT} records")
    zone = ZoneInfo(filters.tz)
    generated = datetime.now(timezone.utc)
    package = filters.package.strip()
    title = f"{package} package history" if package else "Package history"
    scope = " · ".join(filter(None, (
        f"Host {filters.host.strip()}" if filters.host.strip() else "",
        f"Distribution {filters.distribution.strip()}" if filters.distribution.strip() else "",
        PACKAGE_ACTION_LABELS.get(filters.action, ""),
        f"From {filters.since}" if filters.since else "",
        f"Through {filters.until}" if filters.until else "",
    )))
    headers = {"Cache-Control": "no-store"}
    if format == "pdf":
        cells = [
            history_text_cells([[row["occurred_at"].astimezone(zone).strftime(REPORT_TIME_FORMAT)]]
                               + _package_history_fields(row, for_pdf=True))
            for row in records
        ]
        return Response(
            render_history_pdf(
                title=title, zone=zone, generated_at=generated, scope=scope, headings=PACKAGE_HISTORY_HEADINGS,
                shares=(.140, .182, .096, .124, .080, .137, .108, .133), body=cells, host_summary="Hosts with matching events",
                hosts=hosts, time_note=PACKAGE_HISTORY_TIME_NOTE, empty_message="No matching package events.",
                footer_title="Package history",
            ),
            media_type="application/pdf",
            headers={**headers, "Content-Disposition": 'attachment; filename="package-history.pdf"'},
        )

    headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    links = ""
    if filters.download:
        headers["Content-Disposition"] = 'attachment; filename="package-history.html"'
    else:
        query = escape(urlencode({key: val for key, val in filters.model_dump(exclude_none=True).items() if val}))
        links = (f'<a class="download" href="/reports/package-history.html?{query}&amp;download=true">Download HTML</a> '
                 f'<a class="download" href="/reports/package-history.pdf?{query}">Download PDF</a>')
    rows = "".join(_package_history_html_row(row, zone) for row in records)
    return HTMLResponse(
        HISTORY_REPORT.substitute(
            title=escape(title), scope=f'<p class="secondary">{escape(scope)}</p>' if scope else "",
            generated=_patch_report_time(generated, zone), timezone=escape(zone.key), hosts=hosts,
            host_summary="Hosts with matching events", count=len(records), download_link=links,
            time_note=PACKAGE_HISTORY_TIME_NOTE,
            headings="".join(f'<th scope="col">{heading}</th>' for heading in PACKAGE_HISTORY_HEADINGS),
            rows=rows or f'<tr><td colspan="{len(PACKAGE_HISTORY_HEADINGS)}">No matching package events.</td></tr>',
        ),
        headers=headers,
    )


def _patch_report_row(row: dict, report: PatchHistoryReport) -> str:
    host = f'<strong>{escape(row["hostname"])}</strong>'
    if row["ip_address"]:
        host += f'<div class="secondary">{escape(row["ip_address"])}</div>'
    if row["host_removed"]:
        host += '<div class="secondary">Removed from inventory</div>'
    distribution = patch_report_distribution(row) or "—"
    packages = "<br>".join(f"<code>{escape(name)}</code>" for name in row["packages"]) or "—"
    if row.get("before_version"):
        packages += f'<div class="secondary">{escape(row["before_version"])} → {escape(row["after_version"])}</div>'
    source = escape(patch_report_source(row))
    if row["job_id"]:
        source += f'<div class="secondary"><code>{escape(row["job_id"])}</code></div>'
    result = patch_report_result(row)
    timestamp, event = patch_report_timestamp(row)
    applied = ' class="applied"' if row["outcome"] == "applied" else ""
    cve = "" if report.cve else f'<td><code>{escape(row["cve"])}</code></td>'
    return (
        f'<tr><td>{_patch_report_time(timestamp, report.zone)}<div class="secondary">{event}</div></td>{cve}'
        f'<th scope="row">{host}</th><td>{escape(distribution)}</td><td>{packages}</td>'
        f'<td>{source}</td><td>{escape(row["initiated_by"])}</td><td{applied}>{result}</td></tr>'
    )


def _get_patch_report(
    db: Session, user, cve: str, tz: str, host: str, distribution: str, record_ids: tuple[str, ...] = (),
) -> PatchHistoryReport:
    cve = cve.strip().upper()
    if cve and not CVE_ID.fullmatch(cve):
        raise HTTPException(400, "Enter a CVE ID such as CVE-2026-66046")
    try:
        zone = ZoneInfo(tz)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise HTTPException(400, "Unknown time zone") from exc

    return load_patch_history_report(
        db, user, cve, zone, host=host.strip(), distribution=distribution.strip(), record_ids=record_ids,
    )


def _patch_html_response(report: PatchHistoryReport, *, download: bool) -> HTMLResponse:
    rows = "".join(_patch_report_row(row, report) for row in report.records)
    download_link = ""
    if not download:
        query = {"cve": report.cve, "host": report.host, "distribution": report.distribution, "tz": report.zone.key}
        pdf_query = escape(urlencode({k: v for k, v in query.items() if v}))
        download_link = (
            f'<a class="download" href="/reports/cve-patch-history.html?{pdf_query}&amp;download=true">Download HTML</a> '
            f'<a class="download" href="/reports/cve-patch-history.pdf?{pdf_query}">Download PDF</a>'
        )
    headers = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    }
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{report.filename_stem}.html"'

    headings = ("Event time",) + (() if report.cve else ("CVE",)) + (
        "Host", "Distribution", "Packages", "Source", "Initiated by", "Result",
    )
    scope = f'<p class="secondary">{escape(report.scope)}</p>' if report.scope else ""
    return HTMLResponse(
        HISTORY_REPORT.substitute(
            title=escape(report.title),
            scope=scope,
            generated=_patch_report_time(report.generated_at, report.zone),
            timezone=escape(report.zone.key),
            hosts=report.applied_hosts,
            host_summary="Hosts with confirmed upgrades",
            count=len(report.records),
            download_link=download_link,
            time_note=escape(REPORT_TIME_NOTE),
            headings="".join(f'<th scope="col">{heading}</th>' for heading in headings),
            rows=rows or f'<tr><td colspan="{len(headings)}">No patch history found.</td></tr>',
        ),
        headers=headers,
    )


def _patch_pdf_response(report: PatchHistoryReport) -> Response:
    return Response(
        content=render_patch_history_pdf(report),
        media_type="application/pdf",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{report.filename_stem}.pdf"',
        },
    )


@router.get("/cve-patch-history.html", response_class=HTMLResponse)
def cve_patch_history_html(
    cve: str = Query(default="", max_length=64),
    tz: str = Query(default="UTC", max_length=128),
    download: bool = False,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
    host: Annotated[str, Query(max_length=255)] = "",
    distribution: Annotated[str, Query(max_length=128)] = "",
):
    report = _get_patch_report(db, user, cve, tz, host, distribution)
    return _patch_html_response(report, download=download)


@router.get("/cve-patch-history.pdf", response_class=Response, responses={200: {"content": {"application/pdf": {}}}})
def cve_patch_history_pdf(
    cve: str = Query(default="", max_length=64),
    tz: str = Query(default="UTC", max_length=128),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
    host: Annotated[str, Query(max_length=255)] = "",
    distribution: Annotated[str, Query(max_length=128)] = "",
):
    return _patch_pdf_response(_get_patch_report(db, user, cve, tz, host, distribution))


PatchRecordId = Annotated[
    str, Field(pattern=r"^(portal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|package-log:[0-9a-f]{64})$"),
]


class PatchHistoryExport(BaseModel):
    cve: str = Field(default="", max_length=64)
    host: str = Field(default="", max_length=255)
    distribution: str = Field(default="", max_length=128)
    tz: str = Field(default="UTC", max_length=128)
    format: Literal["html", "pdf"]
    record_ids: list[PatchRecordId] = Field(min_length=1)


@router.post("/cve-patch-history/export", response_class=Response)
def export_selected_patch_history(
    payload: PatchHistoryExport,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    report = _get_patch_report(
        db, user, payload.cve, payload.tz, payload.host, payload.distribution, tuple(dict.fromkeys(payload.record_ids)),
    )
    if payload.format == "pdf":
        return _patch_pdf_response(report)
    return _patch_html_response(report, download=True)


@router.get("/hosts-updates.html", response_class=HTMLResponse)
def hosts_updates_html(
    only_pending: bool = True,
    online_only: bool = False,
    sort: str = "security_updates",
    order: str = "desc",
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    data = hosts_updates_report(
        only_pending=only_pending,
        online_only=online_only,
        sort=sort,
        order=order,
        limit=5000,
        offset=0,
        db=db,
        user=user,
    )

    now = datetime.now(timezone.utc)
    ts = now.isoformat()

    def esc(s: str) -> str:
        return (
            str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    rows = data.get("items") or []

    html_rows = []
    for r in rows:
        host = esc(r.get("hostname") or r.get("agent_id") or "")
        agent_id = esc(r.get("agent_id") or "")
        ip = esc(r.get("ip_address") or "")
        os_name = esc(((r.get("os_id") or "") + " " + (r.get("os_version") or "")).strip() or "-")
        kernel = esc(r.get("kernel") or "-")
        sec = int(r.get("security_updates") or 0)
        upd = int(r.get("updates") or 0)
        online = "online" if r.get("is_online") else "offline"
        last_seen = esc(r.get("last_seen") or "")

        html_rows.append(
            f"<tr>"
            f"<td><b>{host}</b><div class='report-muted'>{agent_id}{(' • ' + ip) if ip else ''}</div></td>"
            f"<td>{os_name}</td>"
            f"<td><code class='report-code'>{kernel}</code></td>"
            f"<td class='num'>{sec}</td>"
            f"<td class='num'>{upd}</td>"
            f"<td><span class='report-pill {online}'>{online}</span></td>"
            f"<td class='report-muted'>{last_seen}</td>"
            f"</tr>"
        )

    body = "\n".join(html_rows) if html_rows else "<tr><td colspan='7' class='report-muted'>No rows</td></tr>"

    def toggle_order(for_sort: str) -> str:
        if (sort or "") == for_sort:
            return "asc" if (order or "").lower() == "desc" else "desc"
        return "desc"

    def sort_link(label: str, key: str) -> str:
        next_order = toggle_order(key)
        arrow = ""
        if (sort or "") == key:
            arrow = " ▼" if (order or "").lower() == "desc" else " ▲"
        href = (
            f"/reports/hosts-updates.html?only_pending={str(only_pending).lower()}"
            f"&online_only={str(online_only).lower()}&sort={key}&order={next_order}"
        )
        return f"<a href='{esc(href)}' class='report-sort-link'>{esc(label)}{arrow}</a>"

    filename = f"pending-updates-{now.strftime('%Y%m%d-%H%M%S')}Z.html"

    return HTMLResponse(
        content=f"""<!doctype html>
<html>
<head>
  <meta charset='utf-8' />
  <title>Fleet Report - Pending Updates</title>
  <link rel='stylesheet' href='/assets/fleet-ui.css' />
  <link rel='stylesheet' href='/assets/fleet-theme-tokens.css' />
  <script src='/assets/fleet-theme-bootstrap.js'></script>
</head>
<body class='fleet-report'>
  <h1>Pending Updates Report</h1>
  <div class='report-meta'>Generated: {esc(ts)} UTC • only_pending={esc(str(only_pending))} • online_only={esc(str(online_only))} • sort={esc(sort)} {esc(order)} • rows={len(rows)}</div>
  <div class='report-wrap'>
    <table class='report-table'>
      <thead>
        <tr>
          <th>{sort_link('Host','hostname')}</th>
          <th>{sort_link('OS','os_version')}</th>
          <th>{sort_link('Kernel','kernel')}</th>
          <th class='num'>{sort_link('Security','security_updates')}</th>
          <th class='num'>{sort_link('All updates','updates')}</th>
          <th>Online</th>
          <th>{sort_link('Last seen','last_seen')}</th>
        </tr>
      </thead>
      <tbody>
        {body}
      </tbody>
    </table>
  </div>
</body>
</html>""",
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/cve-high-severity.html", response_class=HTMLResponse)
def cve_high_severity_html(
    min_severity: float = 7.0,
    sort: str = "severity",
    order: str = "desc",
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    findings = collect_high_severity_findings(db, min_severity=float(min_severity))
    package_findings = merge_findings_by_package(findings)
    host_ids = {item.host_id for item in package_findings}
    hosts = db.execute(select(Host).where(Host.id.in_(host_ids))).scalars().all() if host_ids else []
    visible_host_ids = {host.id for host in hosts if is_host_visible_to_user(db, user, host)}
    rows = [item for item in package_findings if item.host_id in visible_host_ids]

    reverse = (order or "desc").lower() == "desc"
    key_map = {
        "severity": lambda item: (item.severity, item.hostname, item.package_name),
        "hostname": lambda item: (item.hostname, item.severity, item.package_name),
        "package_name": lambda item: (item.package_name, item.severity, item.hostname),
    }
    rows.sort(key=key_map.get(sort, key_map["severity"]), reverse=reverse)

    now = datetime.now(timezone.utc)
    ts = now.isoformat()

    def esc(s: str) -> str:
        return (
            str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    html_rows = []
    for r in rows:
        sev_cls = "critical" if r.severity >= 9.0 else "high"
        cve_links = "<br>".join(
            f"<a href='https://ubuntu.com/security/{esc(cve)}' target='_blank' rel='noopener noreferrer'><code class='report-code'>{esc(cve)}</code></a>"
            for cve in r.cve_ids
        ) or "-"
        remediation = "Upgrade fixes" if r.candidate_fixes is True else "No fixed candidate" if r.candidate_fixes is False else "Candidate unknown"
        remediation_cls = "online" if r.candidate_fixes is True else "offline" if r.candidate_fixes is False else "high"
        html_rows.append(
            f"<tr>"
            f"<td><b>{esc(r.hostname)}</b><div class='report-muted'>{esc(r.agent_id)}</div></td>"
            f"<td><code class='report-code'>{esc(r.package_name)}</code></td>"
            f"<td>{cve_links}</td>"
            f"<td class='num'><span class='report-pill {sev_cls}'>{r.severity:.1f}</span></td>"
            f"<td><code class='report-code'>{esc(r.installed_version)}</code></td>"
            f"<td><code class='report-code'>{esc(r.candidate_version or '-')}</code></td>"
            f"<td><span class='report-pill {remediation_cls}'>{esc(remediation)}</span></td>"
            f"<td><code class='report-code'>{esc(r.fixed_version or '-')}</code></td>"
            f"<td>{esc(r.release)}</td>"
            f"<td class='num'>{r.cve_count}</td>"
            f"</tr>"
        )

    body = "\n".join(html_rows) if html_rows else "<tr><td colspan='10' class='report-muted'>No affected packages found on online hosts.</td></tr>"

    return HTMLResponse(
        content=f"""<!doctype html>
<html>
<head>
  <meta charset='utf-8' />
  <title>Fleet Report - High Severity CVE Packages</title>
  <link rel='stylesheet' href='/assets/fleet-ui.css' />
  <link rel='stylesheet' href='/assets/fleet-theme-tokens.css' />
  <script src='/assets/fleet-theme-bootstrap.js'></script>
</head>
<body class='fleet-report'>
  <h1>High Severity CVE Package Report</h1>
  <div class='report-meta'>Generated: {esc(ts)} UTC • min_severity={esc(str(min_severity))} • rows={len(rows)} • CVEs are merged per host/package for security-team review.</div>
  <div class='report-wrap'>
    <table class='report-table'>
      <thead>
        <tr>
          <th>Host</th>
          <th>Package</th>
          <th>CVE</th>
          <th class='num'>Max severity</th>
          <th>Installed</th>
          <th>Candidate</th>
          <th>Remediation</th>
          <th>Fixed version(s)</th>
          <th>Release</th>
          <th class='num'>Merged CVEs</th>
        </tr>
      </thead>
      <tbody>
        {body}
      </tbody>
    </table>
  </div>
</body>
</html>""",
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/hosts-updates.xlsx")
def hosts_updates_xlsx(
    only_pending: bool = True,
    online_only: bool = False,
    sort: str = "security_updates",
    order: str = "desc",
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    data = hosts_updates_report(
        only_pending=only_pending,
        online_only=online_only,
        sort=sort,
        order=order,
        limit=5000,
        offset=0,
        db=db,
        user=user,
    )

    rows = data.get("items") or []

    wb = Workbook()
    ws = wb.active
    ws.title = "Hosts Updates"

    ws.append(["Host", "Agent ID", "IP Address", "OS", "Kernel", "Security Updates", "All Updates", "Online", "Last Seen"])

    for row_index, r in enumerate(rows, start=2):
        last_seen = r.get("last_seen")
        # Excel does not support timezone-aware datetime cells.
        values = (
            r.get("hostname") or r.get("agent_id") or "",
            r.get("agent_id") or "",
            r.get("ip_address") or "",
            ((r.get("os_id") or "") + " " + (r.get("os_version") or "")).strip(),
            r.get("kernel") or "",
            int(r.get("security_updates") or 0),
            int(r.get("updates") or 0),
            "online" if r.get("is_online") else "offline",
            last_seen.isoformat() if isinstance(last_seen, datetime) else str(last_seen or ""),
        )
        for column, value in enumerate(values, start=1):
            cell = ws.cell(row=row_index, column=column)
            if isinstance(value, str):
                # Remove XML-invalid characters and override openpyxl's formula/error inference.
                cell.value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", value)
                cell.data_type = "s"
            else:
                cell.value = value

    # Simple width tuning for readability in Excel.
    widths = {"A": 28, "B": 28, "C": 18, "D": 24, "E": 22, "F": 16, "G": 14, "H": 10, "I": 28}
    for col, width in widths.items():
        ws.column_dimensions[col].width = width

    stream = BytesIO()
    wb.save(stream)
    stream.seek(0)

    filename = f"hosts-updates-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}Z.xlsx"
    return Response(
        content=stream.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/user-presence.html", response_class=HTMLResponse)
async def user_presence_html(
    username: str = Query(..., min_length=1, max_length=128),
    exact: bool = True,
    live_scan: bool = False,
    max_hosts: int = Query(120, ge=1, le=500),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    now = datetime.now(timezone.utc)
    ts = now.isoformat()

    def esc(s: str) -> str:
        return (
            str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    u = (username or "").strip()
    hosts = db.execute(select(Host).order_by(Host.hostname.asc(), Host.agent_id.asc()).limit(max_hosts)).scalars().all()
    visible_hosts = [h for h in hosts if is_host_visible_to_user(db, user, h)]

    rows: list[dict] = []
    skipped_offline = 0
    failed_hosts = 0

    async def query_host_users(agent_id: str) -> dict:
        with transaction(db):
            created = create_job_with_runs(
                db=db,
                job_type="query-users",
                payload={},
                agent_ids=[agent_id],
                commit=False,
            )
        await push_job_to_agents(
            agent_ids=[agent_id],
            job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-users"},
        )
        res = await wait_for_job_run(job_id=created.job.id, agent_id=agent_id, timeout_s=10, poll_interval_s=0.25)
        if not res.run:
            raise TimeoutError("query-users timeout")
        if res.run.status == "failed":
            raise RuntimeError(res.run.error or res.run.stderr or "query-users failed")
        return loads_or(res.run.stdout, {}) if getattr(res.run, "stdout", None) else {}

    for h in visible_hosts:
        if not live_scan:
            break
        if not is_host_online(h):
            skipped_offline += 1
            continue
        try:
            data = await query_host_users(h.agent_id)
            users = data.get("users") or []

            # Refresh cached host_users snapshot for this host (fast reports next time).
            with transaction(db):
                db.execute(delete(HostUser).where(HostUser.host_id == h.id))
                for item in users:
                    uname = str(item.get("username") or "").strip()
                    if not uname:
                        continue
                    db.add(
                        HostUser(
                            host_id=h.id,
                            username=uname,
                            uid=(int(item.get("uid")) if str(item.get("uid") or "").isdigit() else None),
                            gid=(int(item.get("gid")) if str(item.get("gid") or "").isdigit() else None),
                            home=(item.get("home") or "")[:512],
                            shell=(item.get("shell") or "")[:128],
                            has_sudo=bool(item.get("has_sudo", False)),
                            is_locked=bool(item.get("is_locked", False)),
                        )
                    )

            for item in users:
                uname = str(item.get("username") or "").strip()
                if not uname:
                    continue
                if exact and uname.lower() != u.lower():
                    continue
                if (not exact) and (u.lower() not in uname.lower()):
                    continue
                rows.append(
                    {
                        "host": h,
                        "username": uname,
                        "shell": item.get("shell") or "",
                        "home": item.get("home") or "",
                        "has_sudo": bool(item.get("has_sudo", False)),
                        "is_locked": bool(item.get("is_locked", False)),
                    }
                )
        except Exception:
            failed_hosts += 1

    # Fallback to cached table if no rows from live scan.
    if not rows:
        if exact:
            stmt = (
                select(HostUser, Host)
                .join(Host, Host.id == HostUser.host_id)
                .where(func.lower(HostUser.username) == u.lower())
                .order_by(Host.hostname.asc(), Host.agent_id.asc())
                .limit(5000)
            )
        else:
            stmt = (
                select(HostUser, Host)
                .join(Host, Host.id == HostUser.host_id)
                .where(func.lower(HostUser.username).like(f"%{u.lower()}%"))
                .order_by(Host.hostname.asc(), Host.agent_id.asc())
                .limit(5000)
            )
        for hu, h in db.execute(stmt).all():
            if not is_host_visible_to_user(db, user, h):
                continue
            rows.append(
                {
                    "host": h,
                    "username": hu.username,
                    "shell": hu.shell or "",
                    "home": hu.home or "",
                    "has_sudo": bool(getattr(hu, "has_sudo", False)),
                    "is_locked": bool(getattr(hu, "is_locked", False)),
                }
            )

    html_rows: list[str] = []
    for r in rows:
        h = r["host"]
        host = esc(h.hostname or h.agent_id or "")
        agent_id = esc(h.agent_id or "")
        ip = esc(h.ip_address or "")
        os_name = esc(((h.os_id or "") + " " + (h.os_version or "")).strip() or "-")
        last_seen = esc(h.last_seen.isoformat() if getattr(h, "last_seen", None) else "")
        shell = esc(r.get("shell") or "")
        home = esc(r.get("home") or "")
        sudo = "yes" if bool(r.get("has_sudo", False)) else "no"
        locked = "yes" if bool(r.get("is_locked", False)) else "no"

        html_rows.append(
            f"<tr>"
            f"<td><b>{host}</b><div class='report-muted'>{agent_id}{(' • ' + ip) if ip else ''}</div></td>"
            f"<td><code class='report-code'>{esc(r.get('username') or '')}</code></td>"
            f"<td>{os_name}</td>"
            f"<td><code class='report-code'>{shell or '-'}</code><div class='report-muted'>{home or '-'}</div></td>"
            f"<td>{sudo}</td>"
            f"<td>{locked}</td>"
            f"<td class='report-muted'>{last_seen}</td>"
            f"</tr>"
        )

    body = "\n".join(html_rows) if html_rows else "<tr><td colspan='7' class='report-muted'>No matching accounts found on scanned/visible hosts</td></tr>"

    return HTMLResponse(
        content=f"""<!doctype html>
<html>
<head>
  <meta charset='utf-8' />
  <title>Fleet Report - User Presence</title>
  <link rel='stylesheet' href='/assets/fleet-ui.css' />
  <link rel='stylesheet' href='/assets/fleet-theme-tokens.css' />
  <script src='/assets/fleet-theme-bootstrap.js'></script>
</head>
<body class='fleet-report'>
  <h1>User Presence Report</h1>
  <div class='report-meta'>Generated: {esc(ts)} UTC • username={esc(u)} • exact={esc(str(exact))} • rows={len(rows)} • scanned_hosts={len(visible_hosts)} • offline_skipped={skipped_offline} • failed_hosts={failed_hosts}</div>
  <div class='report-wrap'>
    <table class='report-table' style='min-width:920px;'>
      <thead>
        <tr>
          <th>Host</th>
          <th>User</th>
          <th>OS</th>
          <th>Shell / Home</th>
          <th>Sudo</th>
          <th>Locked</th>
          <th>Host last seen</th>
        </tr>
      </thead>
      <tbody>
        {body}
      </tbody>
    </table>
  </div>
</body>
</html>""",
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )
