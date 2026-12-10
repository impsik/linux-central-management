from __future__ import annotations

import asyncio
import logging
import smtplib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from functools import lru_cache

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal
from .distro_release import release_key_for_host
from .package_manager import package_manager_for_os
from .rpm_version import is_vulnerable as rpm_version_is_vulnerable
from ..models import CVEDefinition, CVEPackage, Host, HostPackage, HostPackageUpdate
from .background import run_blocking

logger = logging.getLogger(__name__)
SMTP_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class SeverityFinding:
    host_id: object
    agent_id: str
    hostname: str
    package_name: str
    installed_version: str
    candidate_version: str | None
    candidate_fixes: bool | None
    cve_id: str
    severity: float
    fixed_version: str
    release: str
    vendor_severity: str | None = None


@dataclass(frozen=True)
class PackageSeverityFinding:
    host_id: object
    agent_id: str
    hostname: str
    package_name: str
    installed_version: str
    candidate_version: str | None
    candidate_fixes: bool | None
    severity: float
    fixed_version: str
    release: str
    cve_ids: tuple[str, ...]

    @property
    def cve_count(self) -> int:
        return len(self.cve_ids)


def _online_cutoff() -> datetime:
    grace = max(5, int(getattr(settings, "agent_online_grace_seconds", 30) or 30))
    return datetime.now(timezone.utc) - timedelta(seconds=grace)


def _host_release_codename(host: Host) -> str | None:
    return release_key_for_host(host.os_id, host.os_version)


def _parse_severity(value) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except Exception:
        text = str(value).strip().lower()
        # Ubuntu OVAL uses textual priorities rather than CVSS numbers.
        # Map them to stable numeric buckets so UI thresholds still work.
        priority_scores = {
            "negligible": 0.1,
            "unimportant": 0.1,
            "moderate": 6.9,
            "important": 8.9,
            "low": 3.9,
            "medium": 6.9,
            "high": 8.9,
            "critical": 10.0,
        }
        return priority_scores.get(text)


def _split_debian_version(value: str) -> tuple[int, str, str]:
    text = str(value or "").strip()
    epoch = 0
    if ":" in text:
        epoch_text, text = text.split(":", 1)
        if epoch_text.isdigit():
            epoch = int(epoch_text)
    if "-" in text:
        upstream, revision = text.rsplit("-", 1)
    else:
        upstream, revision = text, "0"
    return epoch, upstream, revision


def _debian_char_order(ch: str) -> int:
    if ch == "":
        return 0
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_debian_part(left: str, right: str) -> int:
    left = str(left or "")
    right = str(right or "")
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            lch = left[i] if i < len(left) and not left[i].isdigit() else ""
            rch = right[j] if j < len(right) and not right[j].isdigit() else ""
            l_order = _debian_char_order(lch)
            r_order = _debian_char_order(rch)
            if l_order != r_order:
                return (l_order > r_order) - (l_order < r_order)
            if lch:
                i += 1
            if rch:
                j += 1

        l_start = i
        while i < len(left) and left[i].isdigit():
            i += 1
        r_start = j
        while j < len(right) and right[j].isdigit():
            j += 1

        l_num = left[l_start:i].lstrip("0") or "0"
        r_num = right[r_start:j].lstrip("0") or "0"
        if len(l_num) != len(r_num):
            return (len(l_num) > len(r_num)) - (len(l_num) < len(r_num))
        if l_num != r_num:
            return (l_num > r_num) - (l_num < r_num)

    return 0


def _fallback_version_compare(installed: str, fixed: str) -> int:
    left_epoch, left_upstream, left_revision = _split_debian_version(installed)
    right_epoch, right_upstream, right_revision = _split_debian_version(fixed)
    if left_epoch != right_epoch:
        return (left_epoch > right_epoch) - (left_epoch < right_epoch)
    upstream_cmp = _compare_debian_part(left_upstream, right_upstream)
    if upstream_cmp:
        return upstream_cmp
    return _compare_debian_part(left_revision, right_revision)


def _version_lt(installed: str, fixed: str) -> bool:
    if not installed or not fixed:
        return False
    try:
        import apt_pkg

        try:
            apt_pkg.init_system()
        except Exception:
            pass
        return apt_pkg.version_compare(str(installed), str(fixed)) < 0
    except Exception:
        return _fallback_version_compare(str(installed), str(fixed)) < 0


def _load_cve_severity_map(db: Session, cve_ids: list[str]) -> dict[str, float]:
    if not cve_ids:
        return {}
    rows = db.execute(
        select(
            CVEDefinition.cve_id,
            func.coalesce(
                func.nullif(CVEDefinition.severity, ""),
                CVEDefinition.definition_data["severity"].as_string(),
            ),
        ).where(CVEDefinition.cve_id.in_(cve_ids))
    ).all()
    result: dict[str, float] = {}
    for cve_id, severity in rows:
        sev = _parse_severity(severity)
        if sev is not None:
            result[str(cve_id)] = sev
    return result


def collect_high_severity_findings(
    db: Session, *, min_severity: float = 7.0, hosts: list[Host] | None = None,
    include_unrated: bool = False,
) -> list[SeverityFinding]:
    findings: list[SeverityFinding] = []
    if hosts is None:
        hosts = list(db.scalars(select(Host).where(Host.last_seen >= _online_cutoff())))
    if not hosts:
        return findings

    host_release_map = {host.id: _host_release_codename(host) for host in hosts}
    releases = sorted({r for r in host_release_map.values() if r})
    if not releases:
        return findings
    # Before the first sync (or for releases without CVEs), there is no reason
    # to read any installed-package inventory, regardless of fleet size.
    if db.execute(select(CVEPackage.id).where(CVEPackage.release.in_(releases)).limit(1)).first() is None:
        return findings

    host_ids = [host.id for host in hosts if host_release_map[host.id]]
    # Debian's security tracker keys advisories by source package. Upgraded
    # agents supply the source/version alongside the installed binary inventory.
    debian_ids = [host.id for host in hosts if host.os_id == "debian"]
    use_source = include_unrated and bool(debian_ids)
    lookup_name = case((HostPackage.host_id.in_(debian_ids), func.coalesce(HostPackage.source_name, HostPackage.name)),
                       else_=HostPackage.name) if use_source else HostPackage.name
    lookup_version = case((HostPackage.host_id.in_(debian_ids), func.coalesce(HostPackage.source_version, HostPackage.version)),
                          else_=HostPackage.version) if use_source else HostPackage.version
    all_pkg_names = sorted(db.execute(
        select(lookup_name).where(HostPackage.host_id.in_(host_ids)).distinct()
    ).scalars().all())
    if not all_pkg_names:
        return findings

    # Fleet-wide inventories often repeat the same packages. Resolve relevant
    # CVEs first, using scalar columns rather than constructing package ORM
    # objects for every installed package on every host.
    policy_conditions = (
        (CVEPackage.status == "released", CVEPackage.fixed_version.not_in(("", "0")))
        if include_unrated else ()
    )
    cve_rows = (
        db.execute(
            select(CVEPackage.cve_id, CVEPackage.package_name, CVEPackage.release,
                   CVEPackage.fixed_version, CVEPackage.severity)
            .where(CVEPackage.release.in_(releases), CVEPackage.package_name.in_(all_pkg_names),
                   *policy_conditions)
        )
        .all()
    )
    severity_map = {} if include_unrated else _load_cve_severity_map(db, sorted({str(r.cve_id) for r in cve_rows}))

    by_release_pkg: dict[tuple[str, str], list[tuple[str, str, float, str | None]]] = {}
    names_by_release: dict[str, set[str]] = {}
    for row in cve_rows:
        raw_severity = row.severity if include_unrated else None
        severity = _parse_severity(raw_severity) if include_unrated else severity_map.get(str(row.cve_id))
        if (severity is None or (not include_unrated and not severity)) and row.severity:
            raw_severity = row.severity
            severity = _parse_severity(raw_severity)
        vendor_severity = None
        if severity and raw_severity:
            try:
                float(raw_severity)
            except ValueError:
                vendor_severity = raw_severity.strip().lower()
        if include_unrated and (severity is None or not 0 <= severity <= 10):
            severity = -1.0
        if severity is None or severity <= float(min_severity):
            continue
        release, name = str(row.release), str(row.package_name)
        by_release_pkg.setdefault((release, name), []).append((str(row.cve_id), row.fixed_version, severity, vendor_severity))
        names_by_release.setdefault(release, set()).add(name)
    if not by_release_pkg:
        return findings

    host_ids_by_release = {
        release: [host_id for host_id in host_ids if host_release_map[host_id] == release]
        for release in names_by_release
    }

    def relevant_packages(model, name):
        return or_(*(and_(model.host_id.in_(host_ids_by_release[release]), name.in_(sorted(names)))
                     for release, names in names_by_release.items()))

    if include_unrated:
        columns = (HostPackage.arch, lookup_name.label("lookup_name"), lookup_version.label("version"))
    else:
        columns = (HostPackage.version,)
    pkg_rows = db.execute(select(HostPackage.host_id, HostPackage.name, *columns)
                          .where(relevant_packages(HostPackage, lookup_name))).all()
    if not pkg_rows:
        return findings
    if include_unrated:
        update_names = {row.name for row in pkg_rows} | {f"{row.name}:{row.arch}" for row in pkg_rows}
        relevant_updates = and_(HostPackageUpdate.host_id.in_(host_ids), HostPackageUpdate.name.in_(sorted(update_names)))
    else:
        relevant_updates = relevant_packages(HostPackageUpdate, HostPackageUpdate.name)
    update_rows = db.execute(
        select(HostPackageUpdate.host_id, HostPackageUpdate.name, HostPackageUpdate.candidate_version)
        .where(relevant_updates, HostPackageUpdate.update_available.is_(True))
    ).all()
    # Existing reports keep their single result per binary; automatic planning
    # preserves the architecture when a matching candidate identifies it.
    by_host = {}
    if include_unrated:
        for row in pkg_rows:
            by_host.setdefault(row.host_id, []).append(row)
    else:
        for row in pkg_rows:
            by_host.setdefault(row.host_id, {})[row.name] = row
        by_host = {host_id: list(rows.values()) for host_id, rows in by_host.items()}
    upd_map = {(row.host_id, row.name): row.candidate_version for row in update_rows}
    # Repeated versions across hosts/CVEs need one comparison per request. Keep
    # the cache bounded and local so inventories and CVE changes are never stale.
    deb_version_lt = lru_cache(maxsize=8192)(_version_lt)
    rpm_version_lt = lru_cache(maxsize=8192)(rpm_version_is_vulnerable)

    for host in hosts:
        release = host_release_map.get(host.id)
        if not release:
            continue
        version_lt = rpm_version_lt if package_manager_for_os(host.os_id) == "rpm" else deb_version_lt
        for pkg in by_host.get(host.id, []):
            pkg_name, installed_version = pkg.name, pkg.version
            cve_package = pkg.lookup_name if include_unrated else pkg_name
            records = by_release_pkg.get((release, cve_package), [])
            for cve_id, fixed_version, severity, vendor_severity in records:
                if not version_lt(installed_version, fixed_version):
                    continue
                qualified = f"{pkg.name}:{pkg.arch}" if include_unrated else pkg_name
                candidate_version = upd_map.get((host.id, qualified)) if include_unrated else None
                display_name = qualified if candidate_version else pkg_name
                candidate_version = candidate_version or upd_map.get((host.id, pkg_name))
                findings.append(
                    SeverityFinding(
                        host_id=host.id,
                        agent_id=str(host.agent_id),
                        hostname=str(host.hostname),
                        package_name=str(display_name),
                        installed_version=str(installed_version),
                        candidate_version=str(candidate_version) if candidate_version else None,
                        candidate_fixes=(not version_lt(str(candidate_version), fixed_version)) if candidate_version else None,
                        cve_id=cve_id,
                        severity=severity,
                        fixed_version=str(fixed_version),
                        release=release,
                        vendor_severity=vendor_severity,
                    )
                )

    findings.sort(key=lambda item: (-item.severity, item.hostname, item.package_name, item.cve_id))
    return findings


def merge_findings_by_package(findings: list[SeverityFinding]) -> list[PackageSeverityFinding]:
    grouped: dict[tuple[object, str, str], list[SeverityFinding]] = {}
    for item in findings:
        grouped.setdefault((item.host_id, item.release, item.package_name), []).append(item)

    merged: list[PackageSeverityFinding] = []
    for rows in grouped.values():
        rows = sorted(rows, key=lambda item: (-item.severity, item.cve_id))
        top = rows[0]
        fixed_versions = sorted({item.fixed_version for item in rows if item.fixed_version})
        merged.append(
            PackageSeverityFinding(
                host_id=top.host_id,
                agent_id=top.agent_id,
                hostname=top.hostname,
                package_name=top.package_name,
                installed_version=top.installed_version,
                candidate_version=top.candidate_version,
                candidate_fixes=all(item.candidate_fixes is True for item in rows) if top.candidate_version else None,
                severity=max(item.severity for item in rows),
                fixed_version=", ".join(fixed_versions),
                release=top.release,
                cve_ids=tuple(sorted({item.cve_id for item in rows})),
            )
        )

    merged.sort(key=lambda item: (-item.severity, item.hostname, item.package_name))
    return merged


def format_report(findings: list[SeverityFinding]) -> str:
    now = datetime.now(timezone.utc)
    package_findings = merge_findings_by_package(findings)
    lines = [
        f"High severity CVE report generated at {now.isoformat()}",
        f"Threshold: severity > 7",
        f"Affected packages: {len(package_findings)}",
        f"Merged CVEs: {len(findings)}",
        "",
    ]
    current_host = None
    for item in package_findings:
        if item.hostname != current_host:
            if current_host is not None:
                lines.append("")
            current_host = item.hostname
            lines.append(f"Host: {item.hostname} ({item.agent_id}) [{item.release}]")
        candidate = item.candidate_version or "unknown"
        remediation = "upgrade fixes" if item.candidate_fixes is True else "no fixed candidate" if item.candidate_fixes is False else "candidate unknown"
        lines.append(
            f"- package={item.package_name} severity={item.severity:.1f} installed={item.installed_version} candidate={candidate} fixed={item.fixed_version} remediation={remediation} cve_count={item.cve_count}"
        )
    return "\n".join(lines).rstrip() + "\n"


def send_report_via_smtp(*, recipient: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["To"] = recipient
    msg["From"] = "linux-central-management@localhost"
    msg["Subject"] = subject
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    msg.set_content(body)

    with smtplib.SMTP("localhost", timeout=SMTP_TIMEOUT_SECONDS) as smtp:
        smtp.send_message(msg)


def run_hourly_report_once(db: Session, *, min_severity: float = 7.0, recipient: str) -> dict[str, object]:
    findings = collect_high_severity_findings(db, min_severity=min_severity)
    if not findings:
        return {"sent": False, "finding_count": 0}

    body = format_report(findings)
    try:
        send_report_via_smtp(
            recipient=recipient,
            subject=f"High severity CVE report ({len(findings)} findings)",
            body=body,
        )
    except (OSError, smtplib.SMTPException) as exc:
        logger.warning("High severity CVE report email skipped: SMTP unavailable: %s", exc)
        return {"sent": False, "finding_count": len(findings), "email_error": str(exc)}
    return {"sent": True, "finding_count": len(findings)}


def _run_hourly_report() -> None:
    # SQLAlchemy sessions belong to the worker thread that creates and uses them.
    from ..config import settings

    with SessionLocal() as db:
        run_hourly_report_once(db, recipient=settings.cve_report_recipient)


async def cve_reporting_loop(stop_event: asyncio.Event, *, interval_s: float = 3600.0) -> None:
    while not stop_event.is_set():
        try:
            await run_blocking(_run_hourly_report)
        except Exception:
            logger.exception("CVE reporting tick failed")

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
        except asyncio.TimeoutError:
            pass
