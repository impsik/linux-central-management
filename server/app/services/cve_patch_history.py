from __future__ import annotations

import re
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import String, and_, case, cast, func, literal, or_, select, union_all
from sqlalchemy.orm import Session

from ..models import VerifiedRelatedFix, AuditEvent, CVEPackageHistory, Host, HostPackageEvent, Job, JobRun
from .history_attribution import history_initiator
from .jobs import CVE_AUTO_PATCH
from .package_names import sanitize_package_list
from .rbac import is_admin
from .user_scopes import filter_agent_ids_for_user

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_APT_UPGRADE = re.compile(r"^Unpacking (\S+) \(([^)\r\n]+)\) over \(([^)\r\n]+)\)", re.MULTILINE)
_APT_NO_CHANGE = re.compile(r"^0 upgraded, 0 newly installed, 0 to remove\b", re.MULTILINE)
_RPM_UPGRADED = re.compile(r"^Upgraded:[ \t]*\r?\n((?:[ \t]+[^\r\n]+\r?\n?)+)", re.MULTILINE)
_RPM_PACKAGE = re.compile(r"^([a-zA-Z0-9+._-]+)-[^\s-]+-[^\s-]+\.([a-zA-Z0-9_]+)$")
_RPM_NO_CHANGE = re.compile(r"^Nothing to do\.?\s*$", re.MULTILINE)


def _host_snapshot(host: Host) -> dict:
    return {
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "os_id": host.os_id,
        "os_version": host.os_version,
    }


def snapshot_cve_targets(db: Session, agent_ids: list[str]) -> dict[str, dict]:
    hosts = db.scalars(select(Host).where(Host.agent_id.in_(agent_ids)))
    return {host.agent_id: _host_snapshot(host) for host in hosts}


def _run_outcome(run: JobRun, packages: list[str]) -> tuple[str, str | None]:
    """Only label a run as applied when the package manager logs an actual upgrade."""
    if run.status == "failed" or run.exit_code not in (None, 0):
        return "failed", None
    output = run.stdout or ""
    if any(new != old and (name in packages or name.split(":", 1)[0] in packages)
           for name, new, old in _APT_UPGRADE.findall(output)):
        return "applied", "apt"
    rpm_summary = _RPM_UPGRADED.search(output)
    if rpm_summary:
        for token in rpm_summary[1].split():
            match = _RPM_PACKAGE.fullmatch(token)
            if match and (match[1] in packages or f"{match[1]}.{match[2]}" in packages):
                return "applied", "rpm"
    if _APT_NO_CHANGE.search(output):
        return "no_change", "apt"
    if _RPM_NO_CHANGE.search(output):
        return "no_change", "rpm"
    return "completed", None


def _legacy_host_history(db: Session, agent_ids: set[str], finished_at) -> dict[str, list[AuditEvent]]:
    if not agent_ids:
        return {}
    rows = db.scalars(
        select(AuditEvent)
        .where(
            AuditEvent.target_type == "host",
            AuditEvent.target_id.in_(agent_ids),
            AuditEvent.action.in_(("host.enrollment.redeemed", "agent.ip.changed")),
            AuditEvent.created_at <= finished_at,
        )
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    )
    history: dict[str, list[AuditEvent]] = {}
    for event in rows:
        history.setdefault(event.target_id, []).append(event)
    return history


_DISTRIBUTION_FAMILIES = {
    "debian family": (("ubuntu", "debian", "linuxmint", "pop", "raspbian"), "dpkg", "apt"),
    "rpm family": (("rhel", "redhat", "almalinux", "rocky", "centos", "fedora", "ol", "oracle"), "rpm", "rpm"),
}


def distribution_search_key(value: str) -> str:
    value = " ".join(value.lower().split())
    value = {"apt": "debian family", "debian family (apt)": "debian family", "rpm": "rpm family"}.get(value, value)
    return re.sub(r"^red *hat(?: enterprise linux)?(?= |$)", "rhel", value)


def _filter_observed_rows(stmt, host: str, distribution: str):
    snapshot = CVEPackageHistory.host_snapshot
    if host:
        stmt = stmt.where(or_(*[
            func.lower(value).contains(host, autoescape=True)
            for value in (snapshot["hostname"].as_string(), snapshot["ip_address"].as_string(), CVEPackageHistory.agent_id)
        ]))
    if distribution:
        os_id = func.lower(func.coalesce(snapshot["os_id"].as_string(), ""))
        if family := _DISTRIBUTION_FAMILIES.get(distribution):
            os_ids, manager, _ = family
            stmt = stmt.where(or_(os_id.in_(os_ids), (os_id == "") & (CVEPackageHistory.manager == manager)))
        else:
            name = case((os_id == "redhat", "rhel"), else_=os_id)
            release = name + " " + func.lower(func.coalesce(snapshot["os_version"].as_string(), ""))
            stmt = stmt.where(release.contains(distribution, autoescape=True))
    return stmt


def _matches_portal_row(row: dict, host: str, distribution: str) -> bool:
    if host and not any(host in (row.get(field) or "").lower() for field in ("hostname", "ip_address", "agent_id")):
        return False
    if not distribution:
        return True
    os_id = (row.get("os_id") or "").lower()
    if family := _DISTRIBUTION_FAMILIES.get(distribution):
        os_ids, _, manager = family
        return os_id in os_ids or (not os_id and row["package_manager"] == manager)
    release = distribution_search_key(" ".join(filter(None, (os_id, row.get("os_version")))))
    return distribution in release


def list_cve_patch_history(
    db: Session, user, cve: str, *, limit: int | None, offset: int = 0,
    host: str = "", distribution: str = "", record_ids: tuple[str, ...] = (),
) -> dict:
    cve_field = Job.payload["cve"].as_string()
    job_rows = (
        select(cast(JobRun.id, String).label("key"), JobRun.finished_at.label("stamp"), literal("portal").label("origin"))
        .join(Job, JobRun.job_id == Job.id)
        .where(or_(Job.job_type == "cve-upgrade",
                   (Job.job_type == CVE_AUTO_PATCH) & or_(JobRun.result["outcome"].as_string() == "applied",
                                                     JobRun.result["original_outcome"].as_string() == "applied")),
               cve_field.is_not(None),
               JobRun.status.in_(("success", "failed")), JobRun.finished_at.is_not(None))
    )
    observed_rows = select(
        CVEPackageHistory.id, CVEPackageHistory.installed_at, literal("package-log"),
    )
    aliases = (select(cast(VerifiedRelatedFix.id, String), JobRun.finished_at, literal("portal"))
               .join(JobRun, JobRun.id == VerifiedRelatedFix.run_id)
               .where(JobRun.finished_at.is_not(None), JobRun.status.in_(("success", "failed"))))
    if cve:
        aliases = aliases.where(VerifiedRelatedFix.cve == cve)
        job_rows = job_rows.where(cve_field == cve)
        observed_rows = observed_rows.where(CVEPackageHistory.cve == cve)
    if not is_admin(user):
        known_ids = list(db.scalars(select(Host.agent_id)))
        visible_ids = filter_agent_ids_for_user(db, user, known_ids)
        aliases = aliases.where(JobRun.agent_id.in_(visible_ids))
        job_rows = job_rows.where(JobRun.agent_id.in_(visible_ids))
        observed_rows = observed_rows.where(CVEPackageHistory.agent_id.in_(visible_ids))

    if record_ids:
        job_ids = [UUID(key) for origin, key in (item.split(":", 1) for item in record_ids) if origin == "portal"]
        observed_ids = [item.removeprefix("package-log:") for item in record_ids if item.startswith("package-log:")]
        aliases = aliases.where(VerifiedRelatedFix.id.in_(job_ids))
        job_rows = job_rows.where(JobRun.id.in_(job_ids))
        observed_rows = observed_rows.where(CVEPackageHistory.id.in_(observed_ids))

    host = host.strip().lower()
    distribution = distribution_search_key(distribution)
    observed_rows = _filter_observed_rows(observed_rows, host, distribution)
    history = union_all(job_rows, aliases, observed_rows).subquery()
    ordered = select(history.c.key, history.c.origin).order_by(history.c.stamp.desc(), history.c.origin, history.c.key.desc())

    if host or distribution:
        # Portal jobs may predate host snapshots. Check their displayed historical
        # values (including deleted hosts) before counting and paginating.
        candidates = db.execute(ordered).all()
        matching = []
        for start in range(0, len(candidates), 200):
            batch = candidates[start:start + 200]
            portal = _load_history_rows(db, [entry for entry in batch if entry.origin == "portal"])
            visible = {row["record_id"] for row in portal if _matches_portal_row(row, host, distribution)}
            matching.extend(row for row in batch if row.origin == "package-log" or f"portal:{UUID(row.key)}" in visible)
        total = len(matching)
        page = matching[offset:] if limit is None else matching[offset:offset + limit]
    else:
        page = db.execute(ordered.limit(limit).offset(offset)).all()
        total = db.scalar(select(func.count()).select_from(history)) if limit is not None else len(page)

    items = []
    for start in range(0, len(page), 200):
        items.extend(_load_history_rows(db, page[start:start + 200]))
    return {"items": items, "total": int(total or 0), "limit": limit, "offset": offset}


def _load_history_rows(db: Session, page) -> list[dict]:
    job_keys = [row.key for row in page if row.origin == "portal"]
    observed_keys = [row.key for row in page if row.origin == "package-log"]
    aliases = list(db.scalars(select(VerifiedRelatedFix).where(
        VerifiedRelatedFix.id.in_([UUID(key) for key in job_keys])))) if job_keys else []
    job_keys.extend(str(item.run_id) for item in aliases)
    rows = db.execute(
        select(Job, JobRun, Host, cast(JobRun.id, String).label("history_run_key"))
        .join(JobRun, JobRun.job_id == Job.id)
        .outerjoin(Host, Host.agent_id == JobRun.agent_id)
        .where(JobRun.id.in_([UUID(key) for key in job_keys]))
        .order_by(JobRun.finished_at.desc(), JobRun.id.desc())
    ).all() if job_keys else []
    legacy_ids = {
        run.agent_id for job, run, host, key in rows
        if host is None and not (job.payload.get("host_snapshots") or {}).get(run.agent_id)
    }
    legacy = _legacy_host_history(db, legacy_ids, rows[0][1].finished_at) if legacy_ids else {}
    items = {}
    for job, run, host, key in rows:
        payload = job.payload
        snapshots = payload.get("host_snapshots") or {}
        snapshot = snapshots.get(run.agent_id)
        if not snapshot and host is not None:
            snapshot = _host_snapshot(host)
        elif not snapshot:
            snapshot = {}
            for event in legacy.get(run.agent_id, []):
                if event.created_at <= run.finished_at:
                    meta = event.meta or {}
                    field = "hostname" if event.action == "host.enrollment.redeemed" else "ip_address"
                    value = meta.get("hostname" if field == "hostname" else "new_ip")
                    if value:
                        snapshot.setdefault(field, value)
        selection = (payload.get("packages_by_agent") or {}).get(run.agent_id) or payload.get("packages") or []
        packages = sanitize_package_list(selection)
        outcome, manager = _run_outcome(run, packages)
        installed_at = None
        initiator = history_initiator("portal", job.created_by)
        if job.job_type == CVE_AUTO_PATCH:
            packages = sanitize_package_list(run.result["packages"])
            outcome = "applied"
            manager = {"dpkg": "apt", "rpm": "rpm"}.get(run.result["manager"])
            initiator = f"CVE Watchlist · {job.created_by}" if payload.get("watch_id") else f"Cronjob · {job.created_by}"
            if stamp := run.result.get("installed_at"):
                installed_at = datetime.fromisoformat(stamp)
        if run.recovery_state in ("restored", "review"):
            outcome = "rolled_back" if run.recovery_state == "restored" else "unconfirmed"
        finished_at = run.finished_at
        if finished_at.tzinfo is None:
            finished_at = finished_at.replace(tzinfo=timezone.utc)
        items[("portal", key)] = {
            "record_id": f"portal:{run.id}",
            "cve": payload["cve"],
            "job_id": job.job_key,
            "agent_id": run.agent_id,
            "hostname": snapshot.get("hostname") or run.agent_id,
            "ip_address": snapshot.get("ip_address"),
            "os_id": snapshot.get("os_id"),
            "os_version": snapshot.get("os_version"),
            "package_manager": manager,
            "host_removed": host is None,
            "finished_at": finished_at,
            "installed_at": installed_at,
            "packages": packages,
            "outcome": outcome,
            "source": "portal",
            "initiated_by": initiator,
        }
    for item in aliases:
        base = next((row for (origin, key), row in items.items()
                     if origin == "portal" and UUID(key) == item.run_id), None)
        if base:
            key = str(item.id) if db.get_bind().dialect.name == "postgresql" else item.id.hex
            items[("portal", key)] = {**base, "record_id": f"portal:{item.id}", "cve": item.cve}
    if observed_keys:
        event = HostPackageEvent
        separator = case((event.manager == "rpm", "."), else_=":")
        qualified_package = case((event.arch == "", event.package), else_=event.package + separator + event.arch)
        observed = db.execute(
            select(CVEPackageHistory, Host.id, event.initiator)
            .outerjoin(Host, Host.agent_id == CVEPackageHistory.agent_id)
            .outerjoin(event, and_(
                event.agent_id == CVEPackageHistory.agent_id,
                event.occurred_at == CVEPackageHistory.installed_at,
                event.manager == CVEPackageHistory.manager,
                qualified_package == CVEPackageHistory.package,
                event.before_version == CVEPackageHistory.before_version,
                event.after_version == CVEPackageHistory.after_version,
            ))
            .where(CVEPackageHistory.id.in_(observed_keys))
        )
        for record, host_id, initiator in observed:
            stamp = record.installed_at
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            items[("package-log", record.id)] = {
                **record.host_snapshot,
                "record_id": f"package-log:{record.id}",
                "cve": record.cve,
                "job_id": None,
                "agent_id": record.agent_id,
                "package_manager": "rpm" if record.manager == "rpm" else "apt",
                "host_removed": host_id is None,
                "finished_at": stamp,
                "installed_at": stamp,
                "packages": [record.package],
                "outcome": "applied",
                "source": record.source,
                "initiated_by": history_initiator(record.source, initiator),
                "before_version": record.before_version,
                "after_version": record.after_version,
                "fixed_version": record.fixed_version,
            }
    return [items[(row.origin, row.key)] for row in page if (row.origin, row.key) in items]
