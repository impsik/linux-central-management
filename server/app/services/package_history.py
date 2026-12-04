"""Store and query completed package-manager changes."""
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone
from hashlib import sha256
import json
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import case, func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..models import Host, HostPackageEvent, Job, JobRun
from ..schemas import PackageHistoryAction, PackageHistoryInventory
from .cve_patch_history import _APT_UPGRADE, _host_snapshot, distribution_search_key
from .deb_version import compare_versions as compare_deb
from .history_attribution import AUTOMATIC_PACKAGE_SOURCES, history_initiator
from .rbac import is_admin
from .user_scopes import filter_agent_ids_for_user

PACKAGE_ACTION_LABELS = {
    "install": "Installed",
    "upgrade": "Upgraded",
    "remove": "Removed",
    "downgrade": "Downgraded",
    "reinstall": "Reinstalled",
}
PACKAGE_HISTORY_EXPORT_LIMIT = 5000
_PACKAGE_JOBS = ("pkg-install", "pkg-remove", "pkg-reinstall", "pkg-upgrade", "cve-upgrade", "dist-upgrade", "pkg-autoremove")
_APT_INSTALLED = re.compile(r"^Setting up (\S+) \(([^)\r\n]+)\)", re.MULTILINE)
_APT_REMOVED = re.compile(r"^Removing (\S+) \(([^)\r\n]+)\)", re.MULTILINE)
_RPM_SUMMARY = re.compile(r"^(Installed|Removed|Upgraded|Downgraded|Reinstalled):[ \t]*\r?\n((?:[ \t]+[^\r\n]+\r?\n?)+)", re.MULTILINE)


class PackageHistoryFilters(BaseModel):
    package: str = Field(default="", max_length=255)
    host: str = Field(default="", max_length=255)
    distribution: str = Field(default="", max_length=128)
    action: PackageHistoryAction | None = None
    since: date | None = Field(default=None, ge=date(2000, 1, 1), le=date(2100, 1, 1))
    until: date | None = Field(default=None, ge=date(2000, 1, 1), le=date(2100, 1, 1))
    tz: str = Field(default="UTC", max_length=128)

    @model_validator(mode="after")
    def validate_window(self):
        if self.since and self.until and self.since > self.until:
            raise ValueError("The start date must be on or before the end date")
        try:
            ZoneInfo(self.tz)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("Unknown time zone") from exc
        return self


def record_package_history(db: Session, host: Host, payload: PackageHistoryInventory) -> None:
    now = datetime.now(timezone.utc) + timedelta(minutes=5)
    snapshot = _host_snapshot(host)
    rpm = payload.manager == "rpm"
    records = {}
    for event in payload.entries:
        occurred_at = datetime.fromtimestamp(event.occurred_unix, tz=timezone.utc)
        if occurred_at > now or rpm != (event.source in {"dnf", "dnf-automatic"}):
            continue
        if event.action == "remove":
            if not event.before or event.after:
                continue
        elif not event.after or (event.action == "install" and event.before):
            continue
        action = event.action
        if not rpm and action == "upgrade" and event.before:
            try:
                if compare_deb(event.before, event.after) > 0:
                    action = "downgrade"
            except ValueError:
                continue
        key = sha256(json.dumps([
            host.agent_id, payload.manager, event.occurred_unix, event.transaction_id, event.package, event.arch,
            event.before, event.after,
        ]).encode()).hexdigest()
        transaction_key = (
            f"dnf:{event.transaction_id}:{event.occurred_unix}" if rpm and event.transaction_id
            else f"apt:{event.transaction_ref}" if not rpm and event.transaction_ref
            else None
        )
        records[key] = {
            "id": key, "agent_id": host.agent_id, "manager": payload.manager, "occurred_at": occurred_at,
            "source": event.source, "transaction_id": event.transaction_id, "action": action,
            "package": event.package, "arch": event.arch, "before_version": event.before,
            "after_version": event.after, "host_snapshot": snapshot,
            "transaction_key": transaction_key, "initiator": (event.initiator or "").strip() or None,
            "is_dependency": bool(transaction_key and action == "install" and event.dependency),
        }

    # Agent retries and rotated logs can replay the same event. Keep the original
    # host details and allow APT attribution to arrive after dpkg completes.
    rows = list(records.values())
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    for start in range(0, len(rows), 250):
        stmt = insert(HostPackageEvent).values(rows[start:start + 250])
        adds_source = (HostPackageEvent.source == "dpkg") & (stmt.excluded.source != "dpkg")
        adds_initiator = HostPackageEvent.initiator.is_(None) & stmt.excluded.initiator.is_not(None)
        adds_transaction = HostPackageEvent.transaction_key.is_(None) & stmt.excluded.transaction_key.is_not(None)
        adds_dependency = HostPackageEvent.is_dependency.is_(False) & stmt.excluded.is_dependency.is_(True)
        db.execute(stmt.on_conflict_do_update(
            index_elements=[HostPackageEvent.id],
            set_={
                "source": case((adds_source, stmt.excluded.source), else_=HostPackageEvent.source),
                "action": case((adds_source, stmt.excluded.action), else_=HostPackageEvent.action),
                "initiator": func.coalesce(HostPackageEvent.initiator, stmt.excluded.initiator),
                "transaction_key": func.coalesce(HostPackageEvent.transaction_key, stmt.excluded.transaction_key),
                "is_dependency": HostPackageEvent.is_dependency | stmt.excluded.is_dependency,
            },
            where=or_(adds_source, adds_initiator, adds_transaction, adds_dependency),
        ))


def list_package_history(
    db: Session, user, filters: PackageHistoryFilters, *, limit: int, offset: int = 0,
) -> dict:
    event = HostPackageEvent
    stmt = select(event)
    if not is_admin(user):
        known_ids = list(db.scalars(select(Host.agent_id)))
        stmt = stmt.where(event.agent_id.in_(filter_agent_ids_for_user(db, user, known_ids)))
    if package := filters.package.strip():
        stmt = stmt.where(event.package == package)
    if filters.action:
        stmt = stmt.where(event.action == filters.action)

    snapshot = event.host_snapshot
    if host := filters.host.strip().lower():
        current_hosts = select(Host.agent_id).where(or_(
            func.lower(Host.hostname).contains(host, autoescape=True),
            func.lower(Host.ip_address).contains(host, autoescape=True),
            func.lower(Host.fqdn).contains(host, autoescape=True),
        ))
        stmt = stmt.where(or_(
            event.agent_id.in_(current_hosts),
            func.lower(event.agent_id).contains(host, autoescape=True),
            func.lower(snapshot["hostname"].as_string()).contains(host, autoescape=True),
            func.lower(snapshot["ip_address"].as_string()).contains(host, autoescape=True),
        ))

    distribution = distribution_search_key(filters.distribution)
    if distribution in {"debian family", "rpm family"}:
        stmt = stmt.where(event.manager == ("dpkg" if distribution == "debian family" else "rpm"))
    elif distribution:
        os_id = func.lower(func.coalesce(snapshot["os_id"].as_string(), ""))
        name = case((os_id == "redhat", "rhel"), else_=os_id)
        release = name + " " + func.lower(func.coalesce(snapshot["os_version"].as_string(), ""))
        stmt = stmt.where(release.contains(distribution, autoescape=True))

    zone = ZoneInfo(filters.tz)
    if filters.since:
        stmt = stmt.where(event.occurred_at >= datetime.combine(filters.since, time.min, zone).astimezone(timezone.utc))
    if filters.until:
        end = datetime.combine(filters.until + timedelta(days=1), time.min, zone).astimezone(timezone.utc)
        stmt = stmt.where(event.occurred_at < end)

    total, hosts = db.execute(stmt.with_only_columns(func.count(), func.count(func.distinct(event.agent_id)))).one()
    rows = db.scalars(stmt.order_by(event.occurred_at.desc(), event.id.desc()).limit(limit).offset(offset)).all()
    dependencies = _transaction_dependencies(db, rows)
    portal_users = _portal_initiators(db, rows)
    # A broad view can repeat the same hundred-package OS install on many
    # rows. Include the names only in a report about a particular package.
    items = [
        _history_row(
            row, dependencies.get((row.agent_id, row.transaction_key), ()), portal_users.get(row.id),
            include_dependency_names=bool(package),
        )
        for row in rows
    ]
    return {"items": items, "total": total, "hosts": hosts, "limit": limit, "offset": offset}


def _transaction_dependencies(db: Session, rows: list[HostPackageEvent]) -> dict:
    keys = {(row.agent_id, row.transaction_key) for row in rows if row.transaction_key}
    dependencies = defaultdict(set)
    if keys:
        event = HostPackageEvent
        for agent_id, key, package, arch in db.execute(
            select(event.agent_id, event.transaction_key, event.package, event.arch)
            .where(event.is_dependency.is_(True), tuple_(event.agent_id, event.transaction_key).in_(keys))
        ):
            dependencies[agent_id, key].add((package, arch))
    return dependencies


def _portal_initiators(db: Session, rows: list[HostPackageEvent]) -> dict[str, str]:
    candidates = [row for row in rows if row.source not in AUTOMATIC_PACKAGE_SOURCES and row.initiator in (None, "root")]
    if not candidates:
        return {}
    dates = [_utc(row.occurred_at) for row in candidates]
    runs = defaultdict(list)
    for actor, job_type, payload, run in db.execute(
        select(Job.created_by, Job.job_type, Job.payload, JobRun).join(Job)
        .where(Job.job_type.in_(_PACKAGE_JOBS), Job.created_by.is_not(None), JobRun.status == "success",
               JobRun.agent_id.in_({row.agent_id for row in candidates}),
               JobRun.started_at <= max(dates), JobRun.finished_at >= min(dates), JobRun.stdout.is_not(None))
    ):
        if actor == "ui" and payload.get("campaign_id"):
            continue
        if job_type == "dist-upgrade" and payload.get("dry_run"):
            continue
        output = run.stdout or ""
        apt = (set(_APT_INSTALLED.findall(output)), set(_APT_REMOVED.findall(output)), set(_APT_UPGRADE.findall(output)))
        rpm = defaultdict(set)
        for action, packages in _RPM_SUMMARY.findall(output):
            rpm[action].update(packages.split())
        runs[run.agent_id].append((actor, _utc(run.started_at), _utc(run.finished_at), apt, rpm))
    initiators = {}
    for row in candidates:
        stamp = _utc(row.occurred_at)
        matches = {actor for actor, start, end, apt, rpm in runs[row.agent_id]
                   if start <= stamp <= end and _matches_job_output(row, apt, rpm)}
        if len(matches) == 1:
            initiators[row.id] = matches.pop()
    return initiators


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _matches_job_output(row: HostPackageEvent, apt, rpm) -> bool:
    if row.manager == "rpm":
        version = row.before_version if row.action == "remove" else row.after_version
        if not version:
            return False
        names = {f"{row.package}-{version}.{row.arch}", f"{row.package}-{version.removeprefix('0:')}.{row.arch}"}
        return bool(names.intersection(rpm.get(PACKAGE_ACTION_LABELS[row.action], ())))
    installed, removed, upgraded = apt
    names = {row.package, f"{row.package}:{row.arch}"}
    if row.action in {"upgrade", "downgrade"}:
        return any((name, row.after_version, row.before_version) in upgraded for name in names)
    if row.action == "remove":
        return any((name, row.before_version) in removed for name in names)
    return any((name, row.after_version) in installed for name in names)


def _history_row(row: HostPackageEvent, dependencies, portal_user: str | None, *, include_dependency_names: bool) -> dict:
    snapshot = row.host_snapshot
    own_package = (row.package, row.arch)
    dependency_count = len(dependencies) - int(own_package in dependencies)
    dependency_packages = [
        f"{name}{':' if row.manager == 'dpkg' else '.'}{arch}" if arch else name
        for name, arch in sorted(dependencies) if (name, arch) != own_package
    ] if include_dependency_names else []
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "hostname": snapshot.get("hostname") or row.agent_id,
        "ip_address": snapshot.get("ip_address"),
        "distribution": " ".join(filter(None, (snapshot.get("os_id"), snapshot.get("os_version"))))
                        or {"dpkg": "Debian family", "rpm": "RPM family"}[row.manager],
        "manager": row.manager,
        "occurred_at": _utc(row.occurred_at),
        "package": row.package,
        "arch": row.arch,
        "action": row.action,
        "action_label": PACKAGE_ACTION_LABELS[row.action],
        "before_version": row.before_version,
        "after_version": row.after_version,
        "source": row.source,
        "transaction_id": row.transaction_id,
        "initiated_by": history_initiator("portal", portal_user) if portal_user else history_initiator(row.source, row.initiator),
        "dependency_count": dependency_count,
        "dependencies": dependency_packages,
    }
