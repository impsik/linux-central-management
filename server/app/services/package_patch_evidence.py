"""Match completed package transactions against distribution security metadata."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key
from hashlib import sha256
import json
import re

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..models import CVEPackage, CVEPackageHistory, Host, Job, JobRun
from ..schemas import PatchHistoryInventory
from .cve_patch_history import _APT_UPGRADE, _RPM_UPGRADED, _host_snapshot
from .deb_version import compare_versions as compare_deb
from .distro_release import release_key_for_host
from .rpm_version import compare_versions as compare_rpm

_DEBIAN_SOURCE_REBUILD = re.compile(r"\+b\d+$")
_RPM_DIST = re.compile(r"\.el(\d+)(?:_(\d+))?(?=[_.+]|$)")


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _apt_fixes(db: Session, release: str, package_names: set[str]) -> dict:
    fixes = defaultdict(list)
    if not package_names:
        return fixes
    rows = db.execute(
        select(CVEPackage.package_name, CVEPackage.cve_id, CVEPackage.fixed_version)
        .where(
            CVEPackage.release == release,
            CVEPackage.package_name.in_(package_names),
            CVEPackage.status == "released",
            CVEPackage.fixed_version.not_in(("", "0")),
        )
    )
    for name, cve, fixed in rows:
        fixes[name].append((cve, fixed))
    return fixes


def _is_portal_patch(candidates, package: str, row: dict) -> bool:
    if row["source"] in {"unattended-upgrade", "unattended-upgrades", "dnf-automatic"}:
        return False
    for run in candidates:
        if not (_utc(run.started_at) <= row["installed_at"] <= _utc(run.finished_at)):
            continue
        if row["manager"] == "rpm":
            summary = _RPM_UPGRADED.search(run.stdout or "")
            if summary:
                _, _, arch = row["package"].rpartition(".")
                version = row["after_version"]
                equivalents = {f"{package}-{version}.{arch}", f"{package}-{version.removeprefix('0:')}.{arch}"}
                if equivalents.intersection(summary[1].split()):
                    return True
        elif any(
            name in {package, row["package"]}
            and old == row["before_version"] and new == row["after_version"]
            for name, new, old in _APT_UPGRADE.findall(run.stdout or "")
        ):
            return True
    return False


def _remove_portal_duplicates(db: Session, agent_id: str, records: dict) -> list[dict]:
    if not records:
        return []
    dates = [row["installed_at"] for _, row in records.values()]
    cve_field = Job.payload["cve"].as_string()
    candidates = defaultdict(list)
    for cve, run in db.execute(
        select(cve_field.label("history_cve"), JobRun).join(Job, Job.id == JobRun.job_id)
        .where(
            Job.job_type == "cve-upgrade",
            cve_field.in_({row["cve"] for _, row in records.values()}),
            JobRun.agent_id == agent_id,
            JobRun.status == "success",
            JobRun.started_at <= max(dates),
            JobRun.finished_at >= min(dates),
        )
    ):
        candidates[cve].append(run)
    rows = []
    duplicates = []
    for package, row in records.values():
        if _is_portal_patch(candidates[row["cve"]], package, row):
            duplicates.append(row["id"])
        else:
            rows.append(row)
    if duplicates:
        db.execute(delete(CVEPackageHistory).where(CVEPackageHistory.id.in_(duplicates)))
    return rows


def record_cve_patch_evidence(db: Session, host: Host, payload: PatchHistoryInventory) -> None:
    rpm = payload.manager == "rpm"
    distro = (host.os_id or "").lower()
    release = release_key_for_host(distro, host.os_version)
    if rpm and distro not in {"rhel", "redhat"}:
        return
    if not rpm and (distro not in {"ubuntu", "debian"} or not release):
        return

    rpm_fixes = defaultdict(set)
    if rpm:
        for entry in payload.entries:
            if entry.cve and entry.fixed_version:
                old = _RPM_DIST.search(entry.before)
                new = _RPM_DIST.search(entry.after)
                fixed = _RPM_DIST.search(entry.fixed_version)
                if old and new and fixed and old[1] == new[1] == fixed[1]:
                    key = (entry.package, entry.arch, entry.cve, *fixed.groups())
                    rpm_fixes[key].add(entry.fixed_version)
        rpm_fixes = {key: min(versions, key=cmp_to_key(compare_rpm)) for key, versions in rpm_fixes.items()}
        apt_fixes = {}
    else:
        names = {entry.package for entry in payload.entries}
        if distro == "debian":
            names.update(entry.source_package for entry in payload.entries if entry.source_package)
        apt_fixes = _apt_fixes(db, release, names)

    snapshot = _host_snapshot(host)
    now = datetime.now(timezone.utc) + timedelta(minutes=5)
    records = {}
    for entry in payload.entries:
        installed_at = datetime.fromtimestamp(entry.installed_unix, tz=timezone.utc)
        if installed_at > now:
            continue
        old, new = entry.before, entry.after
        if rpm:
            if entry.source not in {"dnf", "dnf-automatic"}:
                continue
            previous = _RPM_DIST.search(old)
            platform = _RPM_DIST.search(new)
            if not previous or not platform or previous[1] != platform[1]:
                continue
            major, minor = platform.groups()
            key = (entry.package, entry.arch, entry.cve, major)
            fixed = rpm_fixes.get((*key, minor)) or rpm_fixes.get((*key, None))
            if not fixed:
                continue
            fixes = [(entry.cve, fixed)]
            compare = compare_rpm
        else:
            if entry.source in {"dnf", "dnf-automatic"}:
                continue
            name = entry.package
            if distro == "debian" and entry.source_package and entry.source_package in apt_fixes:
                name = entry.source_package
                old, new = (_DEBIAN_SOURCE_REBUILD.sub("", ver) for ver in (old, new))
            fixes = apt_fixes.get(name, ())
            compare = compare_deb
        for cve, fixed in fixes:
            if not compare(old, fixed) < 0 <= compare(new, fixed):
                continue
            separator = "." if rpm else ":"
            package = separator.join((entry.package, entry.arch)) if entry.arch else entry.package
            key = sha256(json.dumps([
                host.agent_id, cve, package, entry.installed_unix, entry.before, entry.after,
            ]).encode()).hexdigest()
            records[key] = (entry.package, {
                "id": key, "agent_id": host.agent_id, "cve": cve, "package": package,
                "manager": payload.manager, "installed_at": installed_at, "source": entry.source,
                "before_version": entry.before, "after_version": entry.after, "fixed_version": fixed,
                "host_snapshot": snapshot,
            })

    rows = _remove_portal_duplicates(db, host.agent_id, records)
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    for start in range(0, len(rows), 250):
        stmt = insert(CVEPackageHistory).values(rows[start:start + 250])
        db.execute(stmt.on_conflict_do_update(
            index_elements=[CVEPackageHistory.id],
            set_={"source": stmt.excluded.source},
            where=(CVEPackageHistory.source == "dpkg") & (stmt.excluded.source != "dpkg"),
        ))
