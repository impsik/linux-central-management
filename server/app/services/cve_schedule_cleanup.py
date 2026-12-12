"""Retire redundant policy targets only after a successful post-install scan."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditEvent, CronJob, CVEPackageHistory, CVEPatchPolicy, Host, HostPackage
from .jobs import CVE_AUTO_PATCH
from .package_manager import package_manager_for_os, package_version_comparator

CLEANUP_ACTION = "cve_policy.cleanup"
CLEANUP_REASON = "Installed fix verified by package history, inventory and a new policy scan"


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _verified_targets(db: Session, pairs: dict, checked: dict[str, datetime], now: datetime,
                      max_age: timedelta) -> dict:
    # Evidence may predate the schedule by the age of the probe that generated it.
    # Older installs could refer to an earlier release or a previous vulnerability.
    agents = {aid for aid, _ in pairs}
    cves = {cve for _, cve in pairs}
    history = db.scalars(select(CVEPackageHistory).where(
        CVEPackageHistory.agent_id.in_(agents), CVEPackageHistory.cve.in_(cves),
        CVEPackageHistory.installed_at >= min(pairs.values()) - max_age,
    ))
    entries = defaultdict(list)
    names = set()
    for entry in history:
        key = (entry.agent_id, entry.cve)
        if key not in pairs or _utc(entry.installed_at) < pairs[key] - max_age:
            continue
        separator = "." if entry.manager == "rpm" else ":"
        name, _, arch = entry.package.rpartition(separator)
        entries[key].append((entry, name, arch))
        names.add(name)
    if not names:
        return {}

    inventory = {(host.agent_id, package.name, package.arch): (host, package)
                 for host, package in db.execute(select(Host, HostPackage)
                 .join(HostPackage, HostPackage.host_id == Host.id)
                 .where(Host.agent_id.in_(agents), HostPackage.name.in_(names)))}
    verified = {}
    for (aid, cve), records in entries.items():
        proofs = []
        for entry, name, arch in records:
            host, package = inventory.get((aid, name, arch), (None, None))
            installed = _utc(entry.installed_at)
            snapshot = entry.host_snapshot or {}
            if (not name or not arch or not package or package.manager != entry.manager
                    or package_manager_for_os(host.os_id) != entry.manager
                    or snapshot.get("os_id") != host.os_id or snapshot.get("os_version") != host.os_version
                    or installed > checked[aid] or not package.collected_at
                    or not max(installed, pairs[aid, cve], now - max_age) <= _utc(package.collected_at) <= now
                    or not package.version or not entry.fixed_version or entry.fixed_version == "0"):
                break
            compare = package_version_comparator(entry.manager)
            if compare(package.version, entry.fixed_version) < 0:
                break
            proofs.append({"history_id": entry.id, "package": entry.package, "version": package.version,
                           "fixed": entry.fixed_version, "installed_at": installed.isoformat(),
                           "inventory_at": _utc(package.collected_at).isoformat()})
        else:
            verified[aid, cve] = {"agent_id": aid, "hostname": host.hostname,
                                  "checked_at": checked[aid].isoformat(), "packages": proofs}
    return verified


def reconcile_schedules(db: Session, policy: CVEPatchPolicy, now: datetime, max_age: timedelta,
                        checked: dict[str, datetime], findings: set[tuple[str, str]]) -> None:
    """Called under the policy lock, in the same transaction as the scan."""
    if policy.mode != "apply" or not checked or policy.owner_id is None:
        return
    approved = set(policy.apply_agent_ids) - set(policy.excluded_agent_ids)
    jobs = list(db.scalars(select(CronJob).where(
        CronJob.status == "scheduled", CronJob.action == CVE_AUTO_PATCH,
        CronJob.user_id == policy.owner_id, CronJob.run_at > now,
        CronJob.payload["policy_revision"].as_integer() == policy.revision,
    ).order_by(CronJob.id).with_for_update().execution_options(populate_existing=True)))
    pairs = {}
    eligible_jobs = []
    for job in jobs:
        cve = job.payload.get("cve")
        ids = [cve, *job.payload.get("related_cves", [])]
        if (not cve or set(ids).intersection(policy.excluded_cves) or job.payload.get("policy_lane") != "scheduled"
                or (job.payload.get("schedule") or {}).get("kind") != "once"):
            continue
        eligible = set()
        created = _utc(job.created_at)
        for aid in job.selector.get("agent_ids", []):
            if (aid in approved and aid in checked and all((aid, member) not in findings for member in ids)
                    and max(created, now - max_age) < checked[aid] <= now):
                eligible.add(aid)
                for member in ids:
                    pairs[aid, member] = max(pairs.get((aid, member), created), created)
        if eligible:
            eligible_jobs.append((job, eligible, ids))
    if not pairs:
        return

    verified = _verified_targets(db, pairs, checked, now, max_age)
    for job, eligible, ids in eligible_jobs:
        cve = job.payload.get("cve")
        targets = job.selector.get("agent_ids", [])
        fixed = {aid for aid in eligible if all((aid, member) in verified for member in ids)}
        if not fixed:
            continue
        removed = [{**verified[aid, cve], "proofs_by_cve": {
            member: verified[aid, member]["packages"] for member in ids
        }} for aid in sorted(fixed)]
        remaining = [aid for aid in targets if aid not in fixed]
        if remaining:
            job.selector = {**job.selector, "agent_ids": remaining}
        else:
            job.status, job.finished_at, job.last_error = "canceled", now, CLEANUP_REASON
        # The audit row must commit with the schedule change, including partial removals.
        db.add(AuditEvent(action=CLEANUP_ACTION, created_at=now, target_type="cronjob",
                          target_id=str(job.id), target_name=cve, meta={
                              "reason": CLEANUP_REASON, "policy_revision": policy.revision,
                              "scheduled_at": _utc(job.run_at).isoformat(), "removed": removed,
                              "remaining": remaining, "canceled": not remaining,
                          }))
    if verified:
        db.flush()  # The planner must see the new scope even with autoflush disabled.
