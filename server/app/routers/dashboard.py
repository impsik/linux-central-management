from __future__ import annotations

import csv
import hashlib
import io
from uuid import UUID
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import Integer, cast, func, or_, select
from sqlalchemy.orm import Session, aliased

from ..config import settings
from ..services.backup_verification import recovery_status
from ..db import get_db
from ..deps import require_admin_user, require_ui_user
from ..models import BackupVerificationPolicy, BackupVerificationRun, Host, HostMetricsSnapshot, HostPackage, HostPackageUpdate, Job, JobRun, NotificationDedupeState, OIDCAuthEvent
from ..services.cve_visibility import watch_overview
from ..services.cve_reporting import collect_high_severity_findings
from ..services.db_utils import transaction
from ..services.hosts import is_host_online, repository_health, join_pending_package_updates, package_update_check_state, reboot_state
from ..services.jobs import CVE_AUTO_PATCH, create_job_with_runs, job_run_observability, push_job_to_agents
from ..services.maintenance import is_within_maintenance_window, next_maintenance_window_start
from ..services.teams import post_teams_message
from ..services.policy_digest import overview as patch_overview
from ..services.rbac import is_admin
from ..models import PortalWorker
from ..services.audit import log_event
from ..services.portal_worker import Schedule, Usage, inventory, next_run, state_for_update
from ..services.user_scopes import is_host_visible_to_user

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
portal_usage = Usage()

MAINTENANCE_JOB_TYPES = (
    "agent-update", CVE_AUTO_PATCH, "cve-upgrade", "disk-cleanup", "dist-upgrade",
    "pkg-install", "pkg-reinstall", "pkg-remove", "pkg-upgrade", "reboot",
)
MAINTENANCE_PRIORITY = (
    "offline_job", "stalled_job", "failed_job", "reboot_required", "update_check_due",
)
MAINTENANCE_BACKLOG_LIMIT = 5


def _utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _maintenance_job_items(db: Session, hosts: dict[str, dict], now: datetime) -> list[dict]:
    if not hosts:
        return []

    newer_job, newer_run = aliased(Job), aliased(JobRun)
    has_newer = (
        select(newer_job.id)
        .join(newer_run, newer_run.job_id == newer_job.id)
        .where(
            newer_run.agent_id == JobRun.agent_id, newer_job.job_type == Job.job_type,
            or_(newer_job.created_at > Job.created_at,
                (newer_job.created_at == Job.created_at) & (newer_job.id > Job.id)),
        )
        .exists()
    )
    recent_cutoff = now - timedelta(hours=24)
    candidates = (
        select(
            Job.job_key, Job.job_type, Job.created_at, JobRun.agent_id,
            JobRun.status, JobRun.started_at, JobRun.finished_at, JobRun.error,
        )
        .join(JobRun, JobRun.job_id == Job.id)
        .where(
            JobRun.agent_id.in_(hosts), Job.job_type.in_(MAINTENANCE_JOB_TYPES),
            or_(JobRun.status.in_(("queued", "running")),
                (JobRun.status == "failed") & (JobRun.finished_at >= recent_cutoff)),
            ~has_newer,
        )
    )
    queued_warn = max(0, settings.job_queued_warn_after_seconds)
    items = []
    for job in db.execute(candidates):
        host = hosts[job.agent_id]
        created_at = _utc(job.created_at)
        obs = job_run_observability(job, now=now)
        if job.status in ("queued", "running") and not host["is_online"]:
            kind, since = "offline_job", _utc(job.started_at) or created_at
        elif obs["is_stale"] or (
            job.status == "queued" and queued_warn and now - created_at >= timedelta(seconds=queued_warn)
        ):
            kind, since = "stalled_job", _utc(job.started_at) or created_at
        elif job.status == "failed" and not obs["is_cancelled"]:
            kind, since = "failed_job", _utc(job.finished_at)
        else:
            continue
        items.append({"kind": kind, "since": since, "host": host, "job_id": job.job_key, "job_type": job.job_type})
    return items


@router.get("/maintenance-backlog")
def dashboard_maintenance_backlog(db: Session = Depends(get_db), user=Depends(require_ui_user)):
    now = datetime.now(timezone.utc)
    hosts = {}
    items = []
    for host in db.scalars(select(Host)):
        if not is_host_visible_to_user(db, user, host):
            continue
        details = {
            "agent_id": host.agent_id, "hostname": host.hostname, "fqdn": host.fqdn,
            "ip_address": host.ip_address, "os_id": host.os_id, "os_version": host.os_version,
            "agent_version": host.agent_version, "is_online": is_host_online(host, now), "labels": host.labels,
            "reboot_state": reboot_state(host), "reboot_checked_at": _utc(host.reboot_checked_at),
        }
        hosts[host.agent_id] = details
        if host.reboot_required:
            items.append({"kind": "reboot_required", "since": _utc(host.reboot_required_since), "host": details})
        checked_at = _utc(host.package_updates_checked_at)
        if package_update_check_state(checked_at, now) != "fresh" or repository_health(host, now)["state"] not in ("unknown", "current"):
            items.append({"kind": "update_check_due", "since": checked_at, "host": details})

    items.extend(_maintenance_job_items(db, hosts, now))
    items.sort(key=lambda item: (
        MAINTENANCE_PRIORITY.index(item["kind"]),
        item["since"] or datetime.min.replace(tzinfo=timezone.utc),
        item["host"]["agent_id"], item.get("job_id", ""),
    ))
    return {
        **({"recovery": recovery_status(now)} if is_admin(user) else {}),
        "items": items[:MAINTENANCE_BACKLOG_LIMIT],
        "total": len(items),
        "maintenance_window": {
            "open": settings.maintenance_window_enabled and is_within_maintenance_window(now),
            "next_start": next_maintenance_window_start(now),
        },
    }


def _is_host_online(host: Host, *, now: datetime) -> bool:
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s
    return bool(host.last_seen is not None and host.last_seen.timestamp() >= online_cutoff)


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Fleet overview KPIs for the UI landing page."""

    now = datetime.now(timezone.utc)
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s

    # total hosts
    total_hosts = int(db.execute(select(func.count()).select_from(Host)).scalar_one() or 0)

    # online hosts (last_seen within grace)
    online_hosts = int(
        db.execute(
            select(func.count())
            .select_from(Host)
            .where(Host.last_seen.is_not(None), func.extract("epoch", Host.last_seen) >= online_cutoff)
        ).scalar_one()
        or 0
    )

    # updates
    total_updates = int(
        db.execute(
            select(func.count())
            .select_from(HostPackageUpdate)
            .where(HostPackageUpdate.update_available == True)  # noqa: E712
        ).scalar_one()
        or 0
    )

    hosts_with_updates = int(
        db.execute(
            select(func.count(func.distinct(HostPackageUpdate.host_id)))
            .select_from(HostPackageUpdate)
            .where(HostPackageUpdate.update_available == True)  # noqa: E712
        ).scalar_one()
        or 0
    )

    security_updates = int(
        db.execute(
            select(func.count())
            .select_from(HostPackageUpdate)
            .where(
                HostPackageUpdate.update_available == True,  # noqa: E712
                HostPackageUpdate.is_security == True,  # noqa: E712
            )
        ).scalar_one()
        or 0
    )

    hosts_with_security_updates = int(
        db.execute(
            select(func.count(func.distinct(HostPackageUpdate.host_id)))
            .select_from(HostPackageUpdate)
            .where(
                HostPackageUpdate.update_available == True,  # noqa: E712
                HostPackageUpdate.is_security == True,  # noqa: E712
            )
        ).scalar_one()
        or 0
    )

    freshest_updates_check = db.execute(select(func.max(HostPackageUpdate.checked_at))).scalar_one()

    # failed runs (last 24h)
    failed_runs_24h = int(
        db.execute(
            select(func.count())
            .select_from(JobRun)
            .where(
                JobRun.status == "failed",
                JobRun.finished_at.is_not(None),
                JobRun.finished_at >= (now - timedelta(hours=24)),
            )
        ).scalar_one()
        or 0
    )

    reboot_required_hosts = int(
        db.execute(select(func.count()).select_from(Host).where(Host.reboot_required == True))  # noqa: E712
        .scalar_one()
        or 0
    )

    return {
        "ts": now.isoformat(),
        "hosts": {
            "total": total_hosts,
            "online": online_hosts,
            "offline": max(0, total_hosts - online_hosts),
            "online_grace_seconds": grace_s,
            "reboot_required": reboot_required_hosts,
        },
        "updates": {
            "total": total_updates,
            "hosts_with_updates": hosts_with_updates,
            "security_total": security_updates,
            "hosts_with_security_updates": hosts_with_security_updates,
            "freshest_checked_at": freshest_updates_check,
        },
        "jobs": {"failed_runs_last_24h": failed_runs_24h},
        "watch_overview": watch_overview(db, user),
        "patch_overview": patch_overview(db, now) if is_admin(user) else None,
        "notes": [],
    }


@router.get("/urgent-updates")
def dashboard_urgent_updates(
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
    limit: int = Query(10, ge=1, le=50),
):
    """Top hosts that most urgently need patching attention."""

    now = datetime.now(timezone.utc)
    hosts = [
        h for h in db.execute(select(Host).order_by(Host.hostname.asc())).scalars().all()
        if is_host_visible_to_user(db, user, h)
    ]
    host_by_id = {h.id: h for h in hosts}

    rows = db.execute(
        select(
            HostPackageUpdate.host_id,
            func.count().label("updates_total"),
            func.sum(cast(HostPackageUpdate.is_security, Integer)).label("security_total"),
            func.max(HostPackageUpdate.checked_at).label("checked_at"),
        )
        .where(HostPackageUpdate.update_available == True)  # noqa: E712
        .group_by(HostPackageUpdate.host_id)
    ).all()
    update_map = {
        r[0]: {
            "updates_total": int(r[1] or 0),
            "security_total": int(r[2] or 0),
            "checked_at": r[3],
        }
        for r in rows
        if r[0] in host_by_id
    }

    cve_map: dict[object, dict] = {}
    for finding in collect_high_severity_findings(db, min_severity=7.0):
        if finding.host_id not in host_by_id:
            continue
        item = cve_map.setdefault(
            finding.host_id,
            {
                "critical_cves": set(),
                "high_cves": set(),
                "max_cve_severity": 0.0,
                "packages": set(),
                "candidate_fix_packages": set(),
            },
        )
        sev = float(finding.severity or 0.0)
        item["critical_cves" if sev >= 9.0 else "high_cves"].add(finding.cve_id)
        item["max_cve_severity"] = max(float(item["max_cve_severity"]), sev)
        item["packages"].add(str(finding.package_name))
        if finding.candidate_fixes is True:
            item["candidate_fix_packages"].add(str(finding.package_name))

    items = []
    for host in hosts:
        upd = update_map.get(host.id) or {"updates_total": 0, "security_total": 0, "checked_at": None}
        cve = cve_map.get(host.id) or {
            "critical_cves": set(),
            "high_cves": set(),
            "max_cve_severity": 0.0,
            "packages": set(),
            "candidate_fix_packages": set(),
        }
        critical_cves = len(cve["critical_cves"])
        high_cves = len(cve["high_cves"] - cve["critical_cves"])
        security_updates = int(upd["security_total"])
        updates_total = int(upd["updates_total"])
        if critical_cves <= 0 and high_cves <= 0 and security_updates <= 0:
            continue

        score = (
            critical_cves * 10000
            + high_cves * 1000
            + float(cve["max_cve_severity"]) * 100
            + security_updates * 10
            + updates_total
        )
        reasons = []
        if critical_cves:
            reasons.append(f"{critical_cves} critical CVE{'s' if critical_cves != 1 else ''}")
        if high_cves:
            reasons.append(f"{high_cves} high CVE{'s' if high_cves != 1 else ''}")
        if security_updates:
            reasons.append(f"{security_updates} security update{'s' if security_updates != 1 else ''}")

        items.append(
            {
                "agent_id": host.agent_id,
                "hostname": host.hostname,
                "online": _is_host_online(host, now=now),
                "last_seen": host.last_seen.isoformat() if host.last_seen else None,
                "critical_cves": critical_cves,
                "high_cves": high_cves,
                "max_cve_severity": float(cve["max_cve_severity"]),
                "cve_count": critical_cves + high_cves,
                "vulnerable_packages": len(cve["packages"]),
                "candidate_fix_packages": len(cve["candidate_fix_packages"]),
                "security_updates": security_updates,
                "updates_total": updates_total,
                "checked_at": upd["checked_at"].isoformat() if upd["checked_at"] else None,
                "priority_score": round(score, 2),
                "reason": ", ".join(reasons),
            }
        )

    items.sort(
        key=lambda item: (
            -int(item["critical_cves"]),
            -float(item["max_cve_severity"]),
            -int(item["high_cves"]),
            -int(item["security_updates"]),
            -int(item["updates_total"]),
            str(item["hostname"]),
        )
    )

    return {
        "ts": now.isoformat(),
        "limit": limit,
        "total": len(items),
        "items": items[:limit],
    }


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    vals = sorted(values)
    n = len(vals)
    mid = n // 2
    if n % 2 == 1:
        return float(vals[mid])
    return float((vals[mid - 1] + vals[mid]) / 2.0)


def _slo_window_metrics(db: Session, *, start: datetime, end: datetime, now_for_offline: datetime) -> dict:
    comp = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(JobRun.finished_at.is_not(None), JobRun.finished_at >= start, JobRun.finished_at < end, JobRun.status.in_(["success", "failed"]))
    ).scalar_one()
    succ = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(JobRun.finished_at.is_not(None), JobRun.finished_at >= start, JobRun.finished_at < end, JobRun.status == "success")
    ).scalar_one()
    success_rate = (float(succ) / float(comp) * 100.0) if comp else None

    patch_rows = db.execute(
        select(JobRun.started_at, JobRun.finished_at)
        .join(Job, Job.id == JobRun.job_id)
        .where(
            Job.job_type.in_(["pkg-upgrade", "dist-upgrade"]),
            JobRun.started_at.is_not(None),
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= start,
            JobRun.finished_at < end,
        )
    ).all()
    patch_durations = [max(0.0, (r[1] - r[0]).total_seconds()) for r in patch_rows if r[0] and r[1]]
    median_patch = _median(patch_durations)

    oidc_total = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(OIDCAuthEvent.created_at >= start, OIDCAuthEvent.created_at < end)
    ).scalar_one()
    oidc_err = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(
            OIDCAuthEvent.created_at >= start, OIDCAuthEvent.created_at < end, OIDCAuthEvent.status == "error"
        )
    ).scalar_one()
    auth_err_rate = (float(oidc_err) / float(oidc_total) * 100.0) if oidc_total else None

    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now_for_offline.timestamp() - grace_s
    total_hosts = int(db.execute(select(func.count()).select_from(Host)).scalar_one() or 0)
    online_hosts = int(
        db.execute(
            select(func.count())
            .select_from(Host)
            .where(Host.last_seen.is_not(None), func.extract("epoch", Host.last_seen) >= online_cutoff)
        ).scalar_one()
        or 0
    )
    offline_ratio = (float(max(0, total_hosts - online_hosts)) / float(total_hosts) * 100.0) if total_hosts else None

    return {
        "job_success_rate": {"value": success_rate, "sample_count": int(comp or 0)},
        "median_patch_duration": {"value": median_patch, "sample_count": len(patch_durations)},
        "auth_error_rate": {"value": auth_err_rate, "sample_count": int(oidc_total or 0)},
        "offline_host_ratio": {"value": offline_ratio, "sample_count": int(total_hosts or 0)},
    }


@router.get("/slo")
def dashboard_slo(
    hours: int = Query(24, ge=1, le=24 * 30),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    prev_start = start - timedelta(hours=hours)

    # Job success rate for completed runs.
    comp_now = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(JobRun.finished_at.is_not(None), JobRun.finished_at >= start, JobRun.status.in_(["success", "failed"]))
    ).scalar_one()
    succ_now = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(JobRun.finished_at.is_not(None), JobRun.finished_at >= start, JobRun.status == "success")
    ).scalar_one()

    comp_prev = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= prev_start,
            JobRun.finished_at < start,
            JobRun.status.in_(["success", "failed"]),
        )
    ).scalar_one()
    succ_prev = db.execute(
        select(func.count())
        .select_from(JobRun)
        .where(JobRun.finished_at.is_not(None), JobRun.finished_at >= prev_start, JobRun.finished_at < start, JobRun.status == "success")
    ).scalar_one()

    success_rate_now = (float(succ_now) / float(comp_now) * 100.0) if comp_now else None
    success_rate_prev = (float(succ_prev) / float(comp_prev) * 100.0) if comp_prev else None

    # Median patch duration (seconds): pkg-upgrade + dist-upgrade runs in current/previous window.
    patch_now_rows = db.execute(
        select(JobRun.started_at, JobRun.finished_at)
        .join(Job, Job.id == JobRun.job_id)
        .where(
            Job.job_type.in_(["pkg-upgrade", "dist-upgrade"]),
            JobRun.started_at.is_not(None),
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= start,
        )
    ).all()
    patch_prev_rows = db.execute(
        select(JobRun.started_at, JobRun.finished_at)
        .join(Job, Job.id == JobRun.job_id)
        .where(
            Job.job_type.in_(["pkg-upgrade", "dist-upgrade"]),
            JobRun.started_at.is_not(None),
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= prev_start,
            JobRun.finished_at < start,
        )
    ).all()

    patch_now_durations = [max(0.0, (r[1] - r[0]).total_seconds()) for r in patch_now_rows if r[0] and r[1]]
    patch_prev_durations = [max(0.0, (r[1] - r[0]).total_seconds()) for r in patch_prev_rows if r[0] and r[1]]

    median_patch_now = _median(patch_now_durations)
    median_patch_prev = _median(patch_prev_durations)

    # Auth error rate from OIDC auth event stream.
    oidc_total_now = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(OIDCAuthEvent.created_at >= start)
    ).scalar_one()
    oidc_err_now = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(OIDCAuthEvent.created_at >= start, OIDCAuthEvent.status == "error")
    ).scalar_one()

    oidc_total_prev = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(OIDCAuthEvent.created_at >= prev_start, OIDCAuthEvent.created_at < start)
    ).scalar_one()
    oidc_err_prev = db.execute(
        select(func.count()).select_from(OIDCAuthEvent).where(
            OIDCAuthEvent.created_at >= prev_start, OIDCAuthEvent.created_at < start, OIDCAuthEvent.status == "error"
        )
    ).scalar_one()

    auth_err_rate_now = (float(oidc_err_now) / float(oidc_total_now) * 100.0) if oidc_total_now else None
    auth_err_rate_prev = (float(oidc_err_prev) / float(oidc_total_prev) * 100.0) if oidc_total_prev else None

    # Offline host ratio.
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s
    total_hosts = int(db.execute(select(func.count()).select_from(Host)).scalar_one() or 0)
    online_hosts = int(
        db.execute(
            select(func.count())
            .select_from(Host)
            .where(Host.last_seen.is_not(None), func.extract("epoch", Host.last_seen) >= online_cutoff)
        ).scalar_one()
        or 0
    )
    offline_ratio_now = (float(max(0, total_hosts - online_hosts)) / float(total_hosts) * 100.0) if total_hosts else None

    return {
        "window_hours": hours,
        "ts": now.isoformat(),
        "kpis": {
            "job_success_rate": {
                "value": success_rate_now,
                "previous": success_rate_prev,
                "unit": "percent",
                "sample_count": int(comp_now or 0),
                "previous_sample_count": int(comp_prev or 0),
            },
            "median_patch_duration": {
                "value": median_patch_now,
                "previous": median_patch_prev,
                "unit": "seconds",
                "sample_count": len(patch_now_durations),
                "previous_sample_count": len(patch_prev_durations),
            },
            "auth_error_rate": {
                "value": auth_err_rate_now,
                "previous": auth_err_rate_prev,
                "unit": "percent",
                "sample_count": int(oidc_total_now or 0),
                "previous_sample_count": int(oidc_total_prev or 0),
            },
            "offline_host_ratio": {
                "value": offline_ratio_now,
                "previous": None,
                "unit": "percent",
                "sample_count": int(total_hosts or 0),
                "previous_sample_count": None,
            },
        },
    }


@router.get("/slo.csv")
def dashboard_slo_csv(
    hours: int = Query(24 * 7, ge=1, le=24 * 90),
    bucket_hours: int = Query(24, ge=1, le=24 * 7),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "window_start",
        "window_end",
        "job_success_rate_pct",
        "job_success_rate_samples",
        "median_patch_duration_s",
        "median_patch_duration_samples",
        "auth_error_rate_pct",
        "auth_error_rate_samples",
        "offline_host_ratio_pct",
        "offline_host_ratio_samples",
    ])

    cur = start
    while cur < now:
        end = min(cur + timedelta(hours=bucket_hours), now)
        m = _slo_window_metrics(db, start=cur, end=end, now_for_offline=end)
        writer.writerow([
            cur.isoformat(),
            end.isoformat(),
            m["job_success_rate"]["value"],
            m["job_success_rate"]["sample_count"],
            m["median_patch_duration"]["value"],
            m["median_patch_duration"]["sample_count"],
            m["auth_error_rate"]["value"],
            m["auth_error_rate"]["sample_count"],
            m["offline_host_ratio"]["value"],
            m["offline_host_ratio"]["sample_count"],
        ])
        cur = end

    return Response(
        content=out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=slo_{hours}h_{bucket_hours}h.csv"},
    )


@router.get("/maintenance-window")
def dashboard_maintenance_window(user=Depends(require_ui_user)):
    start = str(getattr(settings, "maintenance_window_start_hhmm", "01:00") or "01:00")
    end = str(getattr(settings, "maintenance_window_end_hhmm", "05:00") or "05:00")
    tz = str(getattr(settings, "maintenance_window_timezone", "UTC") or "UTC")
    enabled = bool(getattr(settings, "maintenance_window_enabled", False))
    guarded = [x.strip() for x in str(getattr(settings, "maintenance_window_guarded_actions", "") or "").split(",") if x.strip()]

    return {
        "enabled": enabled,
        "timezone": tz,
        "start": start,
        "end": end,
        "guarded_actions": guarded,
        "within_window_now": bool(is_within_maintenance_window()),
    }


@router.get("/attention")
async def dashboard_attention(
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
    limit: int = Query(50, ge=1, le=500),
    include_live: bool = Query(True),
    force_live: bool = Query(False),
):
    """Return a list of hosts that need attention + why.

    Includes offline/reboot-required/security-updates from DB.
    Optionally also queries live metrics (disk / load) from agents.
    """

    now = datetime.now(timezone.utc)
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s

    hosts = [
        h for h in db.execute(select(Host).order_by(Host.hostname.asc()).limit(limit * 5)).scalars().all()
        if is_host_visible_to_user(db, user, h)
    ][:limit]

    # Count the same pending package rows the dashboard links open.
    upd_rows = db.execute(
        join_pending_package_updates(
            select(
                HostPackage.host_id,
                func.count(),
                func.sum(cast(HostPackageUpdate.is_security, Integer)),
            ).select_from(HostPackage)
        )
        .where(HostPackage.host_id.in_([h.id for h in hosts]))
        .group_by(HostPackage.host_id)
    ).all()
    upd_map = {host_id: (total, security) for host_id, total, security in upd_rows}

    items: list[dict] = []
    online_agent_ids: list[str] = []

    for h in hosts:
        last_seen_ts = h.last_seen.timestamp() if h.last_seen else None
        online = bool(last_seen_ts is not None and last_seen_ts >= online_cutoff)

        issues = []
        if not online:
            issues.append({"kind": "offline", "message": f"offline (grace {grace_s}s)"})
        if bool(getattr(h, "reboot_required", False)):
            issues.append({"kind": "reboot_required", "message": "reboot required"})

        total, security = upd_map.get(h.id, (0, 0))
        regular = total - security
        if security:
            issues.append({"kind": "security_updates", "message": f"{security} security {'update' if security == 1 else 'updates'}"})
        if regular:
            issues.append({"kind": "updates", "message": f"{regular} regular {'update' if regular == 1 else 'updates'}"})

        if online:
            online_agent_ids.append(h.agent_id)

        items.append(
            {
                "agent_id": h.agent_id,
                "hostname": h.hostname,
                "online": online,
                "last_seen": h.last_seen.isoformat() if h.last_seen else None,
                "issues": issues,
            }
        )

    # Use cached snapshots first (fresh within 5 minutes)
    try:
        cutoff = now - timedelta(minutes=5)
        subq = (
            select(HostMetricsSnapshot.agent_id, func.max(HostMetricsSnapshot.recorded_at).label("max_t"))
            .where(HostMetricsSnapshot.recorded_at >= cutoff)
            .group_by(HostMetricsSnapshot.agent_id)
            .subquery()
        )
        latest = db.execute(
            select(HostMetricsSnapshot)
            .join(subq, (HostMetricsSnapshot.agent_id == subq.c.agent_id) & (HostMetricsSnapshot.recorded_at == subq.c.max_t))
        ).scalars().all()
        snap_map = {s.agent_id: s for s in latest}

        for it in items:
            s = snap_map.get(it["agent_id"])
            if not s:
                continue
            # disk
            if s.disk_percent_used is not None:
                try:
                    d = float(s.disk_percent_used)
                    if d >= 90:
                        it["issues"].append({"kind": "disk", "message": f"disk {d:.0f}%"})
                except Exception:
                    pass
            # cpu
            if s.load_1min is not None and s.vcpus:
                try:
                    load1 = float(s.load_1min)
                    v = int(s.vcpus) if int(s.vcpus) > 0 else 1
                    ratio = load1 / float(v)
                    if ratio >= 1.5:
                        it["issues"].append({"kind": "cpu", "message": f"high load {load1:.2f} (/{v} vCPU)"})
                except Exception:
                    pass
    except Exception:
        # Cache is best-effort. Roll back so a failed snapshot query does not poison the rest of the request.
        db.rollback()

    # Live metrics (disk % and cpu load ratio)
    # Only query hosts missing recent cached metrics.
    if include_live:
        # Limit live queries to avoid overload.
        cutoff = now - timedelta(minutes=5)
        recent = set(
            db.execute(select(HostMetricsSnapshot.agent_id).where(HostMetricsSnapshot.recorded_at >= cutoff)).scalars().all()
        )
        if force_live:
            recent = set()
        live_targets = [aid for aid in online_agent_ids if aid and aid not in recent][: min(len(online_agent_ids), 50)]
        if live_targets:
            with transaction(db):
                created = create_job_with_runs(db=db, job_type="query-metrics", payload={}, agent_ids=live_targets, commit=False)
            job_id = created.job.id

            await push_job_to_agents(
                agent_ids=live_targets,
                job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-metrics"},
            )

            # Poll for up to ~15s for runs to finish (some hosts can be slow)
            import asyncio
            import json

            deadline = asyncio.get_running_loop().time() + 15.0
            pending = set(live_targets)
            run_map: dict[str, dict] = {}

            while pending and asyncio.get_running_loop().time() < deadline:
                rows = db.execute(select(JobRun).where(JobRun.job_id == job_id, JobRun.agent_id.in_(list(pending)))).scalars().all()
                for r in rows:
                    if r.status in ("success", "failed"):
                        pending.discard(r.agent_id)
                        run_map[r.agent_id] = {
                            "status": r.status,
                            "stdout": r.stdout,
                            "error": r.error,
                        }
                await asyncio.sleep(0.3)

            attempted = set(live_targets)

            # Merge into items (only for the hosts we attempted live queries on)
            for it in items:
                aid = it["agent_id"]
                if aid not in attempted:
                    continue
                rr = run_map.get(aid)
                if not rr:
                    it["issues"].append({"kind": "metrics", "message": "metrics pending/timeout"})
                    continue
                if rr.get("status") != "success":
                    it["issues"].append({"kind": "metrics", "message": f"metrics failed: {rr.get('error') or 'unknown'}"})
                    continue
                try:
                    payload = json.loads(rr.get("stdout") or "{}")
                except Exception:
                    payload = {}
                metrics = payload.get("metrics") if isinstance(payload, dict) else None
                if not isinstance(metrics, dict):
                    continue

                disk = metrics.get("disk_usage") if isinstance(metrics.get("disk_usage"), dict) else {}
                cpu = metrics.get("cpu") if isinstance(metrics.get("cpu"), dict) else {}

                disk_pct = disk.get("percent_used")
                if disk_pct is not None:
                    try:
                        disk_pct_f = float(disk_pct)
                        if disk_pct_f >= 90:
                            it["issues"].append({"kind": "disk", "message": f"disk {disk_pct_f:.0f}%"})
                    except Exception:
                        pass

                load1 = cpu.get("load_1min")
                vcpus = cpu.get("vcpus")
                try:
                    load1_f = float(load1)
                    vcpus_i = int(vcpus) if int(vcpus) > 0 else 1
                    ratio = load1_f / float(vcpus_i)
                    if ratio >= 1.5:
                        it["issues"].append({"kind": "cpu", "message": f"high load {load1_f:.2f} (/{vcpus_i} vCPU)"})
                except Exception:
                    pass

    # Only return hosts that have issues
    items = [x for x in items if x.get("issues")]

    # Sort by severity: offline > disk/cpu > security > reboot > other
    priority = {"offline": 0, "disk": 1, "cpu": 1, "security_updates": 2, "reboot_required": 3, "updates": 4}

    def item_key(it: dict):
        kinds = [i.get("kind") for i in (it.get("issues") or [])]
        best = min([priority.get(k, 9) for k in kinds] or [9])
        return (best, it.get("hostname") or it.get("agent_id") or "")

    items.sort(key=item_key)
    return {"ts": now.isoformat(), "count": len(items), "items": items}


@router.get("/failed-runs")
def list_failed_runs(
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(50, ge=1, le=500),
):
    """List failed job runs within the past N hours (default 24h)."""

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)

    rows = db.execute(
        select(JobRun, Job)
        .join(Job, Job.id == JobRun.job_id)
        .where(
            JobRun.status == "failed",
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= since,
        )
        .order_by(JobRun.finished_at.desc())
        .limit(limit)
    ).all()

    items = []
    for jr, job in rows:
        obs = job_run_observability(jr, now=now)
        items.append(
            {
                "run_id": str(jr.id),
                "job_key": job.job_key,
                "job_type": job.job_type,
                "agent_id": jr.agent_id,
                "finished_at": jr.finished_at.isoformat() if jr.finished_at else None,
                "exit_code": jr.exit_code,
                **obs,
                "error": jr.error,
                "stderr": (jr.stderr or "")[-4000:],
                "stdout": (jr.stdout or "")[-4000:],
            }
        )

    return {"hours": hours, "limit": limit, "count": len(items), "items": items}


@router.post("/alerts/teams/test")
def dashboard_teams_test_alert(db: Session = Depends(get_db), user=Depends(require_admin_user)):
    if not bool(getattr(settings, "teams_alerts_enabled", False)):
        raise HTTPException(400, "Teams alerts are disabled (set TEAMS_ALERTS_ENABLED=true)")
    webhook = (getattr(settings, "teams_webhook_url", None) or "").strip()
    if not webhook:
        raise HTTPException(400, "TEAMS_WEBHOOK_URL is not configured")

    post_teams_message(
        webhook,
        title="Fleet Teams integration test",
        lines=[
            f"Triggered by: {getattr(user, 'username', 'unknown')}",
            "If you can read this, Teams webhook is configured correctly.",
        ],
    )
    return {"ok": True}


@router.get("/notifications")
def dashboard_notifications(db: Session = Depends(get_db), user=Depends(require_ui_user), limit: int = Query(30, ge=1, le=200)):
    now = datetime.now(timezone.utc)
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s

    dedupe_enabled = bool(getattr(settings, "notifications_dedupe_enabled", True))
    cooldown_s = int(getattr(settings, "notifications_dedupe_cooldown_seconds", 1800) or 1800)
    if cooldown_s < 0:
        cooldown_s = 0

    candidates: list[dict] = []

    allowed_agent_ids = {
        h.agent_id for h in db.execute(select(Host)).scalars().all() if is_host_visible_to_user(db, user, h)
    }

    if is_admin(user):
        recovery = recovery_status(now)
        if recovery["status"] in ("failed", "stale", "interrupted", "unknown", "unverified"):
            candidates.append({"id": "portal-recovery", "dedupe_key": "portal-recovery", "severity": "high",
                               "kind": "backup", "title": "Check portal backup", "detail": recovery["status"],
                               "ts": now.isoformat()})
        for run in db.scalars(select(JobRun).where(
            JobRun.agent_id.in_(allowed_agent_ids), JobRun.recovery_at >= now - timedelta(days=1),
            JobRun.recovery_state.in_(("review", "restored", "blocked"))
        ).order_by(JobRun.recovery_at.desc()).limit(20)):
            key = f"recovery:{run.id}:{run.recovery_state}"
            candidates.append({"id": key, "dedupe_key": key, "severity": "high", "kind": "recovery",
                               "title": f"Protected maintenance · {run.recovery_state}", "detail": run.agent_id,
                               "ts": run.recovery_at.isoformat()})

    from ..services.baseline import notifications
    candidates.extend(notifications(db, now, allowed_agent_ids))

    # Offline hosts (top priority)
    hosts = db.execute(select(Host).order_by(Host.last_seen.asc().nullsfirst()).limit(200)).scalars().all()
    for h in hosts:
        if h.agent_id not in allowed_agent_ids:
            continue
        last_seen_ts = h.last_seen.timestamp() if h.last_seen else None
        online = bool(last_seen_ts is not None and last_seen_ts >= online_cutoff)
        if not online:
            last_seen = h.last_seen.isoformat() if h.last_seen else None
            nid = f"offline:{h.agent_id}:{last_seen or 'never'}"
            candidates.append({
                "id": nid,
                "dedupe_key": f"offline:{h.agent_id}",
                "severity": "high",
                "kind": "offline",
                "title": f"Host offline: {h.hostname or h.agent_id}",
                "detail": f"Last seen: {last_seen or 'never'}",
                "ts": last_seen or now.isoformat(),
            })

    # Failed job runs (24h)
    failed_rows = db.execute(
        select(JobRun, Job)
        .join(Job, Job.id == JobRun.job_id)
        .where(JobRun.status == "failed", JobRun.finished_at.is_not(None), JobRun.finished_at >= (now - timedelta(hours=24)))
        .order_by(JobRun.finished_at.desc())
        .limit(50)
    ).all()
    for jr, job in failed_rows:
        if (jr.agent_id or "") not in allowed_agent_ids:
            continue
        ts = jr.finished_at.isoformat() if jr.finished_at else now.isoformat()
        nid = f"failed:{job.job_key}:{jr.agent_id}:{ts}"
        candidates.append({
            "id": nid,
            "dedupe_key": f"failed_run:{jr.agent_id}:{job.job_type}",
            "severity": "high",
            "kind": "failed_run",
            "title": f"Failed run on {jr.agent_id}",
            "detail": f"{job.job_type} ({job.job_key}) exit={jr.exit_code if jr.exit_code is not None else 'n/a'}",
            "ts": ts,
        })

    # Security backlog by host (>=10)
    sec_rows = db.execute(
        select(Host.agent_id, Host.hostname, func.count().label("sec_count"))
        .join(HostPackageUpdate, HostPackageUpdate.host_id == Host.id)
        .where(HostPackageUpdate.update_available == True, HostPackageUpdate.is_security == True)  # noqa: E712
        .group_by(Host.agent_id, Host.hostname)
        .having(func.count() >= 10)
        .order_by(func.count().desc())
        .limit(50)
    ).all()
    for agent_id, hostname, sec_count in sec_rows:
        if (agent_id or "") not in allowed_agent_ids:
            continue
        nid = f"sec-backlog:{agent_id}:{int(sec_count or 0)}"
        candidates.append({
            "id": nid,
            "dedupe_key": f"security_backlog:{agent_id}",
            "severity": "medium",
            "kind": "security_backlog",
            "title": f"Security backlog: {hostname or agent_id}",
            "detail": f"{int(sec_count or 0)} security updates pending",
            "ts": now.isoformat(),
        })

    # Backup verification policy alerts
    policy = db.execute(select(BackupVerificationPolicy).order_by(BackupVerificationPolicy.created_at.asc()).limit(1)).scalar_one_or_none()
    latest_verify = db.execute(select(BackupVerificationRun).order_by(BackupVerificationRun.finished_at.desc()).limit(1)).scalar_one_or_none()
    latest_verified = db.execute(
        select(BackupVerificationRun)
        .where(BackupVerificationRun.status == "verified")
        .order_by(BackupVerificationRun.finished_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if policy and policy.enabled:
        if latest_verify and latest_verify.status == "failed" and policy.alert_on_failure:
            ts = latest_verify.finished_at.isoformat() if latest_verify.finished_at else now.isoformat()
            candidates.append({
                "id": f"backup-verify-failed:{latest_verify.id}",
                "dedupe_key": "backup_verification:failed",
                "severity": "high",
                "kind": "backup_verification_failed",
                "title": "Backup verification failed",
                "detail": f"Latest run {latest_verify.id} ended in failed status",
                "ts": ts,
            })

        if policy.alert_on_stale and policy.stale_after_hours:
            stale_cutoff = now - timedelta(hours=int(policy.stale_after_hours))
            latest_ts = latest_verified.finished_at if latest_verified else None
            if latest_ts is not None and latest_ts.tzinfo is None:
                latest_ts = latest_ts.replace(tzinfo=timezone.utc)

            stale = latest_ts is None or latest_ts < stale_cutoff
            if latest_verify is not None and latest_verify.status != "verified":
                # If the latest run is not verified, keep stale signal active as well.
                stale = True

            if stale:
                candidates.append({
                    "id": f"backup-verify-stale:{int(stale_cutoff.timestamp())}",
                    "dedupe_key": "backup_verification:stale",
                    "severity": "high",
                    "kind": "backup_verification_stale",
                    "title": "Backup verification is stale",
                    "detail": f"No successful verification within {int(policy.stale_after_hours)}h",
                    "ts": (latest_ts.isoformat() if latest_ts else now.isoformat()),
                })

    candidates.sort(key=lambda x: (x.get("severity") != "high", x.get("ts") or ""), reverse=True)

    if is_admin(user):
        reboot_hosts = db.scalars(
            select(Host).where(Host.reboot_required.is_(True)).order_by(Host.agent_id)
        ).all()
        if reboot_hosts:
            count = len(reboot_hosts)
            identity = "|".join(f"{host.agent_id}:{host.reboot_required_since}" for host in reboot_hosts)
            alert_id = hashlib.sha256(identity.encode()).hexdigest()[:24]
            names = ", ".join(host.hostname or host.agent_id for host in reboot_hosts[:10])
            if count > 10:
                names += f" and {count - 10} more"
            latest = max((_utc(host.reboot_required_since) for host in reboot_hosts if host.reboot_required_since),
                         default=now)
            candidates.insert(0, {
                "id": f"manual-reboot:{alert_id}",
                "severity": "high",
                "kind": "manual_reboot_required",
                "title": f"{count} {'host requires' if count == 1 else 'hosts require'} a manual reboot",
                "detail": names,
                "ts": latest.isoformat(),
            })

    suppressed = 0
    if dedupe_enabled and cooldown_s > 0 and candidates:
        keys = [str(x.get("dedupe_key") or "") for x in candidates if x.get("dedupe_key")]
        state_rows = db.execute(select(NotificationDedupeState).where(NotificationDedupeState.dedupe_key.in_(keys))).scalars().all()
        state_map = {str(r.dedupe_key): r for r in state_rows}

        allowed: list[dict] = []
        cooldown_cutoff = now - timedelta(seconds=cooldown_s)
        emitted_keys: set[str] = set()
        for it in candidates:
            key = str(it.get("dedupe_key") or "")
            if not key:
                allowed.append(it)
                continue
            if key in emitted_keys:
                suppressed += 1
                continue
            st = state_map.get(key)
            if st and st.last_emitted_at:
                last_emitted = st.last_emitted_at
                if getattr(last_emitted, "tzinfo", None) is None:
                    last_emitted = last_emitted.replace(tzinfo=timezone.utc)
                if last_emitted > cooldown_cutoff:
                    suppressed += 1
                    continue
            allowed.append(it)
            emitted_keys.add(key)

        items = allowed[:limit]

        if items:
            with transaction(db):
                for it in items:
                    key = str(it.get("dedupe_key") or "")
                    if not key:
                        continue
                    st = state_map.get(key)
                    if st:
                        st.last_emitted_at = now
                        st.last_title = str(it.get("title") or "")
                        st.kind = str(it.get("kind") or "")
                        st.severity = str(it.get("severity") or "")
                    else:
                        st = NotificationDedupeState(
                            dedupe_key=key,
                            kind=str(it.get("kind") or ""),
                            severity=str(it.get("severity") or ""),
                            last_emitted_at=now,
                            last_title=str(it.get("title") or ""),
                        )
                        db.add(st)
                        state_map[key] = st

        for it in items:
            it.pop("dedupe_key", None)

        return {
            "count": len(items),
            "items": items,
            "ts": now.isoformat(),
            "suppressed": suppressed,
            "dedupe": {"enabled": True, "cooldown_seconds": cooldown_s},
        }

    items = candidates[:limit]
    for it in items:
        it.pop("dedupe_key", None)
    return {
        "count": len(items),
        "items": items,
        "ts": now.isoformat(),
        "suppressed": 0,
        "dedupe": {"enabled": bool(dedupe_enabled and cooldown_s > 0), "cooldown_seconds": cooldown_s},
    }


@router.get("/notifications/dedupe-state")
def dashboard_notifications_dedupe_state(
    db: Session = Depends(get_db),
    user=Depends(require_admin_user),
    limit: int = Query(100, ge=1, le=500),
    kind: str | None = Query(None),
    minutes: int = Query(1440, ge=1, le=10080),
):
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    q = select(NotificationDedupeState).where(NotificationDedupeState.last_emitted_at >= cutoff)
    if kind:
        q = q.where(NotificationDedupeState.kind == kind)

    rows = db.execute(q.order_by(NotificationDedupeState.last_emitted_at.desc()).limit(limit)).scalars().all()
    return {
        "count": len(rows),
        "limit": limit,
        "minutes": minutes,
        "items": [
            {
                "dedupe_key": r.dedupe_key,
                "kind": r.kind,
                "severity": r.severity,
                "last_emitted_at": r.last_emitted_at.isoformat() if r.last_emitted_at else None,
                "last_title": r.last_title,
            }
            for r in rows
        ],
    }


@router.post("/alerts/teams/morning-brief")
def dashboard_teams_morning_brief(db: Session = Depends(get_db), user=Depends(require_admin_user)):
    if not bool(getattr(settings, "teams_alerts_enabled", False)):
        raise HTTPException(400, "Teams alerts are disabled (set TEAMS_ALERTS_ENABLED=true)")
    webhook = (getattr(settings, "teams_webhook_url", None) or "").strip()
    if not webhook:
        raise HTTPException(400, "TEAMS_WEBHOOK_URL is not configured")

    now = datetime.now(timezone.utc)
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s

    total_hosts = int(db.execute(select(func.count()).select_from(Host)).scalar_one() or 0)
    online_hosts = int(
        db.execute(
            select(func.count())
            .select_from(Host)
            .where(Host.last_seen.is_not(None), func.extract("epoch", Host.last_seen) >= online_cutoff)
        ).scalar_one()
        or 0
    )
    offline_hosts = max(0, total_hosts - online_hosts)

    sec_total = int(
        db.execute(
            select(func.count())
            .select_from(HostPackageUpdate)
            .where(HostPackageUpdate.update_available == True, HostPackageUpdate.is_security == True)  # noqa: E712
        ).scalar_one()
        or 0
    )
    sec_hosts = int(
        db.execute(
            select(func.count(func.distinct(HostPackageUpdate.host_id)))
            .select_from(HostPackageUpdate)
            .where(HostPackageUpdate.update_available == True, HostPackageUpdate.is_security == True)  # noqa: E712
        ).scalar_one()
        or 0
    )

    reboot_required_hosts = int(
        db.execute(select(func.count()).select_from(Host).where(Host.reboot_required == True)).scalar_one() or 0  # noqa: E712
    )

    failed_runs_24h = int(
        db.execute(
            select(func.count())
            .select_from(JobRun)
            .where(JobRun.status == "failed", JobRun.finished_at.is_not(None), JobRun.finished_at >= (now - timedelta(hours=24)))
        ).scalar_one()
        or 0
    )

    post_teams_message(
        webhook,
        title="Fleet Morning Brief",
        lines=[
            f"Hosts online: {online_hosts}/{total_hosts} (offline: {offline_hosts})",
            f"Security updates: {sec_total} packages on {sec_hosts} hosts",
            f"Reboot required: {reboot_required_hosts} hosts",
            f"Failed runs (24h): {failed_runs_24h}",
            f"Triggered by: {getattr(user, 'username', 'unknown')}",
        ],
    )
    return {"ok": True}


@router.post("/recovery-worker")
def recovery_worker(request: Request, agent_id: str, run_id: UUID | None = None, state: str | None = None,
                    db: Session = Depends(get_db)):
    from ..services.recovery import authorize, worker_step
    authorize(agent_id, request.headers.get("X-Recovery-Key"))
    return worker_step(db, agent_id, run_id, state)


@router.get("/performance")
def performance(response: Response, db: Session = Depends(get_db), user=Depends(require_admin_user)):
    response.headers["Cache-Control"] = "no-store"
    now = datetime.now(timezone.utc)
    row = db.get(PortalWorker, 1)
    schedule = Schedule(**(row.schedule if row else {}))
    releases, unknown = inventory(db, schedule.scope)
    heartbeat = _utc(row.heartbeat) if row else None
    online = bool(heartbeat and now - heartbeat < timedelta(seconds=45))
    jobs = db.execute(
        select(Job.job_type, JobRun.status, func.count()).join(JobRun, Job.id == JobRun.job_id)
        # Deleted hosts retain their job history, but can no longer run work.
        .join(Host, Host.agent_id == JobRun.agent_id)
        .where(JobRun.status.in_(("running", "queued")), JobRun.finished_at.is_(None))
        .group_by(Job.job_type, JobRun.status).order_by(Job.job_type, JobRun.status)
    )
    return {
        "portal": portal_usage.sample(), "enabled": settings.cve_sync_enabled,
        "external": settings.cve_sync_external, "online": online, "heartbeat": heartbeat,
        "activity": row.activity if online else {}, "last": row.last_result if row else {},
        "next": _utc(row.next_at) if row and settings.cve_sync_enabled else None,
        "requested": row.requested if row else False, "schedule": schedule,
        "interval": max(300, settings.cve_sync_interval_seconds),
        "releases": releases, "unknown": unknown,
        "jobs": [{"type": kind, "status": status, "count": n} for kind, status, n in jobs],
    }


@router.put("/performance/schedule")
def save_schedule(data: Schedule, request: Request, db: Session = Depends(get_db),
                  user=Depends(require_admin_user)):
    row = state_for_update(db)
    if row.activity.get("running") and _utc(row.heartbeat) and (
            datetime.now(timezone.utc) - _utc(row.heartbeat) < timedelta(seconds=45)):
        raise HTTPException(409, "Wait for the current sync to finish.")
    row.schedule = data.model_dump()
    row.next_at = next_run(data, datetime.now(timezone.utc), settings.cve_sync_interval_seconds)
    log_event(db, action="cve.sync.schedule", actor=user, request=request, meta=row.schedule)
    db.commit()
    return {"next": row.next_at}


@router.post("/performance/sync")
def request_sync(request: Request, db: Session = Depends(get_db), user=Depends(require_admin_user)):
    if not settings.cve_sync_enabled:
        raise HTTPException(409, "CVE sync is disabled.")
    row = state_for_update(db)
    if not row.heartbeat or datetime.now(timezone.utc) - _utc(row.heartbeat) >= timedelta(seconds=45):
        raise HTTPException(409, "CVE worker is offline.")
    if row.requested or row.activity.get("running"):
        raise HTTPException(409, "Sync already requested or running.")
    row.requested = True
    log_event(db, action="cve.sync.request", actor=user, request=request)
    db.commit()
    return {"requested": True}
