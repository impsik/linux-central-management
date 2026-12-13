from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import AppUser, CronJob, Host, Job, JobRun
from ..schemas import CVEAutoPatchResult
from .audit import log_event
from .cve_patch_policy import PICKUP_WINDOW, lock_policy, next_nightly_run, utc
from .db_utils import transaction
from .hosts import is_host_online
from .jobs import CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT, CreatedJob, create_job_with_runs
from .maintenance import maintenance_window_end
from .rbac import is_admin

MIN_REBOOT_TIME = timedelta(seconds=90)
PATCH_QUEUE_QUIET = timedelta(seconds=30)
REBOOT_CONFIRM_TIMEOUT = timedelta(minutes=15)
PATCH_JOB_TYPES = (
    CVE_AUTO_PATCH, "cve-upgrade", "dist-upgrade", "pkg-upgrade", "pkg-install",
    "pkg-remove", "pkg-reinstall", "pkg-autoremove", "security-updates", "reboot", CVE_MAINTENANCE_REBOOT,
)


def set_maintenance_reboot(run: JobRun, status: str, **fields) -> None:
    result = run.result or {}
    detail = {**(result.get("maintenance_reboot") or {}), "status": status, **fields}
    run.result = {**result, "maintenance_reboot": detail}


def stage_cve_reboot(job: Job, run: JobRun, result: CVEAutoPatchResult) -> None:
    if (not (job.payload or {}).get("reboot_if_needed")
            or result.outcome not in {"applied", "no_change"}
            or not result.reboot_check or result.reboot_check.reboot_required is not True):
        return
    if not result.reboot_boot_id:
        set_maintenance_reboot(run, "agent_update_required")
        return
    set_maintenance_reboot(run, "pending")


def finish_cve_reboot(db: Session, job: Job, run: JobRun, data: dict | None) -> None:
    detail = data or {}
    status = "verified" if run.status == "success" else "failed"
    run.result = {"maintenance_outcome": status, **detail}
    source_ids = (job.payload or {}).get("source_patch_jobs", [])
    for source in db.scalars(
        select(JobRun).join(Job, JobRun.job_id == Job.id)
        .where(Job.job_key.in_(source_ids), JobRun.agent_id == run.agent_id)
    ):
        fields = {"boot_id": detail.get("boot_id")} if status == "verified" else {"error": run.error}
        set_maintenance_reboot(source, status, **fields)


def _reboot_cutoff(job: Job, policy, now: datetime) -> datetime | None:
    payload = job.payload or {}
    if payload.get("watch_id"):
        from .cve_watch import window_end
        return window_end(policy, now)
    if payload.get("policy_revision") is not None:
        if settings.maintenance_window_enabled:
            return maintenance_window_end(now)
        start = next_nightly_run(now - PICKUP_WINDOW, policy.timezone, policy.night_time)
        return start + PICKUP_WINDOW if start <= now else None

    cutoff = datetime.fromtimestamp(payload["run_before_unix"], timezone.utc)
    if settings.maintenance_window_enabled:
        window_end = maintenance_window_end(now)
        return min(cutoff, window_end) if window_end else None
    return cutoff


def _authorized_cron(db: Session, job: Job, agent_id: str, policy) -> CronJob | None:
    payload = job.payload or {}
    cron = db.get(CronJob, UUID(payload["cronjob_id"]))
    if cron is None or cron.status in {"canceled", "failed"} or agent_id not in (cron.selector or {}).get("agent_ids", []):
        return None
    owner = db.get(AppUser, cron.user_id)
    if owner is None or not owner.is_active or not is_admin(owner):
        return None
    revision = payload.get("policy_revision")
    if revision is not None and (
        settings.cve_patch_policy_scan_seconds <= 0 or policy is None or policy.mode != "apply"
        or policy.revision != revision or policy.owner_id != cron.user_id
        or agent_id not in policy.apply_agent_ids or agent_id in policy.excluded_agent_ids
        or payload.get("cve") in policy.excluded_cves
    ):
        return None
    return cron


def _expire_cve_reboots(db: Session, now: datetime) -> None:
    rows = db.execute(select(Job, JobRun).join(JobRun, JobRun.job_id == Job.id).where(
        Job.job_type == CVE_MAINTENANCE_REBOOT,
        or_(
            (JobRun.status == "failed") & JobRun.result.is_(None),
            (JobRun.status == "queued") & (Job.payload["run_before_unix"].as_integer() <= int(now.timestamp())),
            (JobRun.status == "running") & (JobRun.started_at < now - REBOOT_CONFIRM_TIMEOUT),
        ),
    ).with_for_update(of=JobRun, skip_locked=True))
    for job, run in rows:
        run.error = run.error or (
            "The host did not confirm the maintenance reboot"
            if run.status == "running" else "The maintenance window ended before the reboot could start"
        )
        run.status, run.finished_at = "failed", run.finished_at or now
        finish_cve_reboot(db, job, run, None)


def queue_cve_maintenance_reboots(db: Session, now: datetime) -> list[tuple[str, CreatedJob]]:
    """Schedule one verified follow-up per host after the patch queue drains."""
    ready = []
    with transaction(db):
        policy = lock_policy(db)
        _expire_cve_reboots(db, now)
        db.flush()
        candidates = db.execute(select(Job, JobRun).join(JobRun, JobRun.job_id == Job.id).where(
            Job.job_type.in_((CVE_AUTO_PATCH, "dist-upgrade")),
            or_(JobRun.recovery_state.is_(None), JobRun.recovery_state == "committed"),
            JobRun.result["maintenance_reboot"]["status"].as_string() == "pending",
        ).order_by(JobRun.agent_id, JobRun.finished_at.desc())).all()
        if not candidates:
            return ready

        pending: dict[str, list[tuple[Job, JobRun, datetime]]] = defaultdict(list)
        for job, run in candidates:
            watch_id = (job.payload or {}).get("watch_id")
            if watch_id:
                from ..models import CVEWatch
                from .cve_watch import authorized
                permitted = authorized(db, db.get(CVEWatch, UUID(watch_id)), run.agent_id, now)
            else:
                permitted = _authorized_cron(db, job, run.agent_id, policy) is not None
            if not permitted:
                set_maintenance_reboot(run, "canceled", error="The patch schedule no longer authorizes this reboot")
                continue
            if not watch_id and (job.payload or {}).get("policy_revision") is None and (
                datetime.fromtimestamp(job.payload["run_before_unix"], timezone.utc) < now + MIN_REBOOT_TIME
            ):
                set_maintenance_reboot(run, "expired", error="The approved maintenance window has ended")
                continue
            cutoff = _reboot_cutoff(job, policy, now)
            if cutoff and cutoff >= now + MIN_REBOOT_TIME:
                pending[run.agent_id].append((job, run, cutoff))

        if not pending:
            return ready
        due_targets = {aid for selector in db.scalars(select(CronJob.selector).where(
            CronJob.status == "scheduled", CronJob.run_at <= now,
            CronJob.action.in_((CVE_AUTO_PATCH, "dist-upgrade", "security-campaign")),
        )) for aid in (selector or {}).get("agent_ids", [])}
        for host in db.scalars(select(Host).where(Host.agent_id.in_(pending)).order_by(Host.agent_id).with_for_update()):
            aid = host.agent_id
            if aid in due_targets or not is_host_online(host, now):
                continue
            if db.scalar(select(JobRun.id).join(Job, JobRun.job_id == Job.id).where(
                JobRun.agent_id == aid,
                Job.job_type.in_(PATCH_JOB_TYPES),
                or_(JobRun.status.in_(("queued", "running")), JobRun.finished_at > now - PATCH_QUEUE_QUIET),
            ).limit(1)):
                continue
            newest, latest_run, _ = pending[aid][0]
            boot_id = latest_run.result["reboot_boot_id"]
            batch = [(job, run, cutoff) for job, run, cutoff in pending[aid]
                     if run.result["reboot_boot_id"] == boot_id]
            # Older reports from an earlier boot must not request another reboot.
            for _, run, _ in pending[aid]:
                if run.result["reboot_boot_id"] != boot_id:
                    set_maintenance_reboot(run, "superseded")
            services = sorted({unit for _, run, _ in batch
                               for key in ("manual_services", "restarted_services")
                               for unit in run.result.get(key, [])})
            payload = {
                "run_before_unix": int(min(cutoff for _, _, cutoff in batch).timestamp()),
                "previous_boot_id": boot_id,
                "verify_services": services,
                "source_patch_jobs": [job.job_key for job, _, _ in batch],
            }
            key = "watch_id" if newest.payload.get("watch_id") else "cronjob_id"
            payload[key] = newest.payload[key]
            if "policy_revision" in newest.payload:
                payload["policy_revision"] = newest.payload["policy_revision"]
            reboot = create_job_with_runs(
                db=db, job_type=CVE_MAINTENANCE_REBOOT, payload=payload, agent_ids=[aid],
                created_by=newest.created_by, commit=False,
            )
            for _, source, _ in batch:
                set_maintenance_reboot(source, "queued", job_id=reboot.job_key)
            log_event(db, action="cve_policy.reboot_queued", actor=None, target_type="job",
                      target_id=reboot.job_key, meta={"agent_id": aid, "source_patch_jobs": payload["source_patch_jobs"]})
            ready.append((aid, reboot))
    return ready
