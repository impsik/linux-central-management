from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone, timedelta, time

import calendar
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import SessionLocal
from ..models import AppUser, CronJob, CronJobRun, Host, Job, JobRun
from .backup_verification_policy import run_policy_tick_once
from .db_utils import transaction
from .cve_patch_history import snapshot_cve_targets
from .cve_maintenance import queue_cve_maintenance_reboots
from .cve_patch_policy import PICKUP_WINDOW, dispatch_block_reason, lock_policy, utc
from .hosts import is_host_online
from .jobs import CVE_AUTO_PATCH, build_agent_job_payload, create_job_with_runs, fail_queued_cve_patches, push_job_to_agents
from .policy_rollout import gate
from .rbac import is_admin
from .user_scopes import filter_agent_ids_for_user

logger = logging.getLogger(__name__)

MISSED_RECURRING_GRACE = timedelta(minutes=15)


async def cronjob_loop(stop_event: asyncio.Event, *, tick_s: float = 2.0) -> None:
    """Background loop that dispatches one-shot cron jobs."""

    while not stop_event.is_set():
        try:
            await _run_tick()
        except Exception:
            logger.exception("cronjob tick failed")
        await asyncio.sleep(tick_s)


async def _run_tick() -> None:
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        # Backup verification policy scheduler piggybacks on cron tick loop.
        run_policy_tick_once(db)

        # Find due scheduled jobs
        due = (
            db.execute(
                select(CronJob)
                .where(
                    CronJob.status == "scheduled",
                    CronJob.run_at <= now,
                )
                .order_by(CronJob.last_error.is_not(None), CronJob.run_at, CronJob.payload["wave"].as_integer(), CronJob.id)
                .limit(20)
            )
            .scalars()
            .all()
        )

        for cj in due:
            await _dispatch_one(db, cj)
        for agent_id, reboot in queue_cve_maintenance_reboots(db, now):
            await push_job_to_agents(
                agent_ids=[agent_id],
                job_payload_builder=lambda aid: build_agent_job_payload(reboot.job, aid),
            )



async def _dispatch_one(db: Session, cj: CronJob) -> None:
    now = datetime.now(timezone.utc)

    # Serialize claiming a due run across server workers. Refresh the identity
    # map as another worker may have completed/rescheduled the row since tick.
    with transaction(db):
        policy_revision = (cj.payload or {}).get("policy_revision")
        policy = lock_policy(db) if policy_revision is not None else None
        cj = db.execute(
            select(CronJob).where(CronJob.id == cj.id)
            .with_for_update().execution_options(populate_existing=True)
        ).scalar_one()
        run_at = cj.run_at
        if run_at.tzinfo is None:
            run_at = run_at.replace(tzinfo=timezone.utc)
        if cj.status != "scheduled" or run_at > now:
            return

        if policy_revision is not None:
            reason = dispatch_block_reason(policy, cj, now)
            if reason:
                db.add(CronJobRun(cron_job_id=cj.id, status="skipped", started_at=now,
                                 finished_at=now, error=reason))
                cj.status, cj.finished_at, cj.last_error = "canceled", now, reason
                return

            if policy and (policy.options or {}).get("rollout"):
                wait = gate(db, cj, policy, now)
                if wait:
                    cj.last_error = wait
                    return
                cj.last_error = None

        if _is_missed_recurring_run(cj, now):
            next_run_at = _next_recurring_run_at(cj, after=now)
            db.add(CronJobRun(
                cron_job_id=cj.id,
                status="skipped",
                started_at=now,
                finished_at=now,
                error="missed scheduled time; skipped catch-up run",
            ))
            if next_run_at is not None:
                cj.run_at = next_run_at
                cj.status = "scheduled"
                cj.started_at = None
                cj.finished_at = None
                cj.last_error = None
            else:
                cj.status = "done"
                cj.finished_at = now
            logger.warning("Skipped missed recurring cronjob %s; next_run_at=%s", cj.id, next_run_at)
            return

        patch_window = {
            CVE_AUTO_PATCH: PICKUP_WINDOW, "dist-upgrade": PICKUP_WINDOW,
            "security-campaign": timedelta(hours=1),
        }.get(cj.action)
        if patch_window and now >= run_at + patch_window:
            reason = "The scheduled maintenance window ended before the patch could start"
            db.add(CronJobRun(cron_job_id=cj.id, status="skipped", started_at=now, finished_at=now, error=reason))
            cj.status, cj.finished_at, cj.last_error = "done", now, reason
            return

        if cj.action == CVE_AUTO_PATCH:
            created, targets = _queue_cve_patch(db, cj, now)
        else:
            cj.status = "running"
            cj.started_at = now
            cj.last_error = None
            run = CronJobRun(cron_job_id=cj.id, status="running", started_at=now)
            db.add(run)
            db.flush()

    if cj.action == CVE_AUTO_PATCH:
        if created:
            await push_job_to_agents(
                agent_ids=targets, job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
            )
        return

    action = cj.action
    agent_ids = (cj.selector or {}).get("agent_ids") or []
    agent_ids = [str(a) for a in agent_ids if a]

    try:
        if action == "dist-upgrade":
            owner = db.get(AppUser, cj.user_id)
            adaptive = bool(owner and owner.is_active and is_admin(owner))
            with transaction(db):
                created = create_job_with_runs(
                    db=db,
                    job_type="dist-upgrade",
                    payload={
                        "cronjob_id": str(cj.id), "reboot_if_needed": adaptive,
                        "run_before_unix": int((run_at + PICKUP_WINDOW).timestamp()),
                    },
                    agent_ids=agent_ids,
                    commit=False,
                )
                run.job_key = created.job_key

            await push_job_to_agents(
                agent_ids=agent_ids,
                job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
            )

        elif action == "inventory-now":
            with transaction(db):
                created = create_job_with_runs(
                    db=db,
                    job_type="inventory-now",
                    payload={},
                    agent_ids=agent_ids,
                    commit=False,
                )
                created_updates = create_job_with_runs(
                    db=db,
                    job_type="query-pkg-updates",
                    payload={"refresh": True},
                    agent_ids=agent_ids,
                    commit=False,
                )
                run.job_key = created.job_key

            await push_job_to_agents(
                agent_ids=agent_ids,
                job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "inventory-now"},
            )
            await push_job_to_agents(
                agent_ids=agent_ids,
                job_payload_builder=lambda aid: {
                    "job_id": created_updates.job_key,
                    "type": "query-pkg-updates",
                    "refresh": True,
                },
            )

        elif action == "security-campaign":
            # The scheduled hour is the approved window even if dispatch was delayed.
            from ..services.patching import create_patch_campaign

            window_start = run_at
            window_end = run_at + timedelta(hours=1)

            with transaction(db):
                campaign = create_patch_campaign(
                    db=db,
                    kind="security-updates",
                    labels=None,
                    agent_ids=agent_ids,
                    rings=None,
                    window_start=window_start,
                    window_end=window_end,
                    concurrency=5,
                    reboot_if_needed=True,
                    include_kernel=False,
                    created_by="cron",
                )
                run.job_key = f"patch-campaign:{campaign.campaign_key}"

        else:
            raise RuntimeError(f"unsupported action {action}")

        done_at = datetime.now(timezone.utc)

        next_run_at = _next_recurring_run_at(cj, after=done_at)

        with transaction(db):
            cj = db.execute(select(CronJob).where(CronJob.id == cj.id)).scalar_one()
            run2 = db.execute(select(CronJobRun).where(CronJobRun.id == run.id)).scalar_one()
            run2.status = "success"
            run2.finished_at = done_at

            if next_run_at is not None:
                cj.status = "scheduled"
                cj.run_at = next_run_at
                cj.started_at = None
                cj.finished_at = None
            else:
                cj.status = "done"
                cj.finished_at = done_at

    except Exception as e:
        done_at = datetime.now(timezone.utc)
        with transaction(db):
            cj = db.execute(select(CronJob).where(CronJob.id == cj.id)).scalar_one()
            cj.status = "failed"
            cj.finished_at = done_at
            cj.last_error = str(e)
            run2 = db.execute(select(CronJobRun).where(CronJobRun.id == run.id)).scalar_one()
            run2.status = "failed"
            run2.finished_at = done_at
            run2.error = str(e)
        raise


def _queue_cve_patch(db: Session, cron: CronJob, now: datetime):
    """Queue a bounded, targeted job in the same transaction as claiming its schedule."""
    run = CronJobRun(cron_job_id=cron.id, started_at=now, finished_at=now, status="skipped")
    db.add(run)
    cve = (cron.payload or {}).get("cve")
    owner = db.get(AppUser, cron.user_id)
    targets = []
    created = None
    if owner is None or not owner.is_active or not is_admin(owner):
        run.error = "Schedule owner no longer has admin privileges"
        cron.status = "failed"
        cron.last_error = run.error
        cron.finished_at = now
        return created, targets

    selected = (cron.selector or {}).get("agent_ids") or []
    scoped = filter_agent_ids_for_user(db, owner, selected)
    # Lock hosts in a consistent order so two schedules for the same CVE
    # cannot both queue unfinished work on the same host.
    policy_revision = (cron.payload or {}).get("policy_revision")
    hosts = db.scalars(
        select(Host).where(Host.agent_id.in_(scoped)).order_by(Host.agent_id)
        .with_for_update()
    )
    hosts = list(hosts)
    from .update_management import automatic_blocked
    host_ids = [host.agent_id for host in hosts if not automatic_blocked(host)
                and (policy_revision is None or is_host_online(host, now))]
    matching = select(Job.id).where(Job.payload["cve"].as_string() == cve)
    fail_queued_cve_patches(
        db, matching.where(Job.payload["run_before_unix"].as_integer() <= int(now.timestamp())),
        "Scheduled maintenance window expired before the host picked up the job", now,
    )
    busy = set(db.scalars(
        select(JobRun.agent_id).join(Job, JobRun.job_id == Job.id).where(
            Job.job_type == CVE_AUTO_PATCH, Job.payload["cve"].as_string() == cve,
            JobRun.agent_id.in_(host_ids), JobRun.status.in_(("queued", "running")),
        )
    ))
    targets = [agent_id for agent_id in host_ids if agent_id not in busy]
    if targets:
        expires = utc(cron.run_at) + PICKUP_WINDOW
        from .reboot_plan import critical_evidence
        critical = (set(cron.payload.get("critical_hosts", [])) & set(targets) if policy_revision is not None
                    else {h.agent_id for h in hosts if h.agent_id in targets and critical_evidence(db, h, cve, now)})
        policy_payload = {"critical_hosts": sorted(critical)} if critical else {}
        if policy_revision is not None:
            policy_payload["policy_revision"] = policy_revision
            if "wave" in cron.payload:
                policy_payload.update(wave=cron.payload["wave"], window=cron.payload["window"])
            policy_payload["related_cves"] = cron.payload.get("related_cves", [])
        created = create_job_with_runs(
            db=db, job_type=CVE_AUTO_PATCH, agent_ids=targets, created_by=owner.username, commit=False,
            payload={
                "cve": cve, "cronjob_id": str(cron.id),
                "run_before_unix": int(expires.timestamp()), "reboot_if_needed": True,
                **policy_payload,
                "host_snapshots": snapshot_cve_targets(db, targets),
            },
        )
        run.status = "success"
        run.job_key = created.job_key
    else:
        run.error = "All selected hosts already have a pending run for this CVE" if busy else "No selected hosts remain"

    next_run_at = _next_recurring_run_at(cron, after=now)
    cron.last_error = run.error if not targets and "wave" in cron.payload else None
    if next_run_at is None:
        cron.status, cron.finished_at = "done", now
    else:
        cron.status, cron.run_at = "scheduled", next_run_at
    return created, targets


def _schedule_payload(cj: CronJob) -> dict | None:
    schedule = (cj.payload or {}).get("schedule") if isinstance(cj.payload, dict) else None
    return schedule if isinstance(schedule, dict) else None


def _recurring_kind(cj: CronJob) -> str | None:
    schedule = _schedule_payload(cj)
    kind = (schedule or {}).get("kind")
    kind = str(kind or "").strip().lower()
    return kind if kind and kind != "once" else None


def _cron_timezone(schedule: dict | None):
    tz_name = str((schedule or {}).get("timezone") or "UTC")
    try:
        return ZoneInfo(tz_name)
    except Exception:
        return timezone.utc


def _cron_time_of_day(cj: CronJob, schedule: dict | None, tz) -> time:
    hhmm = (schedule or {}).get("time_hhmm") or None
    if hhmm and isinstance(hhmm, str) and ":" in hhmm:
        try:
            hh, mm = hhmm.split(":", 1)
            hh_i = int(hh)
            mm_i = int(mm)
            return time(hour=max(0, min(23, hh_i)), minute=max(0, min(59, mm_i)))
        except Exception:
            pass
    return cj.run_at.astimezone(tz).timetz().replace(tzinfo=None)


def _next_recurring_candidate(cj: CronJob) -> datetime | None:
    schedule = _schedule_payload(cj)
    kind = _recurring_kind(cj)
    if not kind:
        return None

    tz = _cron_timezone(schedule)
    tod = _cron_time_of_day(cj, schedule, tz)
    last_local = cj.run_at.astimezone(tz)

    if kind == "daily":
        nxt_date = last_local.date() + timedelta(days=1)
        next_local = datetime.combine(nxt_date, tod, tzinfo=tz)
        return next_local.astimezone(timezone.utc)

    if kind == "weekly":
        wd = (schedule or {}).get("weekday")
        try:
            target_wd = int(wd)
        except Exception:
            target_wd = last_local.weekday()
        delta = (target_wd - last_local.weekday()) % 7
        if delta == 0:
            delta = 7
        nxt_date = last_local.date() + timedelta(days=delta)
        next_local = datetime.combine(nxt_date, tod, tzinfo=tz)
        return next_local.astimezone(timezone.utc)

    if kind == "monthly":
        dom = (schedule or {}).get("day_of_month")
        try:
            dom_i = int(dom)
        except Exception:
            dom_i = last_local.day
        dom_i = max(1, min(31, dom_i))

        y = last_local.year
        m = last_local.month + 1
        if m == 13:
            m = 1
            y += 1
        last_day = calendar.monthrange(y, m)[1]
        day = min(dom_i, last_day)
        next_local = datetime(y, m, day, tod.hour, tod.minute, 0, tzinfo=tz)
        return next_local.astimezone(timezone.utc)

    return None


def _next_recurring_run_at(cj: CronJob, *, after: datetime) -> datetime | None:
    if after.tzinfo is None:
        after = after.replace(tzinfo=timezone.utc)
    else:
        after = after.astimezone(timezone.utc)

    next_run_at = _next_recurring_candidate(cj)
    guard = 0
    original_run_at = cj.run_at
    try:
        while next_run_at is not None and next_run_at <= after:
            cj.run_at = next_run_at
            next_run_at = _next_recurring_candidate(cj)
            guard += 1
            if guard > 400:
                raise RuntimeError("recurring cron next-run calculation exceeded guard limit")
    finally:
        cj.run_at = original_run_at
    return next_run_at


def _is_missed_recurring_run(cj: CronJob, now: datetime) -> bool:
    if not _recurring_kind(cj):
        return False
    run_at = cj.run_at
    if run_at.tzinfo is None:
        run_at = run_at.replace(tzinfo=timezone.utc)
    return now > run_at.astimezone(timezone.utc) + MISSED_RECURRING_GRACE
