from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone

import calendar
import uuid
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import require_ui_user
from ..models import CVEPatchPolicy, CronJob, CronJobRun, AppUser, AuditEvent, Job, JobRun
from ..services.audit import log_event
from ..services.cve_patch_policy import POLICY_ID, lock_policy, policy_schedule_evidence
from ..services.db_utils import transaction
from ..services.user_scopes import filter_agent_ids_for_user
from ..services.rbac import is_admin, require_admin
from ..services.cve_patch_history import CVE_ID
from ..services.jobs import CVE_APPLIED_WITH_WARNINGS, CVE_AUTO_PATCH, cve_patch_outcome, fail_queued_cve_patches

router = APIRouter(prefix="/cronjobs", tags=["cronjobs"])


ALLOWED_ACTIONS = {"dist-upgrade", "inventory-now", "security-campaign", CVE_AUTO_PATCH}
MIN_ONCE_SCHEDULE_LEAD = timedelta(minutes=1)


class CronJobCreate(BaseModel):
    name: str = Field(default="")
    run_at: str | None = None  # ISO string (UTC). Optional for recurring schedules.
    action: str
    cve: str | None = Field(default=None, max_length=64)
    agent_ids: list[str] = Field(default_factory=list)

    # scheduling (safe/quick): one-shot or simple recurrence
    schedule_kind: str = Field(default="once")  # once|daily|weekly|monthly
    timezone: str = Field(default="UTC")  # IANA tz name from browser

    # recurrence details (interpreted in user's timezone)
    time_hhmm: str | None = None  # e.g. "02:00" (for daily/weekly/monthly)
    weekday: int | None = None  # 0=Mon..6=Sun (weekly)
    day_of_month: int | None = None  # 1..31 (monthly)


@router.get("")
def list_cronjobs(db: Session = Depends(get_db), user=Depends(require_ui_user)):
    q = (
        select(CronJob, AppUser.username)
        .join(AppUser, AppUser.id == CronJob.user_id)
        .where(CronJob.status != "canceled")
        .order_by(CronJob.run_at.desc())
        .limit(200)
    )
    if not is_admin(user):
        q = q.where(CronJob.user_id == user.id)

    rows = db.execute(q).all()

    cron_ids = [cron.id for cron, _ in rows]
    ranked = select(
        CronJobRun.id,
        func.row_number().over(
            partition_by=CronJobRun.cron_job_id,
            order_by=(CronJobRun.created_at.desc(), CronJobRun.id.desc()),
        ).label("position"),
    ).where(CronJobRun.cron_job_id.in_(cron_ids)).subquery()
    latest = {
        run.cron_job_id: run for run in db.scalars(
            select(CronJobRun).join(ranked, ranked.c.id == CronJobRun.id).where(ranked.c.position == 1)
        )
    } if cron_ids else {}
    cve_job_keys = [
        latest[cron.id].job_key for cron, _ in rows
        if cron.action in (CVE_AUTO_PATCH, "dist-upgrade") and cron.id in latest and latest[cron.id].job_key
    ]
    target_counts: dict[str, dict[str, int]] = {}
    maintenance_counts: dict[str, dict[str, int]] = {}
    if cve_job_keys:
        outcome = JobRun.result["outcome"].as_string()
        maintenance = JobRun.result["maintenance_reboot"]["status"].as_string()
        for key, status, reported_outcome, reboot_status, count in db.execute(
            select(Job.job_key, JobRun.status, outcome, maintenance, func.count()).join(JobRun, JobRun.job_id == Job.id)
            .where(Job.job_key.in_(cve_job_keys)).group_by(Job.job_key, JobRun.status, outcome, maintenance)
        ):
            if cve_patch_outcome(status, reported_outcome) == CVE_APPLIED_WITH_WARNINGS:
                status = CVE_APPLIED_WITH_WARNINGS
            counts = target_counts.setdefault(key, {})
            counts[status] = counts.get(status, 0) + count
            if reboot_status:
                reboots = maintenance_counts.setdefault(key, {})
                reboots[reboot_status] = reboots.get(reboot_status, 0) + count

    evidence = policy_schedule_evidence(db.get(CVEPatchPolicy, POLICY_ID), [c for c, _ in rows]) if is_admin(user) else {}
    items = []
    for c, owner_username in rows:
        last_run = latest.get(c.id)
        counts = target_counts.get(last_run.job_key, {}) if last_run else {}
        can_cancel = c.status == "scheduled" or (
            c.action == CVE_AUTO_PATCH and c.status == "done" and counts.get("queued", 0) > 0
        )

        items.append(
            {
                "id": str(c.id),
                "name": c.name,
                "run_at": c.run_at.isoformat() if c.run_at else None,
                "action": c.action,
                "cve": (c.payload or {}).get("cve"),
                "related_cves": (c.payload or {}).get("related_cves", []),
                "owner_username": owner_username,
                "selector": c.selector,
                "status": c.status,
                "can_cancel": can_cancel,
                "policy_evidence": evidence.get(str(c.id)),
                "target_status_counts": counts,
                "maintenance_status_counts": maintenance_counts.get(last_run.job_key, {}) if last_run else {},
                "created_at": c.created_at.isoformat() if c.created_at else None,
                "schedule": (c.payload or {}).get("schedule") or {"kind": "once", "timezone": "UTC"},
                "last_error": c.last_error,
                "latest_run": (
                    {
                        "job_key": last_run.job_key,
                        "status": last_run.status,
                        "started_at": last_run.started_at.isoformat() if last_run.started_at else None,
                        "finished_at": last_run.finished_at.isoformat() if last_run.finished_at else None,
                        "error": last_run.error,
                    }
                    if last_run
                    else None
                ),
            }
        )

    return {"items": items, "can_schedule_cve_patch": is_admin(user)}


@router.post("")
def create_cronjob(payload: CronJobCreate, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    action = (payload.action or "").strip()
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(400, "invalid action")
    cve = (payload.cve or "").strip().upper()
    if action == CVE_AUTO_PATCH:
        require_admin(user)
        if not CVE_ID.fullmatch(cve):
            raise HTTPException(400, "Enter a valid CVE ID")
    elif cve:
        raise HTTPException(400, "A CVE ID is only supported for automatic CVE patching")

    # Scheduling
    schedule_kind = (payload.schedule_kind or "once").strip() or "once"
    tz_name = (payload.timezone or "UTC").strip() or "UTC"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = timezone.utc

    run_at: datetime | None = None

    if schedule_kind == "once":
        if not payload.run_at:
            raise HTTPException(400, "run_at is required for once")
        try:
            run_at = datetime.fromisoformat(payload.run_at.replace("Z", "+00:00"))
        except Exception:
            raise HTTPException(400, "invalid run_at")
        if run_at.tzinfo is None:
            run_at = run_at.replace(tzinfo=timezone.utc)
        run_at = run_at.astimezone(timezone.utc)
        if run_at < datetime.now(timezone.utc) + MIN_ONCE_SCHEDULE_LEAD:
            raise HTTPException(400, "run_at must be at least 1 minute in the future")

    else:
        # Recurring schedules: compute next occurrence from now in user's local time.
        now_utc = datetime.now(timezone.utc)
        now_local = now_utc.astimezone(tz)

        # Determine local time-of-day
        hhmm = (payload.time_hhmm or "").strip()
        if not hhmm or ":" not in hhmm:
            raise HTTPException(400, "time_hhmm is required for recurring schedules")
        try:
            hh, mm = hhmm.split(":", 1)
            tod = time(hour=max(0, min(23, int(hh))), minute=max(0, min(59, int(mm))))
        except Exception:
            raise HTTPException(400, "invalid time_hhmm")

        def _candidate_for_date(d: date) -> datetime:
            return datetime.combine(d, tod, tzinfo=tz).astimezone(timezone.utc)

        if schedule_kind == "daily":
            cand = _candidate_for_date(now_local.date())
            if cand <= now_utc:
                cand = _candidate_for_date(now_local.date() + timedelta(days=1))
            run_at = cand

        elif schedule_kind == "weekly":
            if payload.weekday is None:
                raise HTTPException(400, "weekday is required for weekly")
            target_wd = int(payload.weekday)
            target_wd = max(0, min(6, target_wd))
            delta = (target_wd - now_local.weekday()) % 7
            cand_date = now_local.date() + timedelta(days=delta)
            cand = _candidate_for_date(cand_date)
            if cand <= now_utc:
                cand = _candidate_for_date(cand_date + timedelta(days=7))
            run_at = cand

        elif schedule_kind == "monthly":
            if payload.day_of_month is None:
                raise HTTPException(400, "day_of_month is required for monthly")
            dom = max(1, min(31, int(payload.day_of_month)))

            y = now_local.year
            m = now_local.month
            last_day = calendar.monthrange(y, m)[1]
            day = min(dom, last_day)
            cand = _candidate_for_date(date(y, m, day))
            if cand <= now_utc:
                # next month
                m += 1
                if m == 13:
                    m = 1
                    y += 1
                last_day = calendar.monthrange(y, m)[1]
                day = min(dom, last_day)
                cand = _candidate_for_date(date(y, m, day))
            run_at = cand

        else:
            raise HTTPException(400, "invalid schedule_kind")

    agent_ids = [a.strip() for a in (payload.agent_ids or []) if a and a.strip()]
    agent_ids = filter_agent_ids_for_user(db, user, agent_ids)
    if not agent_ids:
        raise HTTPException(400, "select at least one host within your scope")

    with transaction(db):
        cj = CronJob(
            user_id=user.id,
            name=(payload.name or "").strip() or f"{cve or action} ({len(agent_ids)} hosts)",
            run_at=run_at,
            action=action,
            payload={
                **({"cve": cve} if cve else {}),
                "schedule": {
                    "kind": (payload.schedule_kind or "once").strip(),
                    "timezone": (payload.timezone or "UTC").strip() or "UTC",
                    "time_hhmm": payload.time_hhmm,
                    "weekday": payload.weekday,
                    "day_of_month": payload.day_of_month,
                }
            },
            selector={"agent_ids": agent_ids},
            status="scheduled",
        )
        db.add(cj)
        db.flush()
        log_event(
            db,
            action="cronjob.create",
            actor=user,
            request=request,
            target_type="cronjob",
            target_id=str(cj.id),
            target_name=cj.name,
            meta={
                "action": action,
                **({"cve": cve} if cve else {}),
                "schedule_kind": schedule_kind,
                "timezone": tz_name,
                "run_at": run_at.isoformat() if run_at else None,
                "target_count": len(agent_ids),
            },
        )

    return {"id": str(cj.id), "status": cj.status}


class CancelScheduled(BaseModel):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    absent_only: bool = False


@router.post("/cancel-selected")
def cancel_selected(body: CancelScheduled, request: Request, db: Session = Depends(get_db),
                    user=Depends(require_ui_user)):
    # Follow the dispatcher's lock order. Never cancel a replacement or a job
    # already dispatched while the user was reviewing the selection.
    ids = set(body.ids)
    with transaction(db):
        policy = lock_policy(db)
        q = select(CronJob).where(CronJob.id.in_(ids)).order_by(CronJob.id).with_for_update()
        if not is_admin(user):
            q = q.where(CronJob.user_id == user.id)
        crons = list(db.scalars(q.execution_options(populate_existing=True)))
        if len(crons) != len(ids):
            raise HTTPException(404, "One or more cronjobs are unavailable. Reload and retry.")
        if any(c.status != "scheduled" for c in crons):
            raise HTTPException(409, "The schedule changed. Reload and review your selection.")
        if body.absent_only:
            require_admin(user)
            evidence = policy_schedule_evidence(policy, crons)
            if any(evidence.get(str(c.id)) != "absent" for c in crons):
                raise HTTPException(409, "Scan results changed. Review the latest findings.")
        now = datetime.now(timezone.utc)
        for cron in crons:
            cron.status = "canceled"
            cron.finished_at = now
            log_event(db, action="cronjob.cancel", actor=user, request=request, target_type="cronjob",
                      target_id=str(cron.id), target_name=cron.name,
                      meta={"previous_status": "scheduled", "bulk": True})
    return {"canceled": len(crons)}


@router.post("/{cron_id}/cancel")
def cancel_cronjob(cron_id: str, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    try:
        cron_uuid = uuid.UUID(cron_id)
    except (TypeError, ValueError):
        raise HTTPException(404, "unknown cronjob")
    q = select(CronJob).where(CronJob.id == cron_uuid).with_for_update()
    if not is_admin(user):
        q = q.where(CronJob.user_id == user.id)
    cj = db.execute(q).scalar_one_or_none()
    if not cj:
        raise HTTPException(404, "unknown cronjob")

    if cj.status == "canceled" or (cj.status == "done" and cj.action != CVE_AUTO_PATCH):
        return {"id": str(cj.id), "status": cj.status}

    with transaction(db):
        previous_status = cj.status
        cj.status = "canceled"
        if cj.action == CVE_AUTO_PATCH:
            fail_queued_cve_patches(
                db, select(Job.id).where(Job.payload["cronjob_id"].as_string() == str(cj.id)),
                "Cancelled scheduled CVE patch", datetime.now(timezone.utc),
            )
        log_event(
            db,
            action="cronjob.cancel",
            actor=user,
            request=request,
            target_type="cronjob",
            target_id=str(cj.id),
            target_name=cj.name,
            meta={"previous_status": previous_status},
        )

    return {"id": str(cj.id), "status": cj.status}


@router.get("/{cron_id}/runs")
def cronjob_runs(cron_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    try:
        cron_uuid = uuid.UUID(cron_id)
    except (TypeError, ValueError):
        raise HTTPException(404, "unknown cronjob")
    q = select(CronJob).where(CronJob.id == cron_uuid)
    if not is_admin(user):
        q = q.where(CronJob.user_id == user.id)
    cj = db.execute(q).scalar_one_or_none()
    if not cj:
        raise HTTPException(404, "unknown cronjob")

    rows = (
        db.execute(select(CronJobRun).where(CronJobRun.cron_job_id == cj.id).order_by(CronJobRun.created_at.desc()))
        .scalars()
        .all()
    )

    summaries: dict[str, dict[str, int]] = {}
    if cj.action == CVE_AUTO_PATCH:
        keys = [r.job_key for r in rows if r.job_key]
        for key, status, result in db.execute(
            select(Job.job_key, JobRun.status, JobRun.result).join(JobRun, JobRun.job_id == Job.id)
            .where(Job.job_key.in_(keys))
        ):
            counts = summaries.setdefault(key, {})
            if result and (result.get("reboot_check") or {}).get("reboot_required") is True:
                counts["reboot_required"] = counts.get("reboot_required", 0) + 1
            outcome = cve_patch_outcome(status, (result or {}).get("outcome"))
            counts[outcome] = counts.get(outcome, 0) + 1

    return {
        "items": [
            {
                "id": str(r.id),
                "job_key": r.job_key,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "error": r.error,
                "targets": summaries.get(r.job_key),
            }
            for r in rows
        ]
    }


@router.get("/{cron_id}/audit")
def cronjob_audit(cron_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    try:
        cron_uuid = uuid.UUID(cron_id)
    except (TypeError, ValueError):
        raise HTTPException(404, "unknown cronjob")
    q = select(CronJob).where(CronJob.id == cron_uuid)
    if not is_admin(user):
        q = q.where(CronJob.user_id == user.id)
    cj = db.execute(q).scalar_one_or_none()
    if not cj:
        raise HTTPException(404, "unknown cronjob")

    rows = (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.target_type == "cronjob", AuditEvent.target_id == str(cj.id))
            .order_by(AuditEvent.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": str(event.id),
                "action": event.action,
                "actor_username": event.actor_username,
                "actor_role": event.actor_role,
                "created_at": event.created_at.isoformat() if event.created_at else None,
                "ip_address": event.ip_address,
                "meta": event.meta or {},
            }
            for event in rows
        ]
    }
