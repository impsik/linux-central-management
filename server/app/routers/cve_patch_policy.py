from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..deps import require_ui_user
from ..models import AppUser, AuditEvent, CronJob, CVEPatchPolicy, Host, Job, JobRun
from ..services.audit import log_event
from ..services.cve_patch_history import CVE_ID
from ..services.cve_patch_policy import (
    POLICY_ID, cancel_policy_work, cron_plan_state, lock_policy, next_policy_nightly_run, pending_policy_summary, utc,
)
from ..services.cve_schedule_cleanup import CLEANUP_ACTION
from ..services.db_utils import transaction
from ..services.jobs import CVE_AUTO_PATCH
from ..services.policy_rules import Options
from ..services.rbac import require_admin

router = APIRouter(prefix="/cve-patch-policy", tags=["cve-patch-policy"])

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class PolicyConfig(BaseModel):
    revision: int = Field(ge=1)
    mode: Literal["disabled", "dry-run", "apply"]
    timezone: str = Field(min_length=1, max_length=64)
    night_time: str = Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    options: Options = Field(default_factory=Options)
    immediate_score: int = Field(ge=1, le=10)
    apply_agent_ids: list[ShortText] = Field(default_factory=list, max_length=1000)
    excluded_agent_ids: list[ShortText] = Field(default_factory=list, max_length=1000)
    excluded_cves: list[ShortText] = Field(default_factory=list, max_length=1000)


def _require_policy_admin(user: AppUser = Depends(require_ui_user)) -> AppUser:
    return require_admin(user)


def _report(db: Session, policy: CVEPatchPolicy) -> dict:
    report = dict(policy.report or {})
    report.update(pending_policy_summary(db, policy))
    if report.get("mode") == "apply":
        # The planner stores a snapshot. Use live cron states when serving it
        # so a dispatched or expired appointment never appears as upcoming.
        findings = report.get("findings", [])
        cron_ids = {UUID(row["cron_id"]) for row in findings if row.get("cron_id")}
        if cron_ids:
            crons = {str(cron.id): cron for cron in db.scalars(select(CronJob).where(CronJob.id.in_(cron_ids)))}
            now = datetime.now(timezone.utc)
            counts = dict(report.get("counts", {}))
            updated = []
            for row in findings:
                old = row["decision"]
                cron = crons.get(row.get("cron_id"))
                if not row.get("cron_id"):
                    updated.append(row)
                    continue
                state = cron_plan_state(cron, now) if cron else {
                    "decision": "retry_held", "run_at": None, "cron_status": None,
                }
                updated.append({**row, **state})
                if old != state["decision"]:
                    counts[old] = counts.get(old, 0) - 1
                    counts[state["decision"]] = counts.get(state["decision"], 0) + 1
            report.update(findings=updated, counts={key: count for key, count in counts.items() if count > 0})
    # Preserve the last cleanup decisions across subsequent scans.
    cleanups = db.scalars(select(AuditEvent).where(AuditEvent.action == CLEANUP_ACTION)
                          .order_by(AuditEvent.created_at.desc(), AuditEvent.target_name).limit(100))
    report["recent_cleanup"] = [
        {"at": utc(event.created_at).isoformat(), "cve": event.target_name, "cron_id": event.target_id,
         "scheduled_at": event.meta["scheduled_at"], "canceled": event.meta["canceled"],
         "hosts": [entry["hostname"] or entry["agent_id"] for entry in event.meta["removed"]]}
        for event in cleanups
    ]
    runs = db.execute(select(Job, JobRun).join(JobRun, Job.id == JobRun.job_id).where(
        Job.job_type == CVE_AUTO_PATCH,
        Job.payload["policy_revision"].as_integer().is_not(None),
    ).order_by(Job.created_at.desc(), JobRun.agent_id).limit(50))
    return {**report, "recent_runs": [
        {
            "agent_id": run.agent_id,
            "cve": job.payload.get("cve"),
            "job_id": job.job_key,
            "status": run.status,
            "finished_at": utc(run.finished_at).isoformat() if run.finished_at else None,
            "result": run.result,
            "error": run.error,
        }
        for job, run in runs
    ]}


@router.get("")
def get_policy(db: Session = Depends(get_db), user: AppUser = Depends(_require_policy_admin)):
    policy = db.get(CVEPatchPolicy, POLICY_ID)
    if policy is None:
        raise HTTPException(503, "CVE patch policy has not been initialized")
    hosts = [{"agent_id": aid, "hostname": name, "ip_address": address} for aid, name, address in db.execute(
        select(Host.agent_id, Host.hostname, Host.ip_address).order_by(Host.hostname, Host.agent_id)
    )]
    scanner_enabled = settings.cve_patch_policy_scan_seconds > 0
    next_nightly = (
        utc(next_policy_nightly_run(datetime.now(timezone.utc), policy)).isoformat()
        if scanner_enabled and policy.mode != "disabled" else None
    )
    return {
        "config": PolicyConfig.model_validate(policy, from_attributes=True),
        "scanner_enabled": scanner_enabled,
        "public_feeds": settings.policy_public_feeds,
        "next_scan_at": utc(policy.next_scan_at).isoformat() if policy.next_scan_at and next_nightly else None,
        "next_nightly_run_at": next_nightly,
        "hosts": hosts,
        "report": _report(db, policy),
    }


@router.put("")
def save_policy(body: PolicyConfig, request: Request, db: Session = Depends(get_db),
                user: AppUser = Depends(_require_policy_admin)):
    try:
        ZoneInfo(body.timezone)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise HTTPException(422, "Enter a valid IANA timezone") from exc
    allowed, excluded = set(body.apply_agent_ids), set(body.excluded_agent_ids)
    exceptions = {cve.upper() for cve in body.excluded_cves}
    if any(not CVE_ID.fullmatch(cve) for cve in exceptions):
        raise HTTPException(422, "Enter valid CVE IDs for exceptions")
    if body.mode == "apply" and "apply_agent_ids" not in body.model_fields_set:
        raise HTTPException(422, "Provide the host selection explicitly")
    if body.mode == "apply" and allowed & excluded:
        raise HTTPException(422, "A host cannot be approved and excluded at the same time")
    scoped = {aid for p in body.options.profiles for aid in p.agents}
    scoped.update(e.agent for e in body.options.exceptions)
    if allowed or excluded or scoped:
        known = set(db.scalars(select(Host.agent_id).where(Host.agent_id.in_(allowed | excluded | scoped))))
        if (allowed | excluded | scoped) - known:
            raise HTTPException(422, "The policy contains unknown hosts. Refresh the host list.")
    config = body.model_dump(mode="json", exclude={"revision", "options"})
    # Clearing the final approval is an explicit pause. Dry run would scan
    # every non-excluded host and still display proposed schedules.
    if body.mode == "apply" and not allowed:
        config["mode"] = "disabled"
    config.update(apply_agent_ids=sorted(allowed), excluded_agent_ids=sorted(excluded),
                  excluded_cves=sorted(exceptions))
    now = datetime.now(timezone.utc)
    canceled = 0
    with transaction(db):
        policy = lock_policy(db)
        if policy is None:
            raise HTTPException(503, "CVE patch policy has not been initialized")
        if body.revision != policy.revision:
            raise HTTPException(409, "The policy changed. Refresh and retry.")
        if "options" in body.model_fields_set:
            options = body.options.model_dump(mode="json", exclude_defaults=True)
            existing = (policy.options or {}).get("exceptions", [])
            for item in options.get("exceptions", []):
                old = next((e for e in existing if all(e.get(k) == item[k] for k in ("agent", "cve", "until", "reason"))), None)
                if old is None and datetime.fromisoformat(item["until"]) <= now:
                    raise HTTPException(422, "New exceptions must expire in the future")
                item["actor"] = old["actor"] if old else user.username
            for profile in options.get("profiles", []):
                profile.setdefault("unknown", "review")
            config["options"] = options
        if any(getattr(policy, key) != value for key, value in config.items()) or (
            config["mode"] == "apply" and policy.owner_id != user.id
        ):
            canceled = cancel_policy_work(db, now)
            for key, value in config.items():
                setattr(policy, key, value)
            policy.owner_id = user.id
            policy.revision += 1
            policy.report = {}
            policy.next_scan_at = None
            log_event(db, action="cve_policy.update", actor=user, request=request,
                      target_type="cve_patch_policy", target_id=str(POLICY_ID), meta={**config, "canceled_cronjobs": canceled})
    return {**get_policy(db, user), "canceled_cronjobs": canceled}


@router.post("/scan", status_code=202)
def request_scan(db: Session = Depends(get_db), user: AppUser = Depends(_require_policy_admin)):
    if settings.cve_patch_policy_scan_seconds <= 0:
        raise HTTPException(409, "The CVE scanner is unavailable")
    with transaction(db):
        policy = lock_policy(db)
        if policy is None or policy.mode == "disabled":
            raise HTTPException(409, "Enable the CVE patch policy before scanning")
        policy.next_scan_at = None
    return {"status": "queued"}


@router.get("/report")
def download_report(db: Session = Depends(get_db), user: AppUser = Depends(_require_policy_admin)):
    policy = db.get(CVEPatchPolicy, POLICY_ID)
    if policy is None:
        raise HTTPException(503, "CVE patch policy has not been initialized")
    report = {"policy": PolicyConfig.model_validate(policy, from_attributes=True).model_dump(mode="json"),
              **_report(db, policy)}
    return JSONResponse(report, headers={
        "Content-Disposition": 'attachment; filename="cve-patch-report.json"',
        "Cache-Control": "no-store",
    })


@router.get("/daily.pdf")
def daily_pdf(db: Session = Depends(get_db), user: AppUser = Depends(_require_policy_admin)):
    from fastapi.responses import Response
    from ..services.policy_digest import pdf, summary
    policy = db.get(CVEPatchPolicy, POLICY_ID)
    if not policy:
        raise HTTPException(503, "CVE patch policy has not been initialized")
    return Response(pdf(summary(db, policy, datetime.now(timezone.utc))), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="guardian-daily.pdf"', "Cache-Control":"no-store"})
