"""Administrative control of verified post-patch reboots."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AwareDatetime, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..deps import require_ui_user
from ..models import AppUser, CVEPatchPolicy, Host, Job, JobRun
from ..services.audit import log_event
from ..services.cve_maintenance import permitted_source, requirement_id, set_maintenance_reboot, source_query
from ..services.cve_patch_policy import lock_policy, utc
from ..services.db_utils import transaction
from ..services.hosts import is_host_online
from ..services.jobs import CVE_MAINTENANCE_REBOOT, create_job_with_runs
from ..services.policy_rules import Name, StrictModel
from ..services.rbac import require_admin
from ..services.reboot_plan import MIN_REBOOT_TIME, Plan, appointment, next_reboot_window
from ..services.maintenance import maintenance_window_end

router = APIRouter(prefix="/scheduled-reboots", tags=["scheduled-reboots"])


def admin(user: AppUser = Depends(require_ui_user)):
    return require_admin(user)


class Save(StrictModel):
    revision: int = Field(ge=0)
    config: Plan
    confirm: Literal["", "IMMEDIATE_CRITICAL_REBOOT"] = ""


class Change(StrictModel):
    revision: int = Field(ge=0)
    jobs: list[Name] = Field(min_length=1, max_length=1000)
    action: Literal["now", "at", "postpone", "reset"]
    at: AwareDatetime | None = None
    confirm: Literal["", "REBOOT_NOW"] = ""


def locked(db, revision):
    policy = lock_policy(db)
    if not policy or revision != (policy.reboot_plan or {}).get("revision", 0):
        raise HTTPException(409, "Reboot settings changed. Reload and review the plan.")
    return policy


def _slot(policy, pairs, now):
    slots = [appointment(policy, j, r, now) for j, r in pairs]
    return min(slots, key=lambda x: x.get("start", datetime.max.replace(tzinfo=timezone.utc)))


@router.get("")
def overview(db: Session = Depends(get_db), user=Depends(admin)):
    now = datetime.now(timezone.utc)
    policy = db.get(CVEPatchPolicy, 1)
    if not policy:
        raise HTTPException(503, "Patch policy not initialized")
    plan = policy.reboot_plan or {}
    config = {**Plan(zone=policy.timezone, start=policy.night_time).model_dump(),
              **{k: plan[k] for k in Plan.model_fields if k in plan}}
    hosts = {h.agent_id: {"id": h.agent_id, "name": h.hostname, "ip": h.ip_address,
                         "team": (h.labels or {}).get("team") or "", "required": h.reboot_required,
                         "online": is_host_online(h, now), "requirement": requirement_id(h),
                         "blocked": h.update_mode in ("monitor", "os")}
             for h in db.scalars(select(Host).order_by(Host.hostname))}
    grouped = {}
    for job, run in db.execute(source_query("pending", "queued")):
        if run.agent_id in hosts:
            grouped.setdefault(run.agent_id, []).append((job, run))
    items = []
    for aid, pairs in grouped.items():
        slot = _slot(policy, pairs, now)
        details = [r.result["maintenance_reboot"] for _, r in pairs]
        queued = next((d for d in details if d["status"] == "queued"), None)
        if queued:
            slot = {"reason": "Waiting for reboot confirmation", "start": queued.get("queued_at"), "missed": False}
        probes = [r for j, r in pairs if j.job_type == "check-reboot"]
        cves = {c for j, _ in pairs for c in j.payload.get("related_cves", [])}
        cves.update(j.payload.get("cve") or j.job_type for j, _ in pairs if j.job_type != "check-reboot")
        items.append({**hosts[aid], **slot, "queued": bool(queued),
                      "one_time": bool(probes), "checking": any(r.status in ("queued", "running") for r in probes),
                      "override": any(d.get("override") for d in details),
                      "jobs": sorted(j.job_key for j, _ in pairs),
                      "cves": sorted(cves),
                      "packages": sorted({pkg for _, r in pairs for pkg in r.result.get("packages", [])})})
    manual = [aid for aid, h in hosts.items() if h["required"] and aid not in grouped]
    if manual:
        for aid, cve in _evidence(db, manual):
            if cve:
                hosts[aid].setdefault("unscheduled_cves", []).append(cve)
        # A failed or expired readiness check must not silently disappear.
        attempts = select(JobRun.agent_id, Job.payload["requirement"].as_string(),
                          JobRun.result["maintenance_reboot"]).join(Job, Job.id == JobRun.job_id).where(
            JobRun.agent_id.in_(manual), Job.job_type == "check-reboot",
            Job.payload["manual_reboot_owner"].as_string().is_not(None),
            Job.created_at >= now - timedelta(days=366)).order_by(Job.created_at.desc())
        for aid, requirement, details in db.execute(attempts):
            if requirement == hosts[aid]["requirement"] and details:
                hosts[aid].setdefault("last_request_error", details.get("error"))
    recent = []
    for aid, status, finished, units, error in db.execute(select(
        JobRun.agent_id, JobRun.status, JobRun.finished_at, Job.payload["verify_services"], JobRun.error
    ).join(Job, Job.id == JobRun.job_id).where(
        Job.job_type == CVE_MAINTENANCE_REBOOT, JobRun.status.in_(("success", "failed")),
        JobRun.finished_at >= now - timedelta(days=1)
    ).order_by(JobRun.finished_at.desc()).limit(50)):
        if aid in hosts:
            recent.append({"id": aid, "name": hosts[aid]["name"], "status": status, "at": utc(finished),
                           "services": units or [], "error": error})
    guard = None
    if settings.maintenance_window_enabled:
        guard = f"{settings.maintenance_window_start_hhmm}–{settings.maintenance_window_end_hhmm} {settings.maintenance_window_timezone}"
    return {"revision": plan.get("revision", 0), "config": config, "hosts": list(hosts.values()),
            "next_window": next_reboot_window(policy, now),
            "items": items, "recent": recent, "guard": guard, "night": policy.night_time, "zone": policy.timezone}


@router.put("")
def save(body: Save, request: Request, db: Session = Depends(get_db), user=Depends(admin)):
    cfg = body.config
    if cfg.critical and body.confirm != "IMMEDIATE_CRITICAL_REBOOT":
        raise HTTPException(422, "Confirm immediate disruption on the selected hosts")
    with transaction(db):
        policy = locked(db, body.revision)
        if cfg.mode == "custom":
            known = set(db.scalars(select(Host.agent_id).where(Host.agent_id.in_(cfg.hosts))))
            if known != set(cfg.hosts):
                raise HTTPException(422, "Unknown host. Reload the server list.")
        if db.scalar(source_query("queued").limit(1)) is not None:
            raise HTTPException(409, "A reboot has already been dispatched. Wait for verification.")
        policy.reboot_plan = {**cfg.model_dump(), "revision": body.revision + 1,
                              "saved": datetime.now(timezone.utc).isoformat()}
        log_event(db, action="maintenance.reboot_plan", request=request, actor=user, target_type="policy",
                  meta=policy.reboot_plan)
    return {"saved": True}


def _evidence(db, agents):
    # A previous release canceled the reboot when its watch was removed.
    return db.execute(select(JobRun.agent_id, Job.payload["cve"].as_string()).join(
        Job, JobRun.job_id == Job.id).join(Host, Host.agent_id == JobRun.agent_id).where(
        JobRun.agent_id.in_(agents), Job.job_type == "cve-auto-patch",
        JobRun.finished_at >= Host.reboot_required_since,
        JobRun.result["outcome"].as_string() == "applied",
        JobRun.result["maintenance_reboot"]["status"].as_string() == "canceled",
    ).distinct())


class Target(StrictModel):
    id: Name
    requirement: Name
    jobs: list[Name] = Field(max_length=1000)


class RebootRequest(StrictModel):
    revision: int = Field(ge=0)
    targets: list[Target] = Field(min_length=1, max_length=250)
    action: Literal["now", "at", "window", "cancel"]
    at: AwareDatetime | None = None
    confirm: Literal["REBOOT_NOW", "SCHEDULE_REBOOT", "CANCEL_REBOOT"]


def _requested_slot(body, policy, now):
    if body.action == "cancel":
        if body.confirm != "CANCEL_REBOOT":
            raise HTTPException(422, "Confirm cancellation")
        return None
    if body.action == "now":
        if body.confirm != "REBOOT_NOW":
            raise HTTPException(422, "Confirm immediate reboot")
        at = now
    else:
        if body.confirm != "SCHEDULE_REBOOT" or not body.at or not now < utc(body.at) <= now + timedelta(days=365):
            raise HTTPException(422, "Confirm a future time within one year")
        at = utc(body.at)
    if body.action == "window":
        slot = next_reboot_window(policy, now)
        if not slot or at != slot["start"]:
            raise HTTPException(409, "The next window changed. Refresh and review the schedule.")
        return {"kind": "window", "at": at.isoformat(), "end": slot["end"].isoformat()}
    if settings.maintenance_window_enabled:
        end = maintenance_window_end(at)
        if not end or end - at < MIN_REBOOT_TIME:
            raise HTTPException(422, "Outside global maintenance hours")
    return {"kind": body.action, "at": at.isoformat()}


def _probe(db, host, user):
    # A zero cutoff requests the boot ID without restarting services. Never
    # reuse a canceled watch's authorization, or grant permission to a later boot.
    if not host.reboot_required_since:
        host.reboot_required_since = datetime.now(timezone.utc)
    aid = host.agent_id
    payload = {"manual_reboot_owner": str(user.id), "requirement": requirement_id(host),
               "scheduled_maintenance": True, "run_before_unix": 0,
               "related_cves": sorted(cve for _, cve in _evidence(db, [aid]) if cve)}
    job = create_job_with_runs(db=db, job_type="check-reboot", payload=payload,
                               agent_ids=[aid], created_by=user.username, commit=False).job
    db.flush()
    return job, db.scalar(select(JobRun).where(JobRun.job_id == job.id))


@router.post("")
def request_reboots(body: RebootRequest, request: Request, db: Session = Depends(get_db), user=Depends(admin)):
    targets = {t.id: t for t in body.targets}
    if len(targets) != len(body.targets):
        raise HTTPException(422, "Duplicate host")
    with transaction(db):
        policy = locked(db, body.revision)
        now = datetime.now(timezone.utc)
        override = _requested_slot(body, policy, now)
        current = {aid: [] for aid in targets}
        for job, run in db.execute(source_query("pending", "queued").where(
                JobRun.agent_id.in_(targets)).with_for_update(of=JobRun)):
            if run.result["maintenance_reboot"]["status"] == "queued":
                raise HTTPException(409, "A reboot has already been dispatched")
            current[run.agent_id].append((job, run))
        hosts = db.scalars(select(Host).where(Host.agent_id.in_(targets)).order_by(
            Host.agent_id).with_for_update()).all()
        if len(hosts) != len(targets):
            raise HTTPException(409, "Host list changed. Refresh and retry.")
        for host in hosts:
            aid = host.agent_id
            target, pairs = targets[aid], current[aid]
            if (requirement_id(host) != target.requirement or
                    sorted(j.job_key for j, _ in pairs) != sorted(target.jobs)):
                raise HTTPException(409, "Reboot requirements changed. Refresh and retry.")
            if body.action == "cancel":
                probes = [run for job, run in pairs if job.job_type == "check-reboot"]
                if not probes:
                    raise HTTPException(409, "No one-time request to cancel")
                for run in probes:
                    set_maintenance_reboot(run, "canceled")
            else:
                plan = policy.reboot_plan or {}
                if (body.action == "window" and plan.get("mode") == "custom" and aid not in plan["hosts"]):
                    raise HTTPException(409, "Host outside the selected window")
                if body.action == "now" and not is_host_online(host, now):
                    raise HTTPException(409, "An immediate reboot requires an online host")
                if host.update_mode in ("monitor", "os") or (not pairs and not host.reboot_required):
                    raise HTTPException(409, "Host does not need or allow a managed reboot")
                if not pairs:
                    pairs = [_probe(db, host, user)]
                for job, run in pairs:
                    if not permitted_source(db, job, aid, policy, now):
                        raise HTTPException(409, "Reboot authorization expired")
                    set_maintenance_reboot(run, "pending", override=override)
                    if appointment(policy, job, run, now).get("start") != datetime.fromisoformat(override["at"]):
                        raise HTTPException(409, "Outside the authorized reboot window")
            log_event(db, action="maintenance.reboot_" + body.action, request=request, actor=user,
                      target_type="host", target_id=aid,
                      meta={"jobs": [j.job_key for j, _ in pairs], "override": override})
    return {"saved": True}


@router.post("/{agent_id}")
def change(agent_id: str, body: Change, request: Request, db: Session = Depends(get_db), user=Depends(admin)):
    with transaction(db):
        policy = locked(db, body.revision)
        pairs = db.execute(source_query("pending").where(JobRun.agent_id == agent_id).with_for_update(of=JobRun)).all()
        if (not pairs or any(j.job_type == "check-reboot" for j, _ in pairs)
                or sorted(j.job_key for j, _ in pairs) != sorted(body.jobs)):
            raise HTTPException(409, "Pending jobs changed. Refresh and retry.")
        now = datetime.now(timezone.utc)
        if not all(permitted_source(db, j, agent_id, policy, now) for j, _ in pairs):
            raise HTTPException(409, "The original patch permission has expired")
        override = None
        if body.action == "now":
            if body.confirm != "REBOOT_NOW":
                raise HTTPException(422, "Confirm immediate reboot")
            at = now
        elif body.action == "at":
            if not body.at or not now < utc(body.at) <= now + timedelta(days=365):
                raise HTTPException(422, "Choose a future time within one year")
            at = utc(body.at)
        elif body.action == "postpone":
            current = _slot(policy, pairs, now)
            if not current.get("end"):
                raise HTTPException(409, "No upcoming window to postpone")
            at = current["end"]
        if body.action != "reset":
            if body.action != "postpone" and settings.maintenance_window_enabled:
                end = maintenance_window_end(at)
                if not end or end - at < MIN_REBOOT_TIME:
                    raise HTTPException(422, "Outside global maintenance hours")
            override = {"kind": body.action, "at": at.isoformat()}
        for job, run in pairs:
            set_maintenance_reboot(run, "pending", override=override)
            if override and not appointment(policy, job, run, now).get("start"):
                raise HTTPException(409, "No eligible window. Check host selection and maintenance limits.")
        log_event(db, action="maintenance.reboot_" + body.action, request=request, actor=user,
                  target_type="host", target_id=agent_id, meta={"jobs": body.jobs, "override": override})
    return {"saved": True}
