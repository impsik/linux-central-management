"""Serialize protected transactions. A separate worker owns the hypervisor credentials."""
from datetime import datetime, timezone, timedelta
import hashlib
import hmac
import json
from pathlib import Path
import re

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Host, Job, JobRun
from .backup_verification import recovery_status

MUTATIONS = ("pkg-upgrade", "pkg-install", "pkg-reinstall", "pkg-remove", "cve-upgrade",
             "dist-upgrade", "cve-auto-patch", "cve-maintenance-reboot", "pkg-autoremove")
ACTIVE = ("preparing", "ready", "checking", "restoring", "review")
CONFIG = Path("/run/guardian-recovery/hosts.json")


def protected():
    try:
        hosts = json.loads(CONFIG.read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(hosts, dict) or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
                                              for v in hosts.values()):
        raise ValueError("Invalid snapshot worker configuration")
    return hosts


def authorize(agent_id, token):
    expected = protected().get(agent_id)
    if not expected or not token or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), expected):
        raise HTTPException(403, "Invalid recovery worker")


def allowed(run, job, now):
    if job.job_type not in MUTATIONS:
        return True
    if not run.recovery_state and run.agent_id not in protected():
        return True
    if run.recovery_state != "ready":
        return False
    at = run.recovery_at
    if at and at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return bool(at and at <= now <= at + timedelta(minutes=5) and run.agent_id in protected())


def transition(run, state, now):
    old = run.recovery_state
    if old == state:
        return
    if state == "ready" and old == "preparing" and run.status == "queued":
        pass
    elif state == "blocked" and old in ("preparing", "ready") and run.status != "running":
        if run.status == "queued":
            run.status, run.finished_at, run.error = "failed", now, "Snapshot or application pre-flight failed"
    elif state == "committed" and old == "checking" and run.status == "running":
        run.status, run.finished_at = "success", now
    elif state == "restoring" and getattr(run, "started_at", None) and (
        (old == "ready" and run.status == "failed") or (old == "checking" and run.status == "running")
    ):
        pass
    elif state == "restored" and old == "restoring":
        run.status, run.error = "failed", "Upgrade rolled back after installation or application check failure"
        run.finished_at = now
        if run.result:
            run.result = {**run.result, "health_ok": False, "maintenance_reboot": {"status": "rolled_back"}}
    elif state == "review" and old in ACTIVE:
        run.status, run.finished_at, run.error = "failed", now, "Snapshot requires operator review"
    else:
        raise HTTPException(409, "Incompatible snapshot transition")
    if state in ("restored", "review") and run.result and run.result.get("outcome") == "applied":
        run.result = {**run.result, "original_outcome": "applied",
                      "outcome": "rolled_back" if state == "restored" else "unconfirmed"}
    run.recovery_state, run.recovery_at = state, now


def worker_step(db: Session, agent_id, run_id, state):
    now = datetime.now(timezone.utc)
    host = db.scalar(select(Host).where(Host.agent_id == agent_id).with_for_update())
    if not host:
        raise HTTPException(404, "Unknown host")
    query = select(JobRun).where(JobRun.agent_id == agent_id).with_for_update()
    if run_id:
        run = db.scalar(query.where(JobRun.id == run_id))
        if not run:
            raise HTTPException(404, "Unknown recovery")
        if state and state != run.recovery_state:
            transition(run, state, now)
            if state == "restored":
                from .jobs import create_job_with_runs
                create_job_with_runs(db=db, job_type="inventory-now", agent_ids=[agent_id],
                                     payload={"reason": "rollback"}, commit=False)
    else:
        run = db.scalar(query.where(JobRun.recovery_state.in_(ACTIVE)))
        if not run:
            run = db.scalar(query.join(Job).where(Job.job_type.in_(MUTATIONS), JobRun.status == "queued")
                            .order_by(Job.created_at).limit(1).with_for_update(of=JobRun))
            if not run:
                return {}
            run.recovery_state, run.recovery_at = "preparing", now
            if recovery_status(now)["status"] != "verified":
                transition(run, "blocked", now)
    response = {"last_seen": host.last_seen, "run": run.id.hex, "phase": run.recovery_state, "status": run.status,
                "started": bool(run.started_at), "at": run.recovery_at}
    db.commit()
    return response
