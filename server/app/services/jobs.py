from __future__ import annotations

import uuid
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, or_, select, update
from sqlalchemy.orm import Session

from ..config import settings
from ..dispatcher import dispatcher
from ..models import Job, JobRun
from .db_utils import transaction
from .recovery import allowed, protected, MUTATIONS


CVE_AUTO_PATCH = "cve-auto-patch"
CVE_MAINTENANCE_REBOOT = "cve-maintenance-reboot"

CVE_APPLIED_WITH_WARNINGS = "applied_with_warnings"


def cve_patch_outcome(status: str, outcome: str | None) -> str:
    if status == "failed" and outcome == "applied":
        return CVE_APPLIED_WITH_WARNINGS
    if status == "success" and outcome:
        return outcome
    return status


def fail_queued_cve_patches(db: Session, jobs, reason: str, now: datetime, *, agent_id: str | None = None) -> None:
    stmt = update(JobRun).where(
        JobRun.job_id.in_(jobs.where(Job.job_type.in_((CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT)))), JobRun.status == "queued",
    ).values(status="failed", finished_at=now, error=reason)
    if agent_id:
        stmt = stmt.where(JobRun.agent_id == agent_id)
    db.execute(stmt.execution_options(synchronize_session=False))


@dataclass(frozen=True)
class CreatedJob:
    job: Job
    job_key: str


def create_job_with_runs(
    *,
    db: Session,
    job_type: str,
    payload: dict,
    agent_ids: list[str],
    created_by: str = "api",
    commit: bool = True,
) -> CreatedJob:
    """Create a Job + JobRun rows (queued) in one place.

    If commit=False, caller must commit/rollback.
    """

    job_key = str(uuid.uuid4())

    def _create() -> Job:
        job = Job(
            job_key=job_key,
            created_by=created_by,
            job_type=job_type,
            payload=payload,
            selector={"agent_ids": agent_ids},
        )
        db.add(job)
        db.flush()  # get job.id

        guarded = protected() if job_type in MUTATIONS else {}
        for aid in agent_ids:
            db.add(JobRun(job_id=job.id, agent_id=aid, recovery_state="pending" if aid in guarded else None, job_nonce=secrets.token_urlsafe(32), status="queued"))

        return job

    if commit:
        with transaction(db):
            job = _create()
    else:
        job = _create()

    return CreatedJob(job=job, job_key=job_key)


def ensure_job_run_nonce(run: JobRun) -> str:
    nonce = (getattr(run, "job_nonce", None) or "").strip()
    if not nonce:
        nonce = secrets.token_urlsafe(32)
        run.job_nonce = nonce
    return nonce


def build_agent_job_payload(job: Job, agent_id: str) -> dict:
    """Build the wire payload expected by the Go agent from persisted job data."""

    job_type = str(job.job_type or "").strip()
    payload = job.payload if isinstance(job.payload, dict) else {}
    out: dict = {"job_id": job.job_key, "type": job_type}

    packages = payload.get("packages") or []
    packages_by_agent = payload.get("packages_by_agent") if isinstance(payload.get("packages_by_agent"), dict) else {}
    per_agent_packages = packages_by_agent.get(agent_id) if isinstance(packages_by_agent, dict) else None
    if job_type in {"pkg-upgrade", "cve-upgrade", "pkg-install", "pkg-reinstall", "pkg-remove", "query-pkg-version"}:
        out["packages"] = per_agent_packages or packages or []

    if job_type == "query-pkg-updates":
        out["refresh"] = bool(payload.get("refresh", False))

    if job_type == "agent-update":
        out["release"] = payload.get("release")

    if job_type == "pkg-autoremove":
        out["plan_fingerprint"] = payload.get("plan_fingerprint") or ""
        out["confirm_before_unix"] = payload.get("confirm_before_unix") or 0

    if job_type == "query-pkg-info":
        out["package_name"] = payload.get("package_name") or payload.get("name") or ""

    if job_type in ("cve-watch-check", CVE_AUTO_PATCH) and payload.get("watch_id"):
        out["watch"] = payload["watch"]
        out["cve"] = payload["cve"]
    if job_type in {"cve-check", "cve-upgrade", CVE_AUTO_PATCH}:
        out["cve"] = payload.get("cve") or payload.get("package_name") or ""

    if job_type == CVE_AUTO_PATCH and payload.get("related_cves"):
        out["related_cves"] = payload["related_cves"]
    if job_type in (CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT):
        out["run_before_unix"] = payload.get("run_before_unix", 0)
    if job_type == CVE_MAINTENANCE_REBOOT:
        out["previous_boot_id"] = payload.get("previous_boot_id") or ""
        out["verify_services"] = payload.get("verify_services") or []
    if payload.get("scheduled_campaign") and job_type in ("pkg-upgrade", "pkg-install"):
        out["run_before_unix"] = payload.get("run_before_unix", 0)
    if ((job_type == "dist-upgrade" and payload.get("reboot_if_needed"))
            or (job_type == "check-reboot" and payload.get("scheduled_maintenance"))):
        out["scheduled_maintenance"] = True
        out["run_before_unix"] = payload.get("run_before_unix", 0)

    if job_type in {"service-control", "query-service-details"}:
        out["service_name"] = payload.get("service_name") or payload.get("service") or ""
        if payload.get("action") is not None:
            out["action"] = payload.get("action")

    if job_type == "query-user-details":
        out["service_name"] = payload.get("username") or payload.get("service_name") or ""

    if job_type in {"user-lock", "user-unlock"}:
        out["service_name"] = payload.get("username") or payload.get("service_name") or ""

    if job_type == "firewall-control":
        # Old agents reject trial-prefixed actions instead of silently applying
        # permanent changes without a watchdog.
        if payload.get("trial_id"):
            out["trial_id"] = payload["trial_id"]
        if payload.get("action") not in ("confirm", "rollback"):
            created = job.created_at
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            out["run_before_unix"] = int(created.timestamp()) + 120
            out["action"] = "trial-" + payload["action"]
        else:
            out["action"] = payload["action"]
        if payload.get("action") == "delete-rules":
            out["rules"] = (payload.get("rules_by_agent") or {}).get(agent_id, [])
        for key in ("port", "protocol", "source", "service"):
            if payload.get(key) is not None:
                out[key] = payload.get(key)

    if job_type == "disk-cleanup":
        out["dry_run"] = bool(payload.get("dry_run", True))
        out["cleanup_actions"] = payload.get("actions") or payload.get("cleanup_actions") or []

    if job_type == "ssh-key-deploy":
        out["service_name"] = payload.get("username") or payload.get("service_name") or ""
        out["action"] = payload.get("sudo_profile") or payload.get("action") or "B"
        out["package_name"] = payload.get("public_key") or payload.get("package_name") or ""

    return out


def recover_stale_job_runs_for_agent(db: Session, agent_id: str, *, now: datetime | None = None) -> dict:
    """Requeue or fail abandoned running jobs for one agent.

    This is deliberately scoped to the polling agent so the recovery work stays
    cheap and predictable on large fleets.
    """

    stale_after = int(getattr(settings, "job_run_stale_after_seconds", 1800) or 0)
    if stale_after <= 0:
        return {"requeued": 0, "failed": 0}

    max_retries = max(0, int(getattr(settings, "job_run_max_retries", 1) or 0))
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=stale_after)

    db.flush()

    stmt = (
        select(JobRun, Job.job_type)
        .join(Job, Job.id == JobRun.job_id)
        .where(
            JobRun.agent_id == agent_id,
            JobRun.status == "running",
            or_(JobRun.started_at < cutoff,
                (Job.job_type == "application-health") & (JobRun.started_at < now - timedelta(seconds=100))),
        )
        .order_by(JobRun.started_at.asc())
    )
    if db.get_bind().dialect.name == "postgresql":
        # Recovery and claiming share one transaction. Overlapping agent polls
        # must not both retry the same abandoned run or rotate its nonce twice.
        stmt = stmt.with_for_update(of=JobRun, skip_locked=True)
    candidates = db.execute(stmt).all()

    requeued = 0
    failed = 0
    for run, job_type in candidates:
        started_at = run.started_at
        if started_at is None:
            continue
        if started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=timezone.utc)
        if started_at >= cutoff and job_type != "application-health":
            continue

        retry_count = int(getattr(run, "retry_count", 0) or 0)
        if run.recovery_state:
            if started_at >= now - timedelta(minutes=45):
                continue
            run.status, run.finished_at, run.error = "failed", now, "Protected update timed out"
            run.recovery_state, run.recovery_at = "review", now
            failed += 1
        elif job_type == "firewall-control":
            run.status = "failed"
            run.finished_at = now
            run.error = "Firewall result unavailable. Scan again before making a new change."
            failed += 1
        elif job_type == "pkg-autoremove":
            run.status = "failed"
            run.finished_at = now
            run.error = "The cleanup result could not be confirmed. Run a new preview before trying again."
            failed += 1
        elif job_type == CVE_MAINTENANCE_REBOOT:
            run.status = "failed"
            run.finished_at = now
            run.error = "The host did not verify the maintenance reboot"
            failed += 1
        elif job_type == CVE_AUTO_PATCH:
            # Results may arrive after a long-running transaction. Never replay that run.
            if started_at >= now - timedelta(minutes=45):
                continue
            run.status = "failed"
            run.finished_at = now
            run.error = "The scheduled CVE patch result could not be confirmed"
            failed += 1
        elif retry_count < max_retries:
            run.retry_count = retry_count + 1
            # A late event from the abandoned attempt must not finish its retry.
            run.job_nonce = secrets.token_urlsafe(32)
            run.status = "queued"
            run.started_at = None
            run.error = f"requeued after stale running state older than {stale_after}s"
            requeued += 1
        else:
            run.status = "failed"
            run.finished_at = now
            run.error = f"failed after {retry_count} stale running retry attempt(s)"
            failed += 1

    return {"requeued": requeued, "failed": failed}


def job_run_observability(run: JobRun, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    retry_count = int(getattr(run, "retry_count", 0) or 0)
    stale_after = int(getattr(settings, "job_run_stale_after_seconds", 1800) or 0)
    error_text = str(getattr(run, "error", "") or "").strip().lower()
    is_cancelled = bool(run.status == "failed" and error_text.startswith("cancelled"))

    running_seconds = None
    is_stale = False
    if run.status == "running" and run.started_at is not None:
        started_at = run.started_at
        if started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=timezone.utc)
        running_seconds = max(0, int((now - started_at).total_seconds()))
        is_stale = stale_after > 0 and running_seconds >= stale_after

    return {
        "retry_count": retry_count,
        "running_seconds": running_seconds,
        "stale_after_seconds": stale_after,
        "is_stale": is_stale,
        "is_cancelled": is_cancelled,
    }


def claim_queued_job_for_agent(db: Session, agent_id: str, job_key: str | None = None) -> dict | None:
    """Atomically claim the next queued run for an agent and return agent payload.

    The database is the durable queue. The in-memory dispatcher may still wake a
    long-polling agent, but this claim path decides what actually gets executed.
    """

    now = datetime.now(timezone.utc)

    with transaction(db):
        recover_stale_job_runs_for_agent(db, agent_id, now=now)
        db.flush()
        fail_queued_cve_patches(
            db, select(Job.id).where(Job.payload["run_before_unix"].as_integer() <= int(now.timestamp())),
            "Scheduled maintenance window expired before the host picked up the job", now, agent_id=agent_id,
        )

        db.execute(update(JobRun).where(
            JobRun.agent_id == agent_id, JobRun.status == "queued",
            JobRun.job_id.in_(select(Job.id).where(
                or_(
                    Job.payload["scheduled_campaign"].as_boolean().is_(True),
                    (Job.job_type == "dist-upgrade") & Job.payload["reboot_if_needed"].as_boolean().is_(True),
                ),
                Job.payload["run_before_unix"].as_integer() <= int(now.timestamp()),
            )),
        ).values(status="failed", finished_at=now,
                 error="Scheduled maintenance window expired before installation").execution_options(synchronize_session=False))
        if settings.cve_patch_policy_scan_seconds <= 0:
            fail_queued_cve_patches(
                db, select(Job.id).where(Job.payload["policy_revision"].as_integer().is_not(None)),
                "CVE patch policy scanner disabled", now, agent_id=agent_id,
            )

        stmt = (
            select(JobRun, Job)
            .join(Job, Job.id == JobRun.job_id)
            .where(JobRun.agent_id == agent_id, JobRun.status == "queued")
            .order_by(case(((Job.job_type == "firewall-control") &
                            Job.payload["action"].as_string().in_(("confirm", "rollback")), 0),
                           else_=1), Job.created_at.asc())
            .limit(1)
        )
        if job_key:
            stmt = stmt.where(Job.job_key == job_key)

        try:
            dialect = db.get_bind().dialect.name
        except Exception:
            dialect = ""
        if dialect == "postgresql":
            # A batch shares its Job parent across agents. Lock only the run so
            # different agents can claim their own work concurrently.
            stmt = stmt.with_for_update(of=JobRun, skip_locked=True)

        row = db.execute(stmt).first()
        if not row:
            return None

        run, job = row
        if job.job_type in MUTATIONS:
            from ..models import Host
            from .update_management import blocked_job
            host = db.scalar(select(Host).where(Host.agent_id == agent_id))
            if blocked_job(host, job):
                run.status, run.finished_at = "failed", now
                run.error = "Blocked by the host update management mode"
                return None
        if (job.payload or {}).get("watch_id") and job.job_type in (CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT):
            from .cve_watch import claim_allowed
            if not claim_allowed(db, job, agent_id, now):
                run.status, run.finished_at, run.error = "failed", now, "Watch no longer authorizes this action"
                return None
        elif job.job_type == CVE_MAINTENANCE_REBOOT and "reboot_revision" in job.payload:
            from .cve_maintenance import reboot_claim_allowed
            if not reboot_claim_allowed(db, job, agent_id, now):
                run.status, run.finished_at, run.error = "failed", now, "Reboot permission or window changed"
                return None
        if not allowed(run, job, now):
            return None
        if job.job_type == CVE_MAINTENANCE_REBOOT and settings.maintenance_window_enabled:
            from .maintenance import maintenance_window_end

            end = maintenance_window_end(now)
            if end is None or end < now + timedelta(seconds=90):
                run.status, run.finished_at = "failed", now
                run.error = "No time remains in the configured maintenance window"
                return None
            if end.timestamp() < (job.payload or {}).get("run_before_unix", 0):
                job.payload = {**job.payload, "run_before_unix": int(end.timestamp())}
        run.status = "running"
        run.started_at = run.started_at or now
        run.finished_at = None
        run.error = None
        payload = build_agent_job_payload(job, agent_id)
        payload["job_nonce"] = ensure_job_run_nonce(run)
        return payload


async def push_job_to_agents(*, agent_ids: list[str], job_payload_builder) -> None:
    """Wake long-polling agents after durable DB job rows are created.

    The dispatcher is intentionally only a wake-up optimization now; queued job
    state lives in the database and is claimed by /agent/next-job.
    """
    for aid in agent_ids:
        await dispatcher.push_job(aid, job_payload_builder(aid))
