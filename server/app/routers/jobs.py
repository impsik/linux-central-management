from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import exists, false, func, select, true
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..deps import require_ui_user
from ..models import HighRiskActionRequest, Host, Job, JobRun
from ..schemas import JobCreateCVECheck, JobCreateDistUpgrade, JobCreateInventoryNow, JobCreatePkgQuery, JobCreatePkgUpgrade, JobPreflightRequest
from ..services.cve_patch_history import CVE_ID, snapshot_cve_targets
from ..services.db_utils import transaction
from ..services.audit import log_event
from ..services.high_risk_approval import is_approval_required
from ..services.jobs import (
    CVE_APPLIED_WITH_WARNINGS, CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT, build_agent_job_payload, create_job_with_runs, cve_patch_outcome,
    job_run_observability, push_job_to_agents,
)
from ..services.maintenance import assert_action_allowed_now
from ..services.rbac import is_admin, permissions_for
from ..services.hosts import is_host_online
from ..services.targets import resolve_agent_ids
from ..services.user_scopes import filter_agent_ids_for_user, is_host_visible_to_user
from ..services.package_names import sanitize_package_list

router = APIRouter(prefix="/jobs", tags=["jobs"])


def _age_seconds(dt: datetime | None, *, now: datetime) -> int | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, int((now - dt).total_seconds()))


def _tail_text(value: str | None, *, max_chars: int = 4000) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    text = str(value)
    if len(text) <= max_chars:
        return text, False
    return text[-max_chars:], True


def _job_run_stderr(job_type: str, run: JobRun) -> str | None:
    if run.status != "failed":
        return run.stderr

    if job_type == CVE_AUTO_PATCH:
        applied = run.recovery_state not in ("restored", "review") and cve_patch_outcome(run.status, (run.result or {}).get("outcome")) == CVE_APPLIED_WITH_WARNINGS
        heading = "CVE fix installed with warnings" if applied else "CVE patch failed"
        message = f"{heading}: {run.error}" if run.error else heading
        if run.stderr and run.stderr.strip():
            return f"{message}\n\nPackage manager output:\n{run.stderr}"
        return f"{message}\n"

    if run.stderr and run.stderr.strip():
        return run.stderr

    reason = run.error or (
        f"Job failed with exit code {run.exit_code}." if run.exit_code is not None else "Job failed."
    )
    if job_type in {
        "pkg-install", "pkg-remove", "pkg-reinstall", "pkg-upgrade", "cve-upgrade", "dist-upgrade",
        "pkg-autoremove", "pkg-autoremove-preview",
    } and run.stdout and run.stdout.strip():
        # Older agents captured both streams in stdout; preserve the original log.
        return f"{reason}\n\nPackage manager output recorded in stdout:\n{run.stdout}"
    return f"{reason}\n"


def _require_job_write_access(user) -> None:
    perms = permissions_for(user)
    if not perms.get("can_manage_packages"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions to run jobs")


def _may_retry_job(user, job: Job) -> bool:
    permissions = permissions_for(user)
    if job.job_type in {"pkg-autoremove", "firewall-control", CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT}:
        return False
    if job.job_type in {"agent-update", "pkg-remove"}:
        return permissions["role"] == "admin"
    return permissions["can_manage_packages"]


def _visible_agent_ids_for_user(db: Session, user, agent_ids: list[str]) -> set[str]:
    perms = permissions_for(user)
    if (perms.get("role") or "").lower() == "admin":
        return set(agent_ids)
    return set(filter_agent_ids_for_user(db, user, agent_ids))


def _visible_selector(job: Job, visible_agent_ids: set[str] | None) -> dict:
    selector = job.selector
    if visible_agent_ids is None or "agent_ids" not in selector:
        return selector
    return {**selector, "agent_ids": [aid for aid in selector["agent_ids"] if aid in visible_agent_ids]}


def _ensure_agent_visible(db: Session, user, agent_id: str) -> None:
    perms = permissions_for(user)
    if (perms.get("role") or "").lower() == "admin":
        return
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "unknown job run")


def _resolve_unscoped_agent_ids(db: Session, agent_ids: list[str] | None, labels: dict | None) -> list[str]:
    if agent_ids:
        return sorted(list(set([str(a).strip() for a in agent_ids if str(a).strip()])))
    if labels:
        hosts = db.execute(select(Host)).scalars().all()
        out: list[str] = []
        for h in hosts:
            ok = True
            for k, v in labels.items():
                if (h.labels or {}).get(k) != v:
                    ok = False
                    break
            if ok:
                out.append(h.agent_id)
        return sorted(list(set(out)))
    return []


@router.post("/preflight")
def preflight_targets(payload: JobPreflightRequest, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    base_targets = _resolve_unscoped_agent_ids(db, payload.agent_ids, payload.labels)
    scoped_targets = filter_agent_ids_for_user(db, user, base_targets)

    scoped_set = set(scoped_targets)
    excluded_by_scope = sorted([aid for aid in base_targets if aid not in scoped_set])

    hosts = db.execute(select(Host).where(Host.agent_id.in_(scoped_targets))).scalars().all() if scoped_targets else []
    host_by_agent = {h.agent_id: h for h in hosts}

    targeted_hosts: list[str] = list(scoped_targets)
    offline_or_unreachable: list[str] = []
    for aid in scoped_targets:
        h = host_by_agent.get(aid)
        if not h or not is_host_online(h):
            offline_or_unreachable.append(aid)

    return {
        "targeted_hosts": sorted(targeted_hosts),
        "excluded_by_scope": excluded_by_scope,
        "offline_or_unreachable": sorted(offline_or_unreachable),
    }


@router.get("")
def list_jobs(
    status: str | None = None,
    type: str | None = None,  # noqa: A002
    agent_id: str | None = None,
    created_by: str | None = None,
    attention: str | None = None,
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    """List jobs with basic filtering + pagination.

    This is intended for a future SPA jobs table.
    """

    if limit < 1:
        limit = 1
    if limit > 200:
        limit = 200
    if offset < 0:
        offset = 0

    status_norm = (status or "").strip().lower() or None
    if status_norm and status_norm not in ("queued", "running", "success", "failed"):
        raise HTTPException(400, "invalid status")
    attention_norm = (attention or "").strip().lower() or None
    if attention_norm and attention_norm not in ("old_queued", "stale_running", "requeueable"):
        raise HTTPException(400, "invalid attention")

    from ..services.jobs_list import build_jobs_list_query
    queued_warn_after = int(getattr(settings, "job_queued_warn_after_seconds", 1800) or 0)
    stale_after = int(getattr(settings, "job_run_stale_after_seconds", 1800) or 0)
    now = datetime.now(timezone.utc)

    if attention_norm == "old_queued":
        if status_norm and status_norm != "queued":
            status_norm = "__empty__"
        else:
            status_norm = "queued"

    visible_ids = None
    if permissions_for(user)["role"] != "admin":
        known = db.scalars(select(Host.agent_id)).all()
        visible_ids = _visible_agent_ids_for_user(db, user, known)
        if not visible_ids or (agent_id and agent_id not in visible_ids):
            return {"items": [], "total": 0, "limit": limit, "offset": offset}
    scope = JobRun.agent_id.in_(visible_ids) if visible_ids is not None else true()

    q = build_jobs_list_query(
        db=db,
        status=None if status_norm == "__empty__" else status_norm,  # type: ignore[arg-type]
        job_type=type,
        agent_id=agent_id,
        created_by=created_by,
        visible_agent_ids=visible_ids,
    )
    if status_norm == "__empty__":
        q = q.where(false())

    if attention_norm == "old_queued":
        if queued_warn_after <= 0:
            q = q.where(false())
        else:
            q = q.where(Job.created_at <= (now - timedelta(seconds=queued_warn_after)))
    elif attention_norm == "stale_running":
        if stale_after <= 0:
            q = q.where(false())
        else:
            stale_cutoff = now - timedelta(seconds=stale_after)
            q = q.where(
                exists(
                    select(1).select_from(JobRun).where(
                        JobRun.job_id == Job.id,
                        JobRun.status == "running",
                        JobRun.started_at.is_not(None),
                        JobRun.started_at <= stale_cutoff,
                        scope,
                    )
                )
            )
    elif attention_norm == "requeueable":
        q = q.where(
            exists(select(1).select_from(JobRun).where(JobRun.job_id == Job.id, JobRun.status == "failed", scope))
        )

    # total count (filters apply)
    total = db.execute(select(func.count()).select_from(q.subquery())).scalar_one()

    rows = db.execute(q.limit(limit).offset(offset)).all()
    job_ids = [job.id for job, *_ in rows]
    run_summary: dict = {}
    if job_ids:
        run_rows = db.scalars(select(JobRun).where(JobRun.job_id.in_(job_ids), scope)).all()
        for run in run_rows:
            summary = run_summary.setdefault(
                run.job_id,
                {
                    "retry_count_max": 0,
                    "stale_running": 0,
                    "cancelled": 0,
                },
            )
            obs = job_run_observability(run, now=now)
            summary["retry_count_max"] = max(summary["retry_count_max"], int(obs["retry_count"] or 0))
            if obs["is_stale"]:
                summary["stale_running"] += 1
            if obs["is_cancelled"]:
                summary["cancelled"] += 1

    items = []
    for job, computed_status, runs_total, runs_failed, runs_running, runs_success in rows:
        done = bool(runs_total) and computed_status in ("success", "failed")
        obs_summary = run_summary.get(job.id, {"retry_count_max": 0, "stale_running": 0, "cancelled": 0})
        age_seconds = _age_seconds(job.created_at, now=now)
        is_old_queued = (
            computed_status == "queued"
            and queued_warn_after > 0
            and age_seconds is not None
            and age_seconds >= queued_warn_after
        )
        items.append(
            {
                "job_id": job.job_key,
                "type": job.job_type,
                "created_by": job.created_by,
                "created_at": job.created_at,
                "selector": _visible_selector(job, visible_ids),
                "status": computed_status,
                "done": done,
                "detail_url": f"/jobs/{job.job_key}",
                "observability": {
                    "age_seconds": age_seconds,
                    "queued_warn_after_seconds": queued_warn_after,
                    "is_old_queued": is_old_queued,
                },
                "runs": {
                    "total": int(runs_total or 0),
                    "running": int(runs_running or 0),
                    "success": int(runs_success or 0),
                    "failed": int(runs_failed or 0),
                    "retry_count_max": int(obs_summary["retry_count_max"] or 0),
                    "stale_running": int(obs_summary["stale_running"] or 0),
                    "cancelled": int(obs_summary["cancelled"] or 0),
                },
            }
        )

    return {"items": items, "total": int(total or 0), "limit": limit, "offset": offset}


@router.get("/agent-health")
def agent_queue_health(limit: int = 10, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    if limit < 1:
        limit = 1
    if limit > 50:
        limit = 50

    now = datetime.now(timezone.utc)
    rows = (
        db.execute(
            select(JobRun, Job)
            .join(Job, Job.id == JobRun.job_id)
            .where(JobRun.status.in_(["queued", "running"]))
            .order_by(Job.created_at.asc())
        )
        .all()
    )
    agent_ids = sorted({run.agent_id for run, _job in rows if getattr(run, "agent_id", None)})
    visible_ids = _visible_agent_ids_for_user(db, user, agent_ids)
    host_rows = db.execute(select(Host).where(Host.agent_id.in_(list(visible_ids)))).scalars().all() if visible_ids else []
    hosts = {h.agent_id: h for h in host_rows}

    by_agent: dict[str, dict] = {}
    for run, job in rows:
        if run.agent_id not in visible_ids:
            continue
        item = by_agent.setdefault(
            run.agent_id,
            {
                "agent_id": run.agent_id,
                "hostname": getattr(hosts.get(run.agent_id), "hostname", None),
                "queued": 0,
                "running": 0,
                "stale_running": 0,
                "oldest_queued_age_seconds": None,
                "oldest_queued_job_id": None,
                "oldest_queued_type": None,
                "retry_count_max": 0,
                "types": set(),
            },
        )
        item["types"].add(job.job_type)
        obs = job_run_observability(run, now=now)
        item["retry_count_max"] = max(int(item["retry_count_max"] or 0), int(obs["retry_count"] or 0))
        if run.status == "queued":
            item["queued"] += 1
            age = _age_seconds(job.created_at, now=now)
            if age is not None and (
                item["oldest_queued_age_seconds"] is None or age > item["oldest_queued_age_seconds"]
            ):
                item["oldest_queued_age_seconds"] = age
                item["oldest_queued_job_id"] = job.job_key
                item["oldest_queued_type"] = job.job_type
        elif run.status == "running":
            item["running"] += 1
            if obs["is_stale"]:
                item["stale_running"] += 1

    items = []
    for item in by_agent.values():
        types = sorted([str(t) for t in item.pop("types") if t])
        item["types"] = types[:8]
        items.append(item)

    items.sort(
        key=lambda it: (
            int(it["stale_running"] or 0),
            int(it["queued"] or 0),
            int(it["oldest_queued_age_seconds"] or 0),
            int(it["running"] or 0),
        ),
        reverse=True,
    )
    return {"items": items[:limit], "total": len(items), "limit": limit}


@router.post("/pkg-upgrade")
async def create_pkg_upgrade(payload: JobCreatePkgUpgrade, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    _require_job_write_access(user)
    targets = resolve_agent_ids(db, payload.agent_ids, payload.labels, user=user)
    if not targets:
        raise HTTPException(400, "No targets resolved (agent_ids or labels required).")

    packages = sanitize_package_list(payload.packages or [])
    packages_by_agent = {
        str(aid): sanitize_package_list(pkgs)
        for aid, pkgs in (payload.packages_by_agent or {}).items()
        if sanitize_package_list(pkgs)
    }
    cve = (payload.cve or "").strip().upper()
    job_type = "pkg-upgrade"
    if payload.cve is not None:
        if not CVE_ID.fullmatch(cve):
            raise HTTPException(400, "invalid cve format")
        if packages or not packages_by_agent:
            raise HTTPException(400, "CVE upgrades require a per-host package plan")
        targets = [aid for aid in targets if aid in packages_by_agent]
        if not targets:
            raise HTTPException(400, "No targeted hosts have selected CVE packages")
        packages_by_agent = {aid: packages_by_agent[aid] for aid in targets}
        job_type = "cve-upgrade"

    if not packages and not packages_by_agent:
        raise HTTPException(400, "packages or packages_by_agent is required")

    preflight = preflight_targets(
        JobPreflightRequest(agent_ids=targets) if cve else JobPreflightRequest(agent_ids=payload.agent_ids, labels=payload.labels),
        db, user,
    )

    if payload.dry_run:
        log_event(
            db,
            action=f"jobs.{job_type}.dry_run",
            actor=user,
            request=request,
            target_type="job",
            target_name=job_type,
            meta={
                "mode": "DRY_RUN",
                "target_count": len(preflight.get("targeted_hosts", [])),
                "packages_count": len(packages),
            },
        )
        return {
            "dry_run": True,
            "type": job_type,
            "preflight": preflight,
            "predicted_actions": [
                {
                    "agent_id": aid,
                    "action": job_type,
                    "packages": (packages_by_agent.get(aid) or packages) or [],
                }
                for aid in preflight.get("targeted_hosts", [])
            ],
        }

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type=job_type,
            payload={
                "packages": packages,
                "packages_by_agent": packages_by_agent,
                "dry_run": False,
                **({"cve": cve, "host_snapshots": snapshot_cve_targets(db, targets)} if cve else {}),
            },
            agent_ids=targets,
            created_by=getattr(user, "username", None),
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
    )

    return {"job_id": created.job_key, "targets": targets, "preflight": preflight}


@router.post("/pkg-query")
async def create_pkg_query(payload: JobCreatePkgQuery, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    _require_job_write_access(user)
    targets = resolve_agent_ids(db, payload.agent_ids, payload.labels, user=user)
    if not targets:
        raise HTTPException(400, "No targets resolved (agent_ids or labels required).")
    if not payload.packages:
        raise HTTPException(400, "packages is required")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-pkg-version",
            payload={"packages": payload.packages},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "query-pkg-version",
            "packages": payload.packages,
        },
    )

    return {"job_id": created.job_key, "targets": targets}


@router.post("/inventory-now")
async def inventory_now(payload: JobCreateInventoryNow, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Trigger immediate inventory refresh on targeted agents.

    Also enqueues a package-updates query with refresh=true so Security/All update
    counts get repopulated reliably on fresh hosts.
    """
    _require_job_write_access(user)

    targets = resolve_agent_ids(db, payload.agent_ids, payload.labels, user=user)
    if not targets:
        raise HTTPException(400, "No targets resolved (agent_ids or labels required).")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="inventory-now",
            payload={},
            agent_ids=targets,
            commit=False,
        )
        created_updates = create_job_with_runs(
            db=db,
            job_type="query-pkg-updates",
            payload={"refresh": True},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "inventory-now"},
    )
    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created_updates.job_key, "type": "query-pkg-updates", "refresh": True},
    )

    return {"job_id": created.job_key, "updates_job_id": created_updates.job_key, "targets": targets}


@router.post("/cve-check")
async def cve_check(payload: JobCreateCVECheck, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Check the CVE against the distribution and enabled repositories of each target."""
    _require_job_write_access(user)

    cve = (payload.cve or "").strip().upper()
    if not CVE_ID.fullmatch(cve):
        raise HTTPException(400, "invalid cve format")

    targets = resolve_agent_ids(db, payload.agent_ids, payload.labels, user=user)
    if not targets:
        raise HTTPException(400, "No targets resolved (agent_ids or labels required).")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="cve-check",
            payload={"cve": cve},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "cve-check", "cve": cve},
    )

    return {"job_id": created.job_key, "targets": targets, "cve": cve}


@router.post("/dist-upgrade")
async def dist_upgrade(payload: JobCreateDistUpgrade, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Run a full package upgrade using each targeted agent's native package manager."""
    _require_job_write_access(user)

    try:
        assert_action_allowed_now("dist-upgrade")
    except PermissionError as e:
        raise HTTPException(403, str(e))

    targets = resolve_agent_ids(db, payload.agent_ids, payload.labels, user=user)
    if not targets:
        raise HTTPException(400, "No targets resolved (agent_ids or labels required).")

    preflight = preflight_targets(JobPreflightRequest(agent_ids=payload.agent_ids, labels=payload.labels), db, user)

    if payload.dry_run:
        log_event(
            db,
            action="jobs.dist-upgrade.dry_run",
            actor=user,
            request=request,
            target_type="job",
            target_name="dist-upgrade",
            meta={
                "mode": "DRY_RUN",
                "target_count": len(preflight.get("targeted_hosts", [])),
            },
        )
        return {
            "dry_run": True,
            "type": "dist-upgrade",
            "preflight": preflight,
            "predicted_actions": [
                {
                    "agent_id": aid,
                    "action": "dist-upgrade",
                }
                for aid in preflight.get("targeted_hosts", [])
            ],
        }

    if is_approval_required("dist-upgrade"):
        with transaction(db):
            req = HighRiskActionRequest(
                user_id=user.id,
                action="dist-upgrade",
                payload={"agent_ids": targets},
                status="pending",
            )
            db.add(req)
            db.flush()
            log_event(
                db,
                action="high_risk.request.created",
                actor=user,
                request=request,
                target_type="high_risk_action_request",
                target_id=str(req.id),
                target_name="dist-upgrade",
                meta={"request_id": str(req.id), "action": "dist-upgrade", "target_count": len(targets)},
            )
        return {
            "approval_required": True,
            "request_id": str(req.id),
            "action": "dist-upgrade",
            "targets": targets,
            "status": "pending",
            "preflight": preflight,
        }

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="dist-upgrade",
            payload={"dry_run": False},
            agent_ids=targets,
            created_by=getattr(user, "username", None),
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "dist-upgrade"},
    )

    return {"job_id": created.job_key, "targets": targets, "preflight": preflight}


@router.get("/{job_id}")
def job_status(job_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    runs = db.execute(select(JobRun).where(JobRun.job_id == job.id)).scalars().all()
    visible_ids = _visible_agent_ids_for_user(db, user, [r.agent_id for r in runs if getattr(r, "agent_id", None)])
    runs = [r for r in runs if r.agent_id in visible_ids]
    if not runs:
        raise HTTPException(404, "unknown job")

    hosts = {host.agent_id: host for host in db.scalars(
        select(Host).where(Host.agent_id.in_([run.agent_id for run in runs]))
    )}
    result_data = {}
    if job.job_type in ("query-users", "query-services", "query-firewall", "query-pkg-version", "cve-check", "pkg-autoremove-preview") and runs:
        run = runs[0]
        if run.status == "success" and run.stdout:
            import json

            try:
                result_data = json.loads(run.stdout)
            except Exception:
                result_data = {}

    done = bool(runs)
    for r in runs:
        if r.status not in ("success", "failed"):
            done = False
            break
    now = datetime.now(timezone.utc)
    job_age_seconds = _age_seconds(job.created_at, now=now)
    queued_warn_after = int(getattr(settings, "job_queued_warn_after_seconds", 1800) or 0)
    is_old_queued = (
        not done
        and all(r.status == "queued" for r in runs)
        and queued_warn_after > 0
        and job_age_seconds is not None
        and job_age_seconds >= queued_warn_after
    )
    stdout_full_types = ("query-users", "query-services", "query-firewall", "query-pkg-version", "cve-check")
    may_retry = _may_retry_job(user, job)

    def _run_payload(run: JobRun) -> dict:
        stdout_tail, stdout_tail_truncated = _tail_text(run.stdout)
        stderr_tail, stderr_tail_truncated = _tail_text(_job_run_stderr(job.job_type, run))
        host = hosts.get(run.agent_id)
        observation = job_run_observability(run, now=now)
        return {
            "agent_id": run.agent_id,
            "hostname": host.hostname if host else run.agent_id,
            "ip_address": host.ip_address if host else None,
            "status": run.status,
            **observation,
            "recovery_state": run.recovery_state,
            "can_retry": may_retry and not run.recovery_state and run.status == "failed" and not observation["is_cancelled"],
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "exit_code": run.exit_code,
            "error": run.error,
            "stdout": run.stdout if job.job_type in stdout_full_types else None,
            "stdout_tail": stdout_tail,
            "stdout_tail_truncated": stdout_tail_truncated,
            "stderr_tail": stderr_tail,
            "stderr_tail_truncated": stderr_tail_truncated,
        }

    payload = {key: value for key, value in job.payload.items() if key != "host_snapshots"}
    if "packages_by_agent" in payload:
        payload["packages_by_agent"] = {
            aid: packages for aid, packages in (payload.get("packages_by_agent") or {}).items() if aid in visible_ids
        }

    return {
        "job_id": job.job_key,
        "type": job.job_type,
        "payload": payload,
        "selector": _visible_selector(job, visible_ids),
        "created_at": job.created_at,
        "done": done,
        "observability": {
            "age_seconds": job_age_seconds,
            "queued_warn_after_seconds": queued_warn_after,
            "is_old_queued": is_old_queued,
        },
        "runs": [_run_payload(r) for r in runs],
        "result": result_data if result_data else None,
    }


@router.post("/{job_id}/cancel")
def cancel_queued_job(job_id: str, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    _require_job_write_access(user)
    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    if job.job_type == CVE_AUTO_PATCH and not is_admin(user):
        raise HTTPException(403, "Admin privileges required")
    runs = db.scalars(select(JobRun).where(JobRun.job_id == job.id).order_by(JobRun.id).with_for_update()).all()
    visible_ids = _visible_agent_ids_for_user(db, user, [r.agent_id for r in runs if getattr(r, "agent_id", None)])
    visible_runs = [r for r in runs if r.agent_id in visible_ids]
    if not visible_runs:
        raise HTTPException(404, "unknown job")

    now = datetime.now(timezone.utc)
    queued_runs = [r for r in visible_runs if r.status == "queued"]
    with transaction(db):
        for run in queued_runs:
            run.status = "failed"
            run.finished_at = now
            run.exit_code = run.exit_code if run.exit_code is not None else -1
            run.error = "cancelled before agent claim"
        log_event(
            db,
            action="jobs.cancel_queued",
            actor=user,
            request=request,
            target_type="job",
            target_id=job.job_key,
            target_name=job.job_type,
            meta={
                "cancelled_runs": len(queued_runs),
                "visible_runs": len(visible_runs),
            },
        )

    return {
        "job_id": job.job_key,
        "status": "cancelled" if queued_runs else "unchanged",
        "cancelled_runs": len(queued_runs),
        "visible_runs": len(visible_runs),
    }


@router.post("/{job_id}/requeue")
async def requeue_failed_job(
    job_id: str, request: Request, agent_id: str | None = None, db: Session = Depends(get_db), user=Depends(require_ui_user),
):
    _require_job_write_access(user)
    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    query = select(JobRun).where(JobRun.job_id == job.id)
    if agent_id is not None:
        query = query.where(JobRun.agent_id == agent_id)
    runs = db.scalars(query.order_by(JobRun.id).with_for_update()).all()
    visible_ids = _visible_agent_ids_for_user(db, user, [r.agent_id for r in runs if r.agent_id])
    visible_runs = [r for r in runs if r.agent_id in visible_ids]
    if not visible_runs:
        raise HTTPException(404, "unknown job")
    if not _may_retry_job(user, job):
        raise HTTPException(403, "Insufficient permissions to retry this job")
    try:
        assert_action_allowed_now(job.job_type)
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc

    requeue_runs = [r for r in visible_runs if r.status == "failed" and (
        agent_id is None or not job_run_observability(r)["is_cancelled"]
    )]
    if any(run.recovery_state for run in requeue_runs):
        raise HTTPException(409, "Create a new protected job after reviewing snapshot recovery")
    requeued_agent_ids = [r.agent_id for r in requeue_runs]
    with transaction(db):
        for run in requeue_runs:
            run.status = "queued"
            run.started_at = None
            run.finished_at = None
            run.exit_code = None
            run.stdout = None
            run.stderr = None
            run.error = "manual requeue requested"
            run.retry_count = 0
            run.job_nonce = secrets.token_urlsafe(32)
        log_event(
            db,
            action="jobs.requeue_failed",
            actor=user,
            request=request,
            target_type="job",
            target_id=job.job_key,
            target_name=job.job_type,
            meta={
                "requeued_runs": len(requeue_runs),
                "visible_runs": len(visible_runs),
            },
        )

    if requeued_agent_ids:
        await push_job_to_agents(
            agent_ids=requeued_agent_ids,
            job_payload_builder=lambda aid: build_agent_job_payload(job, aid),
        )

    return {
        "job_id": job.job_key,
        "status": "requeued" if requeue_runs else "unchanged",
        "requeued_runs": len(requeue_runs),
        "visible_runs": len(visible_runs),
    }


@router.get("/{job_id}/runs/{agent_id}/stdout.txt")
def download_job_run_stdout(job_id: str, agent_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    from fastapi.responses import PlainTextResponse

    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    run = db.execute(select(JobRun).where(JobRun.job_id == job.id, JobRun.agent_id == agent_id)).scalar_one_or_none()
    if not run:
        raise HTTPException(404, "unknown job run")
    _ensure_agent_visible(db, user, agent_id)

    return PlainTextResponse(run.stdout or "")


@router.get("/{job_id}/runs/{agent_id}/stderr.txt")
def download_job_run_stderr(job_id: str, agent_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    from fastapi.responses import PlainTextResponse

    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    run = db.execute(select(JobRun).where(JobRun.job_id == job.id, JobRun.agent_id == agent_id)).scalar_one_or_none()
    if not run:
        raise HTTPException(404, "unknown job run")
    _ensure_agent_visible(db, user, agent_id)

    return PlainTextResponse(_job_run_stderr(job.job_type, run) or "")


@router.get("/{job_id}/logs.zip")
def download_job_logs(job_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Download job run logs as a zip (stdout/stderr per host)."""

    from fastapi.responses import StreamingResponse
    import io
    import json
    import zipfile

    job = db.execute(select(Job).where(Job.job_key == job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    runs = db.execute(select(JobRun).where(JobRun.job_id == job.id)).scalars().all()
    visible_ids = _visible_agent_ids_for_user(db, user, [r.agent_id for r in runs if getattr(r, "agent_id", None)])
    runs = [r for r in runs if r.agent_id in visible_ids]
    if not runs:
        raise HTTPException(404, "unknown job")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as z:
        meta = {
            "job_id": job.job_key,
            "type": job.job_type,
            "created_by": job.created_by,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "selector": _visible_selector(job, visible_ids),
        }
        z.writestr("job.json", json.dumps(meta, indent=2, default=str))

        for r in runs:
            aid = (r.agent_id or "unknown").replace("/", "_")
            rmeta = {
                "agent_id": r.agent_id,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "exit_code": r.exit_code,
                "error": r.error,
            }
            z.writestr(f"{aid}/meta.json", json.dumps(rmeta, indent=2, default=str))
            z.writestr(f"{aid}/stdout.txt", r.stdout or "")
            z.writestr(f"{aid}/stderr.txt", _job_run_stderr(job.job_type, r) or "")

    buf.seek(0)
    headers = {"Content-Disposition": f'attachment; filename="{job_id}.logs.zip"'}
    return StreamingResponse(buf, media_type="application/zip", headers=headers)
