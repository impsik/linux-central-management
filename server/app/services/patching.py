from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal
from ..models import (
    AuditLog,
    Host,
    HostPackageUpdate,
    Job,
    JobRun,
    PatchCampaign,
    PatchCampaignHost,
)
from ..services.jobs import CVE_MAINTENANCE_REBOOT, build_agent_job_payload, create_job_with_runs, push_job_to_agents
from ..services.maintenance import maintenance_window_end
from ..services.package_manager import package_manager_for_os
from ..services.targets import resolve_agent_ids


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _new_key(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


def _stable_agent_sort_key(agent_id: str) -> tuple[str, str]:
    aid = str(agent_id or "").strip()
    digest = hashlib.sha256(aid.encode("utf-8")).hexdigest()
    return digest, aid


def _as_positive_int(value: Any, field_name: str) -> int:
    try:
        parsed = int(value)
    except Exception as exc:
        raise ValueError(f"{field_name} must be a positive integer") from exc
    if parsed < 1:
        raise ValueError(f"{field_name} must be a positive integer")
    return parsed


def build_security_wave_plan(
    *,
    db: Session,
    labels: dict | None,
    agent_ids: list[str] | None,
    wave_plan: dict | None,
    user: Any | None = None,
) -> dict[str, Any]:
    """Build a deterministic canary/batch wave plan for security campaigns."""

    resolved_targets = resolve_agent_ids(db, agent_ids, labels, user=user)
    unique_targets = sorted({str(t).strip() for t in (resolved_targets or []) if str(t).strip()}, key=_stable_agent_sort_key)
    if not unique_targets:
        raise ValueError("No targets resolved within your scope")

    cfg = wave_plan if isinstance(wave_plan, dict) else {}
    canary_size = _as_positive_int(cfg.get("canary_size", 1), "wave_plan.canary_size")
    batch_size = _as_positive_int(cfg.get("batch_size", 25), "wave_plan.batch_size")

    if canary_size > len(unique_targets):
        canary_size = len(unique_targets)

    canary_agents = unique_targets[:canary_size]
    remaining = unique_targets[canary_size:]

    waves: list[dict[str, Any]] = []
    waves.append({"index": 0, "name": "canary", "agent_ids": list(canary_agents), "size": len(canary_agents)})

    for idx, start in enumerate(range(0, len(remaining), batch_size), start=1):
        batch_agents = remaining[start : start + batch_size]
        waves.append({"index": idx, "name": f"batch-{idx}", "agent_ids": list(batch_agents), "size": len(batch_agents)})

    rings = [{"name": wave["name"], "agent_ids": list(wave.get("agent_ids") or [])} for wave in waves if (wave.get("agent_ids") or [])]

    return {
        "model": "canary-batch-v1",
        "selector": {"labels": labels or None, "agent_ids": agent_ids or None},
        "resolved_agent_ids": unique_targets,
        "total_hosts": len(unique_targets),
        "config": {"canary_size": canary_size, "batch_size": batch_size},
        "waves": waves,
        "rings": rings,
    }


def _audit(db: Session, *, actor: str | None, action: str, entity_type: str, entity_key: str | None, detail: dict) -> None:
    db.add(
        AuditLog(
            actor=actor,
            action=action,
            entity_type=entity_type,
            entity_key=entity_key,
            detail=detail or {},
        )
    )


def get_rollout_meta(c: PatchCampaign) -> dict[str, Any]:
    raw = c.rollout_meta if isinstance(c.rollout_meta, dict) else {}
    meta = dict(raw)
    max_ring = max(0, len(c.rings or []) - 1)
    approved = int(meta.get("approved_through_ring") or 0)
    if approved < 0:
        approved = 0
    if approved > max_ring:
        approved = max_ring
    meta.setdefault("progressive", False)
    meta.setdefault("paused", False)
    meta.setdefault("pause_reason", None)
    meta.setdefault("paused_at", None)
    meta.setdefault("paused_by", None)
    meta.setdefault("manual_resume_required", False)
    meta.setdefault("auto_pause_enabled", False)
    meta.setdefault("failure_threshold_percent", 0)
    meta["approved_through_ring"] = approved
    return meta


def set_rollout_meta(c: PatchCampaign, meta: dict[str, Any]) -> None:
    c.rollout_meta = cast(dict[str, Any], meta)


def get_rollout_summary(db: Session, c: PatchCampaign) -> dict[str, Any]:
    hosts = (
        db.execute(
            select(PatchCampaignHost)
            .where(PatchCampaignHost.campaign_id == c.id)
            .order_by(PatchCampaignHost.ring.asc(), PatchCampaignHost.agent_id.asc())
        )
        .scalars()
        .all()
    )
    by_ring: dict[int, dict[str, Any]] = {}
    for h in hosts:
        ring_idx = int(h.ring or 0)
        item = by_ring.setdefault(
            ring_idx,
            {
                "ring": ring_idx,
                "name": f"ring-{ring_idx}",
                "queued": 0,
                "running": 0,
                "success": 0,
                "failed": 0,
                "skipped": 0,
                "total": 0,
            },
        )
        item["total"] += 1
        st = str(h.status or "queued")
        if st in ("queued", "running", "success", "failed", "skipped"):
            item[st] += 1

    rings_cfg = c.rings or []
    for idx, cfg in enumerate(rings_cfg):
        if idx in by_ring:
            by_ring[idx]["name"] = str((cfg or {}).get("name") or by_ring[idx]["name"])
        else:
            by_ring[idx] = {
                "ring": idx,
                "name": str((cfg or {}).get("name") or f"ring-{idx}"),
                "queued": 0,
                "running": 0,
                "success": 0,
                "failed": 0,
                "skipped": 0,
                "total": 0,
            }

    rings = [by_ring[k] for k in sorted(by_ring.keys())]
    for ring in rings:
        attempted = int(ring["success"] + ring["failed"])
        ring["failure_rate_percent"] = round((ring["failed"] / attempted) * 100, 2) if attempted else 0.0

    meta = get_rollout_meta(c)
    return {
        "campaign_id": c.campaign_key,
        "status": c.status,
        "rollout": {
            "progressive": bool(meta.get("progressive")),
            "paused": bool(meta.get("paused")),
            "pause_reason": meta.get("pause_reason"),
            "paused_at": meta.get("paused_at"),
            "paused_by": meta.get("paused_by"),
            "manual_resume_required": bool(meta.get("manual_resume_required")),
            "auto_pause_enabled": bool(meta.get("auto_pause_enabled")),
            "failure_threshold_percent": float(meta.get("failure_threshold_percent") or 0),
            "approved_through_ring": int(meta.get("approved_through_ring") or 0),
        },
        "rings": rings,
    }


def create_patch_campaign(
    *,
    db: Session,
    created_by: str | None,
    kind: str,
    labels: dict | None,
    agent_ids: list[str] | None,
    rings: list[dict] | None,
    window_start: datetime,
    window_end: datetime,
    concurrency: int,
    reboot_if_needed: bool,
    include_kernel: bool = False,
    rollout_controls: dict[str, Any] | None = None,
) -> PatchCampaign:
    # Resolve targets
    targets = resolve_agent_ids(db, agent_ids, labels)
    if rings:
        # If rings are provided, only include those agents.
        ring_agent_ids: list[str] = []
        for r in rings:
            if isinstance(r, dict):
                ring_agent_ids.extend([str(x) for x in (r.get("agent_ids") or [])])
        targets = [t for t in targets if t in set(ring_agent_ids)]

    if not targets:
        raise ValueError("No targets resolved")

    # Normalize rings: if none provided, create a single ring
    norm_rings: list[dict[str, Any]] = []
    if rings:
        for idx, r in enumerate(rings):
            if not isinstance(r, dict):
                continue
            aids = [str(x) for x in (r.get("agent_ids") or []) if str(x).strip()]
            if not aids:
                continue
            norm_rings.append({"name": str(r.get("name") or f"ring-{idx}"), "agent_ids": aids})
    else:
        norm_rings = [{"name": "all", "agent_ids": list(targets)}]

    rcfg = rollout_controls if isinstance(rollout_controls, dict) else {}
    progressive = bool(rcfg.get("progressive") or False)
    auto_pause_enabled = bool(rcfg.get("auto_pause_enabled") or False)
    failure_threshold = float(rcfg.get("failure_threshold_percent") or 0)
    if failure_threshold < 0:
        failure_threshold = 0
    if failure_threshold > 100:
        failure_threshold = 100

    campaign_key = _new_key("pc")
    c = PatchCampaign(
        campaign_key=campaign_key,
        created_by=created_by,
        kind=kind,
        selector={"labels": labels or None, "agent_ids": agent_ids or None},
        rings=norm_rings,
        window_start=window_start,
        window_end=window_end,
        concurrency=concurrency,
        reboot_if_needed=reboot_if_needed,
        include_kernel=bool(include_kernel),
        rollout_meta={
            "progressive": progressive,
            "auto_pause_enabled": auto_pause_enabled,
            "failure_threshold_percent": failure_threshold,
            "approved_through_ring": 0 if progressive else max(0, len(norm_rings) - 1),
            "paused": False,
            "pause_reason": None,
            "paused_at": None,
            "paused_by": None,
            "manual_resume_required": False,
        },
        status="scheduled",
    )
    db.add(c)
    db.flush()

    agent_to_ring: dict[str, int] = {}
    for ring_idx, r in enumerate(norm_rings):
        for aid in r.get("agent_ids") or []:
            agent_to_ring[str(aid)] = ring_idx

    for aid in targets:
        db.add(PatchCampaignHost(campaign_id=c.id, agent_id=aid, ring=int(agent_to_ring.get(aid, 0))))

    _audit(
        db,
        actor=created_by,
        action="patch_campaign.create",
        entity_type="patch_campaign",
        entity_key=campaign_key,
        detail={
            "kind": kind,
            "targets": list(targets),
            "rings": norm_rings,
            "window_start": window_start.isoformat(),
            "window_end": window_end.isoformat(),
            "concurrency": concurrency,
            "reboot_if_needed": reboot_if_needed,
            "rollout_controls": c.rollout_meta,
            "note": "Security classification not implemented yet; campaign applies all upgradable packages.",
        },
    )

    return c


async def campaign_loop(stop_event: asyncio.Event, *, tick_s: float = 2.0) -> None:
    """Background loop that dispatches patch campaigns within their maintenance windows."""

    while not stop_event.is_set():
        try:
            await _run_campaign_tick()
        except Exception:
            # best-effort background loop; never crash the app
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=tick_s)
        except asyncio.TimeoutError:
            continue


async def _run_campaign_tick() -> None:
    db = SessionLocal()
    try:
        now = _now()

        # Active campaigns = scheduled/running within their window
        campaigns = (
            db.execute(
                select(PatchCampaign)
                .where(
                    PatchCampaign.status.in_(["scheduled", "running"]),
                    PatchCampaign.window_start <= now,
                    or_(PatchCampaign.window_end >= now, PatchCampaign.created_by == "cron"),
                )
                .order_by(PatchCampaign.created_at.asc())
                .limit(20)
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )

        for c in campaigns:
            await _advance_campaign(db, c)

        db.commit()
    finally:
        db.close()


def _campaign_end(c: PatchCampaign) -> datetime:
    return c.window_end.replace(tzinfo=timezone.utc) if c.window_end.tzinfo is None else c.window_end


async def _advance_campaign(db: Session, c: PatchCampaign) -> None:
    now = _now()

    if c.status == "scheduled":
        c.status = "running"
        c.started_at = c.started_at or now

    # Reconcile running hosts by reading their job statuses first.
    running_hosts = (
        db.execute(
            select(PatchCampaignHost)
            .where(PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status == "running")
            .order_by(PatchCampaignHost.ring.asc(), PatchCampaignHost.agent_id.asc())
        )
        .scalars()
        .all()
    )
    for h in running_hosts:
        await _reconcile_host(db, c, h)

    meta = get_rollout_meta(c)

    # Auto-pause on failure threshold breach for approved rings.
    if bool(meta.get("auto_pause_enabled")) and not bool(meta.get("paused")):
        approved_through_ring = int(meta.get("approved_through_ring") or 0)
        attempted = int(
            db.execute(
                select(func.count())
                .select_from(PatchCampaignHost)
                .where(
                    PatchCampaignHost.campaign_id == c.id,
                    PatchCampaignHost.ring <= approved_through_ring,
                    PatchCampaignHost.status.in_(["success", "failed"]),
                )
            ).scalar_one()
            or 0
        )
        failed = int(
            db.execute(
                select(func.count())
                .select_from(PatchCampaignHost)
                .where(
                    PatchCampaignHost.campaign_id == c.id,
                    PatchCampaignHost.ring <= approved_through_ring,
                    PatchCampaignHost.status == "failed",
                )
            ).scalar_one()
            or 0
        )
        threshold = float(meta.get("failure_threshold_percent") or 0)
        failure_rate = (failed / attempted) * 100 if attempted else 0.0
        if attempted > 0 and threshold > 0 and failure_rate >= threshold:
            meta["paused"] = True
            meta["manual_resume_required"] = True
            meta["pause_reason"] = (
                f"Auto-paused: failure threshold breached ({failure_rate:.2f}% >= {threshold:.2f}%)"
            )
            meta["paused_at"] = now.isoformat()
            meta["paused_by"] = "system"
            set_rollout_meta(c, meta)
            _audit(
                db,
                actor="system",
                action="patch_campaign.auto_paused",
                entity_type="patch_campaign",
                entity_key=c.campaign_key,
                detail={
                    "approved_through_ring": approved_through_ring,
                    "failure_rate_percent": round(failure_rate, 2),
                    "failure_threshold_percent": threshold,
                },
            )

    # Compute how many hosts are currently running (after reconciliation)
    running = int(
        db.execute(
            select(func.count())
            .select_from(PatchCampaignHost)
            .where(PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status == "running")
        ).scalar_one()
        or 0
    )

    # Scheduled campaigns reconcile existing work after the window, but never start another upgrade.
    window_ended = c.created_by == "cron" and now >= _campaign_end(c)
    if window_ended:
        for host in db.scalars(select(PatchCampaignHost).where(
            PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status == "queued",
        )):
            host.status, host.finished_at = "failed", now
            host.error = "The maintenance window ended before the package job started"
    free = max(0, int(c.concurrency or 1) - running)
    if free > 0 and not bool(meta.get("paused")) and not window_ended:
        q = select(PatchCampaignHost).where(PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status == "queued")
        if bool(meta.get("progressive")):
            q = q.where(PatchCampaignHost.ring <= int(meta.get("approved_through_ring") or 0))

        queued_hosts = (
            db.execute(q.order_by(PatchCampaignHost.ring.asc(), PatchCampaignHost.agent_id.asc()).limit(free))
            .scalars()
            .all()
        )
        for h in queued_hosts:
            await _dispatch_host_upgrade(db, c, h)

    # Finish campaign if everything is done
    remaining = int(
        db.execute(
            select(func.count())
            .select_from(PatchCampaignHost)
            .where(PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status.in_(["queued", "running"]))
        ).scalar_one()
        or 0
    )
    if remaining == 0:
        failed = int(
            db.execute(
                select(func.count())
                .select_from(PatchCampaignHost)
                .where(PatchCampaignHost.campaign_id == c.id, PatchCampaignHost.status == "failed")
            ).scalar_one()
            or 0
        )
        c.status = "failed" if failed > 0 else "success"
        c.finished_at = c.finished_at or now


async def _dispatch_host_upgrade(db: Session, c: PatchCampaign, h: PatchCampaignHost) -> None:
    now = _now()

    # Resolve host row
    host = db.execute(select(Host).where(Host.agent_id == h.agent_id)).scalar_one_or_none()
    if not host:
        h.status = "failed"
        h.error = "unknown agent_id"
        h.finished_at = now
        return

    # Compute packages to upgrade from cached upgradable snapshot
    q = select(HostPackageUpdate.name, HostPackageUpdate.candidate_version).where(
        HostPackageUpdate.host_id == host.id,
        HostPackageUpdate.update_available == True,  # noqa: E712
    )

    # If this is a security-updates campaign, filter to security-marked updates only.
    if (c.kind or "") == "security-updates":
        q = q.where(HostPackageUpdate.is_security == True)  # noqa: E712

    rows = db.execute(q.order_by(HostPackageUpdate.name.asc())).all()

    manager = package_manager_for_os(host.os_id)
    include_kernel = bool(c.include_kernel)
    packages: list[str] = []
    for name, cand_ver in rows:
        n = str(name or "").strip()
        v = str(cand_ver or "").strip()
        if not n:
            continue
        if manager == "rpm":
            base = n.split(".", 1)[0]
            kernel = base == "kernel" or base.startswith("kernel-")
        else:
            kernel = (
                n in {"linux-generic", "linux-virtual"}
                or n.startswith(("linux-headers-", "linux-image-", "linux-modules-"))
                or (n.startswith("linux-") and n.endswith("-generic"))
            )
        if c.kind == "security-updates" and not include_kernel and kernel:
            continue
        if manager == "dpkg" and include_kernel and n.startswith("linux-") and v:
            n = f"{n}={v}"
        packages.append(n)

    if not packages:
        h.status = "skipped"
        h.finished_at = now
        return

    job_type = "pkg-upgrade"
    if manager == "dpkg" and include_kernel:
        # APT can install new kernel dependencies when upgrading meta-packages.
        job_type = "pkg-install"

    job = create_job_with_runs(
        db=db,
        job_type=job_type,
        payload={"packages": packages, "campaign_id": c.campaign_key,
                 **({"scheduled_campaign": True, "run_before_unix": int(_campaign_end(c).timestamp())}
                    if c.created_by == "cron" else {})},
        agent_ids=[h.agent_id],
        commit=False,
        created_by=c.created_by,
    )
    h.job_key_upgrade = job.job_key
    h.status = "running"
    h.started_at = h.started_at or now

    _audit(
        db,
        actor=c.created_by,
        action="patch_campaign.dispatch_upgrade",
        entity_type="patch_campaign",
        entity_key=c.campaign_key,
        detail={"agent_id": h.agent_id, "packages": packages, "job_id": job.job_key},
    )

    # Push to agent immediately
    # NOTE: this is synchronous here; safe because it only enqueues in memory.
    await push_job_to_agents(
        agent_ids=[h.agent_id],
        job_payload_builder=lambda aid: build_agent_job_payload(job.job, aid),
    )


async def _reconcile_host(db: Session, c: PatchCampaign, h: PatchCampaignHost) -> None:
    now = _now()

    if not h.job_key_upgrade:
        # Nothing to do
        h.status = "failed"
        h.error = "missing upgrade job key"
        h.finished_at = now
        return

    job = db.execute(select(Job).where(Job.job_key == h.job_key_upgrade)).scalar_one_or_none()
    if not job:
        return

    run = db.execute(
        select(JobRun).where(and_(JobRun.job_id == job.id, JobRun.agent_id == h.agent_id))
    ).scalar_one_or_none()
    if not run:
        return

    if c.created_by == "cron" and run.status == "queued" and now >= _campaign_end(c):
        db.execute(update(JobRun).where(JobRun.id == run.id, JobRun.status == "queued")
                   .values(status="failed", finished_at=now, error="The maintenance window ended before installation"))
        db.refresh(run)
    if run.status in ("queued", "running"):
        return

    if run.status == "failed":
        h.status = "failed"
        h.error = run.error or "upgrade failed"
        h.finished_at = now
        _audit(
            db,
            actor=c.created_by,
            action="patch_campaign.host_failed",
            entity_type="patch_campaign",
            entity_key=c.campaign_key,
            detail={"agent_id": h.agent_id, "job_id": h.job_key_upgrade, "error": h.error},
        )
        return

    # Upgrade success
    if not c.reboot_if_needed:
        h.status = "success"
        h.finished_at = now
        return

    # Trigger reboot check job if not done
    if not h.job_key_reboot_check:
        check_job = create_job_with_runs(
            db=db,
            job_type="check-reboot",
            payload={"campaign_id": c.campaign_key, "scheduled_maintenance": c.created_by == "cron",
                     "run_before_unix": int(_campaign_end(c).timestamp())},
            agent_ids=[h.agent_id],
            commit=False,
            created_by=c.created_by,
        )
        h.job_key_reboot_check = check_job.job_key

        await push_job_to_agents(
            agent_ids=[h.agent_id],
            job_payload_builder=lambda aid: build_agent_job_payload(check_job.job, aid),
        )
        return

    # Read reboot check result
    check = db.execute(select(Job).where(Job.job_key == h.job_key_reboot_check)).scalar_one_or_none()
    if not check:
        return
    check_run = db.execute(
        select(JobRun).where(and_(JobRun.job_id == check.id, JobRun.agent_id == h.agent_id))
    ).scalar_one_or_none()
    if not check_run or check_run.status in ("queued", "running"):
        return

    reboot_required = None
    data = {}
    if check_run.status == "success" and (check_run.stdout or "").strip():
        with suppress(Exception):
            data = json.loads(check_run.stdout or "{}")
            reboot_required = data.get("reboot_required")

    h.reboot_required = reboot_required
    if reboot_required is None:
        h.status = "failed"
        h.error = check_run.error or "Update finished, but the restart requirement could not be verified"
        h.finished_at = now
        return

    if not reboot_required:
        h.status = "failed" if data.get("service_check_error") else "success"
        h.error = data.get("service_check_error")
        h.finished_at = now
        return

    if not h.job_key_reboot:
        reboot_type = "reboot"
        payload = {"campaign_id": c.campaign_key}
        if c.created_by == "cron":
            end = _campaign_end(c)
            if settings.maintenance_window_enabled:
                configured_end = maintenance_window_end(now)
                if configured_end is None and now < end:
                    return
                if configured_end:
                    end = min(end, configured_end)
            if end < now + timedelta(seconds=90):
                h.status, h.finished_at = "failed", now
                h.error = "No time remains in the approved maintenance window for reboot"
                return
            boot_id = data.get("boot_id")
            if not isinstance(boot_id, str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot_id):
                h.status, h.finished_at = "failed", now
                h.error = "The agent must be updated before it can verify a scheduled reboot"
                return
            reboot_type = CVE_MAINTENANCE_REBOOT
            services = data.get("verify_services", [])
            if (not isinstance(services, list) or len(services) > 100
                    or any(not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*\.service", service)
                           for service in services)):
                h.status, h.finished_at = "failed", now
                h.error = "Agent returned invalid services to verify after the reboot"
                return
            payload.update(previous_boot_id=boot_id, verify_services=services,
                           run_before_unix=int(end.timestamp()))
        reboot_job = create_job_with_runs(
            db=db,
            job_type=reboot_type,
            payload=payload,
            agent_ids=[h.agent_id],
            commit=False,
            created_by=c.created_by,
        )
        h.job_key_reboot = reboot_job.job_key

        await push_job_to_agents(
            agent_ids=[h.agent_id],
            job_payload_builder=lambda aid: build_agent_job_payload(reboot_job.job, aid),
        )
        return

    reboot = db.execute(select(Job).where(Job.job_key == h.job_key_reboot)).scalar_one_or_none()
    if not reboot:
        return
    reboot_run = db.execute(
        select(JobRun).where(and_(JobRun.job_id == reboot.id, JobRun.agent_id == h.agent_id))
    ).scalar_one_or_none()
    if not reboot_run or reboot_run.status in ("queued", "running"):
        return

    if reboot_run.status == "failed":
        h.status = "failed"
        h.error = reboot_run.error or "reboot failed"
        h.finished_at = now
        return

    # Reboot command was accepted.
    h.status = "success"
    h.finished_at = now
