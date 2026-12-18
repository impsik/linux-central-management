from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from ..services.cve_visibility import LABELS, current_update, watch_findings
from ..db import get_db
from ..deps import require_admin_user, require_ui_user
from ..config import settings
from ..models import Host, HostMetricsSnapshot, HostPackage, HostPackageUpdate, HostLoadMetric
from ..models import HostCVEStatus, HostUser, PatchCampaign, PatchCampaignHost, Job, JobRun, CVEPackage, CronJob, AppUser
from ..services.distro_release import release_key_for_host
from ..services.cve_patch_policy import rpm_package_advisories, upcoming_package_patches, utc
from ..services.cve_reporting import collect_high_severity_findings
from ..services.package_manager import package_manager_for_os, package_version_is_vulnerable
from ..services.db_utils import transaction
from ..services.jobs import (
    CVE_APPLIED_WITH_WARNINGS, CVE_AUTO_PATCH, build_agent_job_payload, create_job_with_runs, cve_patch_outcome,
    push_job_to_agents,
)
from ..services.hosts import is_host_online, repository_health, join_pending_package_updates, reboot_state, record_package_update_check, seconds_since_seen
from ..services.firewall_edit import describe_rules
from ..services.job_wait import wait_for_job_run
from ..services.maintenance import assert_action_allowed_now
from ..services.audit import log_event
from ..services.agent_auth import hash_agent_token
from ..services.rbac import is_admin, permissions_for
from ..services.user_scopes import is_host_visible_to_user
from ..services.package_names import sanitize_package_list
from ..schemas import DiskCleanupRequest, FirewallRuleRequest, HostMetadataUpdate, RebootCheck

router = APIRouter(prefix="/hosts", tags=["hosts"])


def _normalize_firewall_rule(payload: FirewallRuleRequest) -> dict:
    action = (payload.action or "").strip().lower()
    if action not in ("allow", "deny", "delete"):
        raise HTTPException(400, "action must be allow, deny, or delete")

    protocol = (payload.protocol or "tcp").strip().lower()
    if protocol not in ("tcp", "udp"):
        raise HTTPException(400, "protocol must be tcp or udp")

    service = (payload.service or "").strip()
    source = (payload.source or "").strip()
    port = payload.port
    if service and port not in (None, 0):
        raise HTTPException(400, "Choose either a port or a firewall profile/service, not both")
    if not service:
        if port is None:
            raise HTTPException(400, "port is required when service is not provided")
        if int(port) < 1 or int(port) > 65535:
            raise HTTPException(400, "port must be between 1 and 65535")

    return {
        "action": action,
        "port": int(port or 0),
        "protocol": protocol,
        "source": source,
        "service": service,
    }


def _clean_optional_str(value: str | None, *, field: str, max_len: int = 255) -> str | None:
    if value is None:
        return None
    out = str(value).strip()
    if not out:
        return ""
    if len(out) > max_len:
        raise HTTPException(400, f"{field} too long (max {max_len})")
    return out


@router.get("")
def list_hosts(online_only: bool = False, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    rows = db.execute(select(Host).order_by(Host.hostname)).scalars().all()
    now = datetime.now(timezone.utc)
    return [
        {
            "agent_id": h.agent_id,
            "hostname": h.hostname,
            "fqdn": h.fqdn,
            "ip_address": getattr(h, "ip_address", None),
            "os_id": h.os_id,
            "os_version": h.os_version,
            "kernel": h.kernel,
            "agent_version": getattr(h, "agent_version", None),
            "labels": h.labels,
            "last_seen": h.last_seen,
            "last_seen_seconds_ago": seconds_since_seen(h),
            "reboot_required": bool(getattr(h, "reboot_required", False)),
            "reboot_state": reboot_state(h),
            "reboot_checked_at": h.reboot_checked_at,
            "is_online": is_host_online(h, now),
        }
        for h in rows
        if is_host_visible_to_user(db, user, h)
        if (not online_only or is_host_online(h, now))
    ]


@router.patch("/{agent_id}/metadata")
def update_host_metadata(
    agent_id: str,
    payload: HostMetadataUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    is_admin_user = bool(perms.get("can_manage_users"))

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    provided_fields = set(getattr(payload, "model_fields_set", getattr(payload, "__fields_set__", set())) or set())

    next_hostname = _clean_optional_str(payload.hostname, field="hostname")
    next_role = _clean_optional_str(payload.role, field="role")
    next_team = _clean_optional_str(payload.team, field="team")
    next_owner = _clean_optional_str(payload.owner, field="owner")
    hostname_provided = "hostname" in provided_fields
    team_provided = "team" in provided_fields
    owner_provided = "owner" in provided_fields

    labels = dict(host.labels or {}) if isinstance(host.labels, dict) else {}

    if not is_admin_user:
        if hostname_provided and next_hostname not in (None, "", str(host.hostname or "").strip()):
            raise HTTPException(403, "Admin privileges required to change host name")
        if team_provided and next_team != str(labels.get("team", "") or "").strip():
            raise HTTPException(403, "Admin privileges required to change host team")
        if owner_provided and next_owner != str(labels.get("owner", "") or "").strip():
            raise HTTPException(403, "Admin privileges required to change host owner")

    if owner_provided and next_owner:
        owner_user = db.execute(select(AppUser).where(AppUser.username == next_owner, AppUser.is_active == True)).scalar_one_or_none()  # noqa: E712
        if not owner_user:
            raise HTTPException(400, f"owner user '{next_owner}' does not exist")

    next_env: dict[str, str] | None = None
    if payload.env is not None:
        next_env = {}
        for k, v in (payload.env or {}).items():
            kk = str(k or "").strip()
            vv = str(v or "").strip()
            if not kk:
                continue
            if len(kk) > 128:
                raise HTTPException(400, "env key too long (max 128)")
            if len(vv) > 2048:
                raise HTTPException(400, f"env value too long for key '{kk}' (max 2048)")
            next_env[kk] = vv

    if is_admin_user and next_hostname is not None and next_hostname != "":
        host.hostname = next_hostname
    if next_role is not None:
        labels["role"] = next_role
    if is_admin_user and team_provided:
        if next_team:
            labels["team"] = next_team
        else:
            labels.pop("team", None)
    if is_admin_user and owner_provided:
        if next_owner:
            labels["owner"] = next_owner
        else:
            labels.pop("owner", None)
    if next_env is not None:
        # Replace env_vars with what UI sends (supports true deletes from UI row removal).
        labels["env_vars"] = dict(next_env)

        # Back-compat for existing UI/filtering paths that read labels.env directly.
        env_direct = None
        for k, v in next_env.items():
            if str(k).strip().lower() == "env":
                env_direct = str(v).strip()
                break
        if env_direct:
            labels["env"] = env_direct
        else:
            labels.pop("env", None)

    host.labels = labels
    db.commit()

    return {
        "ok": True,
        "host": {
            "agent_id": host.agent_id,
            "hostname": host.hostname,
            "labels": host.labels or {},
        },
    }


@router.post("/{agent_id}/agent-token/rotate")
def rotate_host_agent_token(
    agent_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin=Depends(require_admin_user),
):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")

    token = secrets.token_urlsafe(32)
    host.agent_token_hash = hash_agent_token(token)
    log_event(
        db,
        action="agent.token.rotated",
        actor=admin,
        request=request,
        target_type="agent",
        target_id=agent_id,
        target_name=host.hostname,
        meta={"recovery": False},
    )
    db.commit()
    return {
        "ok": True,
        "agent_id": agent_id,
        "agent_token": token,
        "token_file": "/var/lib/fleet-agent/agent-token",
    }


@router.post("/{agent_id}/agent-token/bootstrap-reset")
def reset_host_agent_token_for_bootstrap(
    agent_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin=Depends(require_admin_user),
):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")

    host.agent_token_hash = None
    log_event(
        db,
        action="agent.token.bootstrap_reset",
        actor=admin,
        request=request,
        target_type="agent",
        target_id=agent_id,
        target_name=host.hostname,
        meta={"next_registration": "shared_bootstrap_token"},
    )
    db.commit()
    return {"ok": True, "agent_id": agent_id}


@router.post("/{agent_id}/reboot")
async def reboot_host(
    agent_id: str,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_manage_packages"):
        raise HTTPException(403, "Insufficient permissions to reboot hosts")

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="reboot",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "reboot"},
    )

    # Queue a delayed post-reboot refresh so reboot_required and pending updates are re-collected.
    refresh_run_at = datetime.now(timezone.utc) + timedelta(minutes=3)
    with transaction(db):
        refresh_cron = CronJob(
            user_id=getattr(user, "id"),
            name=f"post-reboot refresh {agent_id}",
            run_at=refresh_run_at,
            action="inventory-now",
            payload={"schedule": {"kind": "once", "timezone": "UTC"}},
            selector={"agent_ids": [agent_id]},
            status="scheduled",
        )
        db.add(refresh_cron)
        db.flush()

    try:
        log_event(
            db,
            action="hosts.reboot",
            actor=getattr(user, "username", None),
            target_type="host",
            target_name=agent_id,
            meta={
                "job_id": created.job_key,
                "refresh_cron_id": str(getattr(refresh_cron, "id", "")),
                "refresh_run_at": refresh_run_at.isoformat(),
            },
        )
    except Exception:
        pass

    return {
        "job_id": created.job_key,
        "agent_id": agent_id,
        "status": "queued",
        "refresh": {
            "cron_id": str(getattr(refresh_cron, "id", "")),
            "run_at": refresh_run_at,
            "action": "inventory-now",
        },
    }


@router.get("/{agent_id}/cve-patch-progress")
def host_cve_patch_progress(
    agent_id: str,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    host = db.scalar(select(Host).where(Host.agent_id == agent_id))
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    outcome = JobRun.result["outcome"].as_string()
    reboot = JobRun.result["maintenance_reboot"]
    runs = db.execute(
        select(JobRun.status, Job.job_key, Job.payload, outcome, JobRun.error, reboot, JobRun.recovery_state)
        .join(Job, JobRun.job_id == Job.id)
        .where(
            JobRun.agent_id == agent_id, Job.job_type == CVE_AUTO_PATCH,
            or_(JobRun.status.in_(("queued", "running")), JobRun.finished_at >= recent),
        )
        .order_by(JobRun.finished_at.desc().nullslast(), JobRun.started_at.desc().nullslast(), Job.created_at)
    )
    counts = {status: 0 for status in ("queued", "running", "success", "failed", CVE_APPLIED_WITH_WARNINGS)}
    current = last_finished = None
    for status, job_key, payload, reported_outcome, error, maintenance, recovery in runs:
        if recovery not in ("restored", "review") and cve_patch_outcome(status, reported_outcome) == CVE_APPLIED_WITH_WARNINGS:
            status = CVE_APPLIED_WITH_WARNINGS
        if status not in counts:
            continue
        counts[status] += 1
        item = {"job_id": job_key, "cve": (payload or {}).get("cve"), "status": status}
        if maintenance:
            item["maintenance_reboot"] = maintenance
        if status == "running" and current is None:
            current = item
        if status in ("success", "failed", CVE_APPLIED_WITH_WARNINGS) and last_finished is None:
            last_finished = item
            if status == CVE_APPLIED_WITH_WARNINGS and error:
                item["warning"] = error

    return {"counts": counts, "current": current, "last_finished": last_finished}


@router.get("/{agent_id}/timeline")
def host_timeline(
    agent_id: str,
    limit: int = 30,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    if limit < 1:
        limit = 1
    if limit > 200:
        limit = 200

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    rows = db.execute(
        select(JobRun, Job)
        .join(Job, JobRun.job_id == Job.id)
        .where(JobRun.agent_id == agent_id)
        .order_by(JobRun.finished_at.desc().nullslast(), JobRun.started_at.desc().nullslast(), Job.created_at.desc())
        .limit(limit)
    ).all()

    items = []
    for run, job in rows:
        ts = run.finished_at or run.started_at or job.created_at
        payload = job.payload if isinstance(job.payload, dict) else {}
        items.append({
            "time": ts,
            "job_id": job.job_key,
            "job_type": job.job_type,
            "status": run.status,
            "exit_code": run.exit_code,
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "created_by": job.created_by,
            "payload_username": payload.get("username"),
            "payload_sudo_profile": payload.get("sudo_profile"),
            "logs_zip": f"/jobs/{job.job_key}/logs.zip",
            "stdout": f"/jobs/{job.job_key}/runs/{agent_id}/stdout.txt",
            "stderr": f"/jobs/{job.job_key}/runs/{agent_id}/stderr.txt",
        })

    return {"agent_id": agent_id, "items": items}


@router.get("/{agent_id}/drift")
def host_drift(
    agent_id: str,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    now = datetime.now(timezone.utc)
    online = is_host_online(host, now)

    latest_inventory_at = db.execute(
        select(func.max(HostPackage.collected_at)).where(HostPackage.host_id == host.id)
    ).scalar_one()
    inv_age_h = None
    if latest_inventory_at:
        inv_age_h = max(0.0, (now - latest_inventory_at).total_seconds() / 3600.0)

    sec_updates = db.execute(
        select(func.count())
        .select_from(HostPackageUpdate)
        .where(
            HostPackageUpdate.host_id == host.id,
            HostPackageUpdate.update_available == True,  # noqa: E712
            HostPackageUpdate.is_security == True,  # noqa: E712
        )
    ).scalar_one()
    all_updates = db.execute(
        select(func.count())
        .select_from(HostPackageUpdate)
        .where(
            HostPackageUpdate.host_id == host.id,
            HostPackageUpdate.update_available == True,  # noqa: E712
        )
    ).scalar_one()

    last_success_inventory_at = db.execute(
        select(func.max(JobRun.finished_at))
        .select_from(JobRun)
        .join(Job, JobRun.job_id == Job.id)
        .where(
            JobRun.agent_id == agent_id,
            Job.job_type == "inventory-now",
            JobRun.status == "success",
        )
    ).scalar_one()

    latest_security_campaign_success_at = db.execute(
        select(func.max(PatchCampaignHost.finished_at))
        .select_from(PatchCampaignHost)
        .join(PatchCampaign, PatchCampaignHost.campaign_id == PatchCampaign.id)
        .where(
            PatchCampaignHost.agent_id == agent_id,
            PatchCampaign.kind == "security-updates",
            PatchCampaignHost.status == "success",
        )
    ).scalar_one()

    remediations = [
        ("inventory-now", last_success_inventory_at),
        ("security-campaign", latest_security_campaign_success_at),
    ]
    remediations = [(name, ts) for name, ts in remediations if ts is not None]
    last_remediated_at = None
    last_remediated_via = None
    if remediations:
        remediations.sort(key=lambda x: x[1], reverse=True)
        last_remediated_via, last_remediated_at = remediations[0]

    failed_runs_24h = db.execute(
        select(func.count())
        .select_from(JobRun)
        .join(Job, JobRun.job_id == Job.id)
        .where(
            JobRun.agent_id == agent_id,
            JobRun.status == "failed",
            JobRun.finished_at.is_not(None),
            JobRun.finished_at >= (now - timedelta(hours=24)),
        )
    ).scalar_one()

    labels = host.labels if isinstance(host.labels, dict) else {}
    required_labels = ["env", "role"]
    missing_labels = [k for k in required_labels if not str(labels.get(k) or "").strip()]

    sec_updates_n = int(sec_updates or 0)
    all_updates_n = int(all_updates or 0)
    failed_runs_n = int(failed_runs_24h or 0)

    checks = [
        {
            "key": "online",
            "title": "Host online",
            "status": "pass" if online else "warn",
            "severity": "ok" if online else "critical",
            "detail": "Host heartbeat is healthy" if online else "Host is offline/stale",
        },
        {
            "key": "agent_version",
            "title": "Agent version",
            "status": "pass" if str(getattr(host, "agent_version", "") or "").strip() else "warn",
            "severity": "ok" if str(getattr(host, "agent_version", "") or "").strip() else "warn",
            "detail": (
                f"Agent version {host.agent_version}"
                if str(getattr(host, "agent_version", "") or "").strip()
                else "Agent has not reported a version yet"
            ),
        },
        {
            "key": "inventory_freshness",
            "title": "Inventory freshness",
            "status": "pass" if (inv_age_h is not None and inv_age_h <= 24) else "warn",
            "severity": "ok" if (inv_age_h is not None and inv_age_h <= 24) else "warn",
            "detail": (
                f"Last package inventory {inv_age_h:.1f}h ago" if inv_age_h is not None else "No package inventory data"
            ),
        },
        {
            "key": "inventory_run_recent",
            "title": "Inventory job health",
            "status": "pass" if last_success_inventory_at and last_success_inventory_at >= (now - timedelta(hours=24)) else "warn",
            "severity": "ok" if last_success_inventory_at and last_success_inventory_at >= (now - timedelta(hours=24)) else "warn",
            "detail": (
                f"Last successful inventory job: {last_success_inventory_at.isoformat()}" if last_success_inventory_at else "No successful inventory-now job in history"
            ),
        },
        {
            "key": "security_updates",
            "title": "Security updates backlog",
            "status": "pass" if sec_updates_n == 0 else "warn",
            "severity": "ok" if sec_updates_n == 0 else ("critical" if sec_updates_n >= 20 else "warn"),
            "detail": f"{sec_updates_n} security package(s) pending",
        },
        {
            "key": "all_updates",
            "title": "Total updates backlog",
            "status": "pass" if all_updates_n <= 10 else "warn",
            "severity": "ok" if all_updates_n <= 10 else ("critical" if all_updates_n >= 100 else "warn"),
            "detail": f"{all_updates_n} package update(s) pending",
        },
        {
            "key": "failed_runs_24h",
            "title": "Failed runs (24h)",
            "status": "pass" if failed_runs_n == 0 else "warn",
            "severity": "ok" if failed_runs_n == 0 else ("critical" if failed_runs_n >= 3 else "warn"),
            "detail": f"{failed_runs_n} failed job run(s) in last 24h",
        },
        {
            "key": "labels_baseline",
            "title": "Baseline labels",
            "status": "pass" if not missing_labels else "warn",
            "severity": "ok" if not missing_labels else "warn",
            "detail": "All baseline labels set" if not missing_labels else ("Missing: " + ", ".join(missing_labels)),
        },
        {
            "key": "reboot_required",
            "title": "Restart status",
            "status": "pass" if reboot_state(host) == "not_required" else "warn",
            "severity": "ok" if reboot_state(host) == "not_required" else "warn",
            "detail": {
                "required": "Restart required",
                "not_required": "No restart required",
                "unknown": "Restart requirement unknown",
            }[reboot_state(host)],
        },
    ]

    pass_count = len([c for c in checks if c["status"] == "pass"])
    warn_count = len([c for c in checks if c["status"] == "warn"])

    return {
        "agent_id": agent_id,
        "summary": {
            "checks_total": len(checks),
            "checks_pass": pass_count,
            "checks_warn": warn_count,
            "security_updates": int(sec_updates or 0),
            "all_updates": int(all_updates or 0),
            "failed_runs_24h": int(failed_runs_24h or 0),
            "missing_labels": missing_labels,
            "last_remediated_at": last_remediated_at,
            "last_remediated_via": last_remediated_via,
        },
        "checks": checks,
    }


@router.post("/cleanup-offline")
def cleanup_offline_hosts(
    older_than_minutes: int = 60,
    include_local: bool = False,
    dry_run: bool = False,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    """Delete hosts that have not been seen recently.

    This is meant as an admin/ops cleanup tool for labs where hosts are
    ephemeral and won't come back.

    Parameters:
      - older_than_minutes: hosts with last_seen < now - older_than_minutes are removed
      - include_local: whether to allow deleting the local dev agent (srv-001)
      - dry_run: if true, only report what would be deleted
    """

    perms = permissions_for(user)
    if (perms.get("role") or "operator") != "admin":
        raise HTTPException(403, "Admin privileges required")

    if older_than_minutes < 1:
        raise HTTPException(400, "older_than_minutes must be >= 1")
    if older_than_minutes > 60 * 24 * 30:
        raise HTTPException(400, "older_than_minutes too large")

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=older_than_minutes)

    q = select(Host).where(Host.last_seen < cutoff)
    if not include_local:
        q = q.where(Host.agent_id != "srv-001")

    doomed_hosts = db.execute(q).scalars().all()
    doomed_agent_ids = [h.agent_id for h in doomed_hosts]
    doomed_host_ids = [h.id for h in doomed_hosts]

    if dry_run:
        return {
            "cutoff": cutoff.isoformat(),
            "older_than_minutes": older_than_minutes,
            "count": len(doomed_agent_ids),
            "agent_ids": doomed_agent_ids,
        }

    if not doomed_agent_ids:
        return {
            "cutoff": cutoff.isoformat(),
            "older_than_minutes": older_than_minutes,
            "deleted": [],
            "counts": {},
        }

    counts: dict[str, int] = {}

    with transaction(db):
        counts["host_packages"] = db.execute(delete(HostPackage).where(HostPackage.host_id.in_(doomed_host_ids))).rowcount or 0
        counts["host_package_updates"] = (
            db.execute(delete(HostPackageUpdate).where(HostPackageUpdate.host_id.in_(doomed_host_ids))).rowcount or 0
        )
        counts["host_cve_status"] = (
            db.execute(delete(HostCVEStatus).where(HostCVEStatus.host_id.in_(doomed_host_ids))).rowcount or 0
        )
        counts["host_users"] = db.execute(delete(HostUser).where(HostUser.host_id.in_(doomed_host_ids))).rowcount or 0

        # Patch campaign host rows keyed by agent_id
        counts["patch_campaign_hosts"] = (
            db.execute(delete(PatchCampaignHost).where(PatchCampaignHost.agent_id.in_(doomed_agent_ids))).rowcount or 0
        )

        # Metrics keyed by agent_id
        counts["host_load_metrics"] = (
            db.execute(delete(HostLoadMetric).where(HostLoadMetric.agent_id.in_(doomed_agent_ids))).rowcount or 0
        )
        counts["host_metrics_snapshots"] = (
            db.execute(delete(HostMetricsSnapshot).where(HostMetricsSnapshot.agent_id.in_(doomed_agent_ids))).rowcount
            or 0
        )

        counts["hosts"] = db.execute(delete(Host).where(Host.id.in_(doomed_host_ids))).rowcount or 0

    return {
        "cutoff": cutoff.isoformat(),
        "older_than_minutes": older_than_minutes,
        "deleted": doomed_agent_ids,
        "counts": counts,
    }


@router.post("/remove")
async def remove_hosts(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    """Remove specific hosts from inventory by agent_id.

    Body (JSON):
      - agent_ids: list[str] (required)
      - include_local: bool (optional, default false)
      - dry_run: bool (optional, default false)
    """

    perms = permissions_for(user)
    if (perms.get("role") or "operator") != "admin":
        raise HTTPException(403, "Admin privileges required")

    try:
        payload = await request.json()
    except Exception:
        payload = {}

    if not isinstance(payload, dict):
        raise HTTPException(400, "Invalid JSON body")

    raw_ids = payload.get("agent_ids")
    if not isinstance(raw_ids, list):
        raise HTTPException(400, "agent_ids must be a JSON list")

    include_local = bool(payload.get("include_local", False))
    dry_run = bool(payload.get("dry_run", False))

    seen: set[str] = set()
    agent_ids: list[str] = []
    for x in raw_ids:
        s = str(x or "").strip()
        if not s or s in seen:
            continue
        seen.add(s)
        agent_ids.append(s)

    if not agent_ids:
        raise HTTPException(400, "No valid agent_ids provided")
    if len(agent_ids) > 500:
        raise HTTPException(400, "Too many agent_ids (max 500)")

    blocked_local_agent_ids: list[str] = []
    if not include_local and "srv-001" in agent_ids:
        blocked_local_agent_ids.append("srv-001")

    q = select(Host).where(Host.agent_id.in_(agent_ids))
    if not include_local:
        q = q.where(Host.agent_id != "srv-001")

    doomed_hosts = db.execute(q).scalars().all()
    doomed_agent_ids = [h.agent_id for h in doomed_hosts]
    doomed_host_ids = [h.id for h in doomed_hosts]
    missing_agent_ids = [aid for aid in agent_ids if aid not in set(doomed_agent_ids) and aid not in set(blocked_local_agent_ids)]

    if dry_run:
        return {
            "requested": agent_ids,
            "found_agent_ids": doomed_agent_ids,
            "missing_agent_ids": missing_agent_ids,
            "blocked_local_agent_ids": blocked_local_agent_ids,
            "count": len(doomed_agent_ids),
        }

    if not doomed_agent_ids:
        return {
            "requested": agent_ids,
            "deleted": [],
            "missing_agent_ids": missing_agent_ids,
            "blocked_local_agent_ids": blocked_local_agent_ids,
            "counts": {},
        }

    counts: dict[str, int] = {}

    with transaction(db):
        counts["host_packages"] = db.execute(delete(HostPackage).where(HostPackage.host_id.in_(doomed_host_ids))).rowcount or 0
        counts["host_package_updates"] = (
            db.execute(delete(HostPackageUpdate).where(HostPackageUpdate.host_id.in_(doomed_host_ids))).rowcount or 0
        )
        counts["host_cve_status"] = (
            db.execute(delete(HostCVEStatus).where(HostCVEStatus.host_id.in_(doomed_host_ids))).rowcount or 0
        )
        counts["host_users"] = db.execute(delete(HostUser).where(HostUser.host_id.in_(doomed_host_ids))).rowcount or 0

        counts["patch_campaign_hosts"] = (
            db.execute(delete(PatchCampaignHost).where(PatchCampaignHost.agent_id.in_(doomed_agent_ids))).rowcount or 0
        )

        counts["host_load_metrics"] = (
            db.execute(delete(HostLoadMetric).where(HostLoadMetric.agent_id.in_(doomed_agent_ids))).rowcount or 0
        )
        counts["host_metrics_snapshots"] = (
            db.execute(delete(HostMetricsSnapshot).where(HostMetricsSnapshot.agent_id.in_(doomed_agent_ids))).rowcount
            or 0
        )

        counts["hosts"] = db.execute(delete(Host).where(Host.id.in_(doomed_host_ids))).rowcount or 0

    return {
        "requested": agent_ids,
        "deleted": doomed_agent_ids,
        "missing_agent_ids": missing_agent_ids,
        "blocked_local_agent_ids": blocked_local_agent_ids,
        "counts": counts,
    }


@router.get("/{agent_id}/packages")
def list_host_packages(
    agent_id: str,
    search: str | None = None,
    package_token: str | None = None,
    upgradable_only: bool = False,
    cves_only: bool = False,
    limit: int = 500,
    offset: int = 0,
    update_type: Literal["security", "regular"] | None = None,
    cve_severity: Literal["urgent"] | None = None,
    cve_status: Literal["available", "awaiting_vendor", "awaiting_assessment", "awaiting_repository",
                        "scheduled", "reboot_required"] | None = None,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    if limit < 1:
        limit = 1
    if limit > 2000:
        limit = 2000
    if offset < 0:
        offset = 0

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    host_filter = HostPackage.host_id == host.id
    package_manager = package_manager_for_os(host.os_id)
    if package_manager is None:
        inventory_managers = set(db.scalars(select(HostPackage.manager).where(host_filter).distinct()))
        if inventory_managers in ({"dpkg"}, {"rpm"}):
            package_manager = inventory_managers.pop()
    package_query = select(HostPackage).where(host_filter)
    if package_token:
        separator = "." if package_manager == "rpm" else ":"
        package_query = package_query.where(or_(
            HostPackage.name == package_token,
            HostPackage.name + separator + HostPackage.arch == package_token,
        ))
    if search:
        q = f"%{search}%"
        package_query = package_query.where(or_(HostPackage.name.ilike(q), HostPackage.version.ilike(q)))

    if upgradable_only or update_type is not None:
        package_query = join_pending_package_updates(package_query)
        if update_type is not None:
            package_query = package_query.where(HostPackageUpdate.is_security.is_(update_type == "security"))

    now = datetime.now(timezone.utc)
    rpm_cves, rpm_checked_at = {}, None
    if package_manager == "rpm":
        rpm_cves, rpm_checked_at = rpm_package_advisories(db, agent_id, now, urgent_only=cve_severity == "urgent")
    pkg_cves: dict[str, list[str]] = {}
    if cve_severity == "urgent":
        urgent_cves: dict[str, set[str]] = {}
        for finding in collect_high_severity_findings(db, hosts=[host]):
            urgent_cves.setdefault(finding.package_name, set()).add(finding.cve_id)
        pkg_cves = {name: sorted(cves) for name, cves in urgent_cves.items()}
        possible_names = set(pkg_cves) | {pkg.rpartition(".")[0] for pkg in rpm_cves}
        package_query = package_query.where(HostPackage.name.in_(possible_names))

    total = db.scalar(package_query.with_only_columns(func.count(), maintain_column_froms=True))
    collected_at = db.scalar(select(func.max(HostPackage.collected_at)).where(host_filter))

    # For CVE-only view we need a wider candidate set before vulnerability filtering,
    # otherwise a vulnerable package can be outside the first page and appear missing.
    filter_cves_after_query = cves_only or cve_status or cve_severity
    base_query_limit = None if filter_cves_after_query else limit
    base_query_offset = 0 if filter_cves_after_query else offset

    rows = db.scalars(
        package_query.order_by(HostPackage.name, HostPackage.arch).limit(base_query_limit).offset(base_query_offset)
    ).all()

    names = [r.name for r in rows]
    updates_map: dict[str, HostPackageUpdate] = {}
    last_checked_at = host.package_updates_checked_at or db.execute(
        select(func.max(HostPackageUpdate.checked_at)).where(HostPackageUpdate.host_id == host.id)
    ).scalar_one()
    if names:
        updates = db.execute(
            select(HostPackageUpdate).where(HostPackageUpdate.host_id == host.id, HostPackageUpdate.name.in_(names))
        ).scalars().all()
        updates_map = {u.name: u for u in updates}

    release_codename = release_key_for_host(host.os_id, host.os_version)
    # Debian tracks source packages. Compare each installed architecture
    # separately, even when multiple binaries share a source package.
    def advisory_key(row: HostPackage) -> tuple[str, str]:
        if host.os_id == "debian" and row.source_name and row.source_version:
            return row.source_name, row.source_version
        return row.name, row.version

    definitions: dict[str, list[CVEPackage]] = {}
    if cve_severity is None and release_codename and names:
        lookup_names = {advisory_key(r)[0] for r in rows}
        for definition in db.scalars(select(CVEPackage).where(
            CVEPackage.release == release_codename,
            CVEPackage.status.in_(("released", "open", "needed", "pending", "needs-triage", "undetermined")),
            CVEPackage.package_name.in_(lookup_names),
        )):
            definitions.setdefault(definition.package_name, []).append(definition)

    watched = {}
    for finding in watch_findings(db, user, agent=agent_id):
        if finding["state"] != "resolved":
            for key in finding["packages"]:
                watched.setdefault(key, []).append(finding)

    def linked_cves(row):
        details = {}
        update = updates_map.get(row.name)
        newer = current_update(row, update)
        source = row.source_name or row.name

        def add(cid, state, *, fixed=None, monitored=False):
            if state == "available" and (not newer or (
                    fixed and package_version_is_vulnerable(package_manager, update.candidate_version, fixed))):
                state = "awaiting_repository"
            details[cid] = dict(id=cid, state=state, source=source, watched=monitored,
                                source_only=state in ("awaiting_vendor", "awaiting_assessment"),
                                fix_available=bool(newer and state in ("available", "scheduled")))

        for cid in pkg_cves.get(row.name, []):
            add(cid, "available")
        name, version = advisory_key(row)
        for definition in definitions.get(name, []):
            if definition.status != "released":
                if definition.cve_id not in details:
                    assessment = definition.status in ("needs-triage", "undetermined")
                    add(definition.cve_id, "awaiting_assessment" if assessment else "awaiting_vendor")
            elif package_version_is_vulnerable(package_manager, version, definition.fixed_version):
                add(definition.cve_id, "available", fixed=definition.fixed_version)

        # DNF advisories apply only to the same installed architecture and snapshot.
        advisory_ids = rpm_cves.get(f"{row.name}.{row.arch}")
        if advisory_ids and rpm_checked_at:
            stale = (not update and last_checked_at and utc(last_checked_at) >= rpm_checked_at) or (
                update and (update.candidate_version == row.version
                            or (update.installed_version and update.installed_version != row.version)
                            or (not update.update_available and utc(update.checked_at) >= rpm_checked_at)))
            if not stale:
                for cid in advisory_ids:
                    add(cid, "available")

        for finding in watched.get((row.name, row.arch), []):
            cid, state = finding["cve"], finding["state"]
            if cve_severity and cid not in details:
                continue
            fixed = finding["sources"].get(source)
            if fixed and fixed != "pending" and state != "reboot_required" and not package_version_is_vulnerable(
                    package_manager, row.source_version or row.version, fixed):
                continue
            if state in ("available", "scheduled") and fixed == "pending":
                state = "awaiting_vendor"
            add(cid, state, fixed=fixed, monitored=True)
        return [details[k] for k in sorted(details)]

    links = {(r.name, r.arch): linked_cves(r) for r in rows}
    linked_ids = {d["id"] for entries in links.values() for d in entries}
    scheduled = upcoming_package_patches(db, agent_id, linked_ids, now) if linked_ids and is_admin(user) else {}
    for entries in links.values():
        for d in entries:
            if d["id"] in scheduled and d["state"] == "available":
                d["state"] = "scheduled"
            d["label"] = LABELS[d["state"]]
    if filter_cves_after_query:
        rows = [r for r in rows if any(not cve_status or d["state"] == cve_status for d in links[r.name, r.arch])]
        total = len(rows)
        rows = rows[offset:offset + limit]
    visible = {d["id"] for r in rows for d in links[r.name, r.arch]}
    scheduled = {cid: info for cid, info in scheduled.items() if cid in visible}
    return {
        "agent_id": agent_id,
        "package_manager": package_manager,
        "rpm_cves_checked_at": rpm_checked_at,
        "repository": repository_health(host, datetime.now(timezone.utc)),
        "scheduled_cves": scheduled,
        "packages": [
            {
                "name": r.name,
                "version": r.version,
                "arch": r.arch,
                "update_available": current_update(r, updates_map.get(r.name)),
                "candidate_version": updates_map.get(r.name).candidate_version if updates_map.get(r.name) else None,
                "cves": [d["id"] for d in links[r.name, r.arch]],
                "cve_details": links[r.name, r.arch],
                "cve_upgrade_available": any(d["fix_available"] and (not cve_status or d["state"] == cve_status)
                                             for d in links[r.name, r.arch]),
            }
            for r in rows
        ],
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
        "collected_at": collected_at.isoformat() if collected_at else None,
        "updates_checked_at": last_checked_at.isoformat() if last_checked_at else None,
    }


@router.get("/{agent_id}/packages/{pkg_name}/info")
async def get_package_info(agent_id: str, pkg_name: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    pkg_name = (pkg_name or "").strip()
    if not pkg_name:
        raise HTTPException(400, "Package name is required")
    if sanitize_package_list([pkg_name]) != [pkg_name]:
        raise HTTPException(400, "Invalid package name")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-pkg-info",
            payload={"package_name": pkg_name},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-pkg-info", "package_name": pkg_name},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 20
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for package info after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Package info query failed: {msg}")

    from ..services.json_utils import loads_or

    return loads_or(run.stdout, {})


@router.post("/{agent_id}/packages/check-updates")
async def check_host_package_updates(agent_id: str, refresh: bool = True, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-pkg-updates",
            payload={"refresh": refresh},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-pkg-updates", "refresh": refresh},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 35 if refresh else 15
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for update check after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Update check failed: {msg}")

    import json

    payload = json.loads(run.stdout or "{}")
    checked_at_str = payload.get("checked_at")
    try:
        checked_at = (
            datetime.fromisoformat(checked_at_str.replace("Z", "+00:00")) if checked_at_str else datetime.now(timezone.utc)
        )
    except Exception:
        checked_at = datetime.now(timezone.utc)

    updates = payload.get("updates", []) or []

    host = db.scalar(select(Host).where(Host.id == host.id).with_for_update().execution_options(populate_existing=True))
    reboot_check = RebootCheck.model_validate(payload["reboot_check"]) if payload.get("reboot_check") else None
    if not host or not record_package_update_check(host, checked_at, payload.get("reboot_required"), reboot_check):
        db.commit()
        return {"ok": True, "job_id": created.job_key, "updates": len(updates), "checked_at": checked_at.isoformat()}

    db.execute(delete(HostPackageUpdate).where(HostPackageUpdate.host_id == host.id))
    for u in updates:
        name = (u.get("name") if isinstance(u, dict) else None) or ""
        name = str(name).strip()
        if not name:
            continue
        db.add(
            HostPackageUpdate(
                host_id=host.id,
                name=name,
                installed_version=(u.get("installed_version") if isinstance(u, dict) else None),
                candidate_version=(u.get("candidate_version") if isinstance(u, dict) else None),
                is_security=bool(u.get("is_security")),
                update_available=True,
                checked_at=checked_at,
            )
        )
    db.commit()

    return {"ok": True, "job_id": created.job_key, "updates": len(updates), "checked_at": checked_at.isoformat()}


@router.post("/{agent_id}/packages/refresh")
async def refresh_host_packages(agent_id: str, wait: bool = False, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="inventory-now",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "inventory-now"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 90
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for inventory refresh after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Inventory refresh failed: {msg}")

    return {"job_id": created.job_key, "status": "success"}


@router.post("/{agent_id}/packages/action")
async def host_packages_action(
    agent_id: str,
    payload: dict,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    action = (payload.get("action") or "").strip()
    packages = payload.get("packages") or []
    if action not in ("upgrade", "reinstall", "remove"):
        raise HTTPException(400, "Invalid action. Must be upgrade, reinstall, or remove.")
    if not isinstance(packages, list) or not packages:
        raise HTTPException(400, "packages must be a non-empty list")
    packages = sanitize_package_list(packages)
    if not packages:
        raise HTTPException(400, "packages must contain valid package names")

    if action == "upgrade" and payload.get("cves_only"):
        status = payload.get("cve_status") or None
        if status and status not in (*LABELS, "urgent"):
            raise HTTPException(400, "Invalid CVE filter")
        remaining = set(packages)
        offset = 0
        while remaining:
            page = list_host_packages(agent_id, db=db, user=user, cves_only=True, limit=2000, offset=offset,
                                      cve_status=None if status == "urgent" else status,
                                      cve_severity="urgent" if status == "urgent" else None)
            remaining.difference_update(p["name"] for p in page["packages"] if p["cve_upgrade_available"])
            offset += page["limit"]
            if offset >= page["total"]:
                break
        if remaining:
            raise HTTPException(409, "No applicable CVE fix for one or more packages. Refresh and retry.")

    job_type = {"upgrade": "pkg-upgrade", "reinstall": "pkg-reinstall", "remove": "pkg-remove"}[action]

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type=job_type,
            payload={"packages": packages},
            agent_ids=[agent_id],
            created_by=getattr(user, "username", None),
            commit=False,
        )

        # Audit: log the intent (request) to perform a package action.
        # Do not log huge payloads; truncate package list.
        meta = {
            "action": action,
            "count": len(packages),
            "packages": packages[:20],
            "packages_truncated": len(packages) > 20,
        }
        log_event(
            db,
            action=f"packages.{action}",
            actor=user,
            request=request,
            target_type="host",
            target_id=str(agent_id),
            target_name=str(getattr(host, "hostname", None) or agent_id),
            meta=meta,
        )

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": job_type, "packages": packages},
    )

    return {"job_id": created.job_key, "agent_id": agent_id, "action": action, "packages": packages}


class AutoremovePreview(BaseModel):
    manager: Literal["apt", "dnf"]
    count: int = Field(gt=0, strict=True)
    plan: str = Field(min_length=1, max_length=256 * 1024)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


class AutoremoveConfirmation(BaseModel):
    preview_job_id: UUID
    confirmed: bool = Field(strict=True)


def _autoremove_host(db: Session, user, agent_id: str) -> Host:
    if not permissions_for(user)["can_manage_packages"]:
        raise HTTPException(403, "Insufficient permissions to remove packages")
    host = db.scalar(select(Host).where(Host.agent_id == agent_id))
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")
    if not is_host_online(host):
        raise HTTPException(503, "Agent appears offline")
    return host


@router.post("/{agent_id}/packages/autoremove/preview")
async def preview_autoremove(agent_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = _autoremove_host(db, user, agent_id)
    created = create_job_with_runs(
        db=db, job_type="pkg-autoremove-preview", payload={}, agent_ids=[agent_id], created_by=user.username,
    )
    await push_job_to_agents(
        agent_ids=[agent_id], job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
    )
    return {"job_id": created.job_key, "hostname": host.hostname}


@router.post("/{agent_id}/packages/autoremove/apply")
async def apply_autoremove(
    agent_id: str, payload: AutoremoveConfirmation, request: Request,
    db: Session = Depends(get_db), user=Depends(require_ui_user),
):
    host = _autoremove_host(db, user, agent_id)
    if not payload.confirmed:
        raise HTTPException(400, "Confirm the package removal plan first")
    try:
        assert_action_allowed_now("pkg-autoremove")
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc

    with transaction(db):
        record = db.execute(
            select(Job, JobRun).join(JobRun, JobRun.job_id == Job.id)
            .where(Job.job_key == str(payload.preview_job_id), Job.job_type == "pkg-autoremove-preview",
                   JobRun.agent_id == agent_id, Job.created_by == user.username)
            .with_for_update(of=Job)
        ).one_or_none()
        if record is None:
            raise HTTPException(404, "Preview not found")
        preview, run = record
        if job_id := preview.payload.get("apply_job_id"):
            return {"job_id": job_id}
        if run.status != "success" or not run.finished_at:
            raise HTTPException(409, "Run a successful preview before confirming removal")
        finished_at = run.finished_at
        if finished_at.tzinfo is None:
            finished_at = finished_at.replace(tzinfo=timezone.utc)
        expires = finished_at + timedelta(minutes=10)
        if expires <= datetime.now(timezone.utc):
            raise HTTPException(409, "Preview expired. Run a new preview")
        try:
            plan = AutoremovePreview.model_validate_json(run.stdout or "")
        except ValueError as exc:
            raise HTTPException(409, "Preview has no verified packages to remove") from exc
        if sha256(f"{plan.manager}\n{plan.plan}".encode()).hexdigest() != plan.fingerprint:
            raise HTTPException(409, "Preview has no verified packages to remove")

        created = create_job_with_runs(
            db=db, job_type="pkg-autoremove", agent_ids=[agent_id], created_by=user.username, commit=False,
            payload={
                "preview_job_id": preview.job_key,
                "plan_fingerprint": plan.fingerprint,
                "confirm_before_unix": int(expires.timestamp()),
                "package_count": plan.count,
            },
        )
        preview.payload = {**preview.payload, "apply_job_id": created.job_key}
        log_event(
            db, action="packages.autoremove", actor=user, request=request,
            target_type="host", target_id=agent_id, target_name=host.hostname,
            meta={"job_id": created.job_key, "preview_job_id": preview.job_key, "count": plan.count},
        )
    await push_job_to_agents(
        agent_ids=[agent_id], job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
    )
    return {"job_id": created.job_key}


@router.get("/{agent_id}/users")
async def get_users(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-users",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-users"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 15
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for user query after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"User query failed: {msg}")

    from ..services.json_utils import loads_or

    return loads_or(run.stdout, {})


@router.post("/{agent_id}/users/{username}/{action}")
async def control_user(
    agent_id: str,
    username: str,
    action: str,
    wait: bool = True,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_lock_users"):
        raise HTTPException(403, "Insufficient permissions to lock or unlock users")
    action_norm = (action or "").strip().lower()
    if action_norm not in ("lock", "unlock"):
        raise HTTPException(400, "Invalid action. Must be lock or unlock.")
    username = (username or "").strip()
    if not username:
        raise HTTPException(400, "username is required")
    if username.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_-]+", username):
        raise HTTPException(400, "Invalid username")
    if username == "root":
        raise HTTPException(400, "Cannot lock or unlock the root account")

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    job_type = "user-lock" if action_norm == "lock" else "user-unlock"

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type=job_type,
            payload={"username": username, "action": action_norm},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": job_type,
            "service_name": username,
        },
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 20
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for user {action_norm} after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"User {action_norm} failed: {msg}")

    result = {"job_id": created.job_key, "status": "success"}
    if action_norm == "unlock":
        from ..services.json_utils import loads_or

        details = loads_or(getattr(run, "stdout", None) or "", {})
        if isinstance(details, dict) and details.get("password_login_disabled") is True:
            result["password_login_disabled"] = True
    return result


@router.get("/{agent_id}/services")
async def get_services(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-services",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-services"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 20
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for services query after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Services query failed: {msg}")

    from ..services.json_utils import loads_or

    return loads_or(run.stdout, {})


@router.post("/{agent_id}/services/{service_name}/{action}")
async def control_service(
    agent_id: str,
    service_name: str,
    action: str,
    wait: bool = True,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage services")

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    action_norm = (action or "").strip().lower()
    if action_norm not in ("start", "stop", "restart", "enable", "disable"):
        raise HTTPException(400, "action must be one of: start, stop, restart, enable, disable")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="service-control",
            payload={"service_name": service_name, "action": action_norm},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "service-control",
            "service_name": service_name,
            "action": action_norm,
        },
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 30
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for service {action_norm} after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        raise HTTPException(500, f"Service {action_norm} failed: {msg}")

    return {"job_id": created.job_key, "status": "success"}


@router.get("/{agent_id}/firewall")
async def get_firewall(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-firewall",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-firewall"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 20
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for firewall query after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        if "unknown job type" in msg.lower():
            raise HTTPException(409, "Firewall query failed: fleet-agent on this host is older and must be redeployed")
        raise HTTPException(500, f"Firewall query failed: {msg}")

    from ..services.json_utils import loads_or

    return describe_rules(loads_or(run.stdout, {}))


@router.post("/{agent_id}/firewall/rules")
async def control_firewall(
    agent_id: str,
    payload: FirewallRuleRequest,
    wait: bool = True,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage firewall rules")

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    rule = _normalize_firewall_rule(payload)

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="firewall-control",
            payload=rule, created_by=user.username,
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 30
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for firewall {rule['action']} after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        if "unknown job type" in msg.lower():
            raise HTTPException(409, "Firewall action failed: fleet-agent on this host is older and must be redeployed")
        raise HTTPException(500, f"Firewall {rule['action']} failed: {msg}")

    from ..services.json_utils import loads_or

    trial = loads_or(run.stdout, {})
    return {"job_id": created.job_key, "status": "pending_confirmation",
            "trial_id": created.job_key, "expires_ms": trial.get("expires_ms")}


@router.get("/{agent_id}/services/{service_name}")
async def get_service_details(agent_id: str, service_name: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Return selected systemd properties for a service."""
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-service-details",
            payload={"service_name": service_name},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "query-service-details",
            "service_name": service_name,
        },
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 12
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for service details after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        raise HTTPException(500, f"Service details query failed: {msg}")

    from ..services.json_utils import loads_or

    return {"service": loads_or(run.stdout, {})}


@router.get("/{agent_id}/users/{username}")
async def get_user_details(agent_id: str, username: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Return detailed info about a system user (best-effort)."""
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-user-details",
            payload={"username": username},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "query-user-details",
            "service_name": username,
        },
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued"}

    timeout = 12
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for user details after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        raise HTTPException(500, f"User details query failed: {msg}")

    from ..services.json_utils import loads_or

    return {"user": loads_or(run.stdout, {})}


@router.get("/{agent_id}/df")
async def get_df(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Return `df -h` output for the host.

    Response: {"stdout": "..."}
    """
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        msg = f"Agent appears offline (last seen {int(t)}s ago)" if t is not None else "Agent appears offline"
        return {
            "stdout": msg,
            "unavailable": True,
            "reason": "agent_offline",
            "last_seen_seconds_ago": int(t) if t is not None else None,
        }

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-df",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-df"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 12
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for df query after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        raise HTTPException(500, f"df query failed: {msg}")

    return {"stdout": run.stdout or ""}


@router.post("/{agent_id}/disk-cleanup")
async def disk_cleanup_host(
    agent_id: str,
    payload: DiskCleanupRequest,
    request: Request,
    wait: bool = True,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_manage_packages"):
        raise HTTPException(403, "Insufficient permissions to run disk cleanup")

    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        if t is not None:
            raise HTTPException(503, f"Agent appears offline (last seen {int(t)}s ago)")
        raise HTTPException(503, "Agent appears offline")

    allowed_actions = {"apt_cache", "dnf_cache", "journald", "user_cache_old"}
    actions = []
    seen = set()
    for raw in payload.actions or []:
        action = str(raw or "").strip()
        if not action:
            continue
        if action not in allowed_actions:
            raise HTTPException(400, f"Unsupported cleanup action: {action}")
        if action not in seen:
            seen.add(action)
            actions.append(action)

    if not actions:
        cache = {"dpkg": "apt_cache", "rpm": "dnf_cache"}.get(package_manager_for_os(host.os_id))
        if cache:
            actions = [cache, "journald", "user_cache_old"]

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="disk-cleanup",
            payload={"dry_run": bool(payload.dry_run), "actions": actions},
            agent_ids=[agent_id],
            commit=False,
            created_by=getattr(user, "username", None) or "api",
        )

        try:
            log_event(
                db,
                action="hosts.disk_cleanup.dry_run" if payload.dry_run else "hosts.disk_cleanup.apply",
                actor=user,
                request=request,
                target_type="host",
                target_id=str(agent_id),
                target_name=str(getattr(host, "hostname", None) or agent_id),
                meta={"job_id": created.job_key, "dry_run": bool(payload.dry_run), "actions": actions},
            )
        except Exception:
            pass

    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "disk-cleanup",
            "dry_run": bool(payload.dry_run),
            "cleanup_actions": actions,
        },
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "dry_run": bool(payload.dry_run), "actions": actions}

    timeout = 45
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for disk cleanup after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or run.stdout or "Unknown error"
        raise HTTPException(500, f"Disk cleanup failed: {msg}")

    from ..services.json_utils import loads_or

    result = loads_or(run.stdout, {})
    if not isinstance(result, dict):
        result = {"stdout": run.stdout or ""}
    result.setdefault("job_id", created.job_key)
    result.setdefault("status", "success")
    return result


@router.get("/{agent_id}/metrics")
async def get_metrics(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Fetch basic host metrics (disk/mem/cpu/load/ips).

    UI expects a *flat* JSON object with keys like disk_usage, memory, cpu, ip_addresses.
    The agent returns {"metrics": {...}}, so unwrap it.
    """
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        # Polling endpoint: tolerate longer heartbeat jitter before declaring unavailable.
        poll_grace = max(int(getattr(settings, "agent_online_grace_seconds", 30) or 30), 90)
        if t is None or t > poll_grace:
            # Try stale snapshot fallback first so UI can still show last-known values.
            snap = db.execute(
                select(HostMetricsSnapshot)
                .where(HostMetricsSnapshot.agent_id == agent_id)
                .order_by(HostMetricsSnapshot.recorded_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if snap:
                ip_list = []
                if getattr(host, "ip_address", None):
                    ip_list.append(host.ip_address)
                return {
                    "agent_id": agent_id,
                    "disk_usage": {
                        "percent_used": float(snap.disk_percent_used) if snap.disk_percent_used not in (None, "") else None,
                    },
                    "memory": {
                        "percent_used": float(snap.mem_percent_used) if snap.mem_percent_used not in (None, "") else None,
                    },
                    "cpu": {
                        "load_1min": float(snap.load_1min) if snap.load_1min not in (None, "") else None,
                    },
                    "ip_addresses": ip_list,
                    "stale": True,
                    "reason": "agent_offline_snapshot",
                    "last_seen_seconds_ago": int(t) if t is not None else None,
                    "snapshot_recorded_at": snap.recorded_at,
                }
            return {
                "agent_id": agent_id,
                "disk_usage": {},
                "memory": {},
                "cpu": {},
                "ip_addresses": [],
                "unavailable": True,
                "reason": "agent_offline",
                "last_seen_seconds_ago": int(t) if t is not None else None,
            }

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-metrics",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-metrics"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 12
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.3)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for metrics query after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Metrics query failed: {msg}")

    from ..services.json_utils import loads_or

    payload = loads_or(run.stdout, {})
    if isinstance(payload, dict) and isinstance(payload.get("metrics"), dict):
        metrics = payload["metrics"]
        # Persist a lightweight metrics snapshot + load history so overview checks can be fast.
        try:
            cpu = metrics.get("cpu") if isinstance(metrics, dict) else None
            disk = metrics.get("disk_usage") if isinstance(metrics, dict) else None
            mem = metrics.get("memory") if isinstance(metrics, dict) else None

            snap = HostMetricsSnapshot(
                agent_id=agent_id,
                disk_percent_used=str(disk.get("percent_used")) if isinstance(disk, dict) and disk.get("percent_used") is not None else None,
                mem_percent_used=str(mem.get("percent_used")) if isinstance(mem, dict) and mem.get("percent_used") is not None else None,
                load_1min=str(cpu.get("load_1min")) if isinstance(cpu, dict) and cpu.get("load_1min") is not None else None,
                # vCPU count is live-only data. Do not persist it as a stale
                # value that could later be mistaken for the current count.
                vcpus=None,
            )
            db.add(snap)

            if isinstance(cpu, dict) and cpu.get("load_1min") is not None:
                db.add(
                    HostLoadMetric(
                        agent_id=agent_id,
                        load_1min=str(cpu.get("load_1min")),
                        load_5min=str(cpu.get("load_5min")),
                        load_15min=str(cpu.get("load_15min")),
                    )
                )

            db.commit()

            # Retention: keep last 7 days per host
            cutoff = datetime.now(timezone.utc) - timedelta(days=7)
            db.execute(
                delete(HostLoadMetric).where(
                    HostLoadMetric.agent_id == agent_id,
                    HostLoadMetric.recorded_at < cutoff,
                )
            )
            db.execute(
                delete(HostMetricsSnapshot).where(
                    HostMetricsSnapshot.agent_id == agent_id,
                    HostMetricsSnapshot.recorded_at < cutoff,
                )
            )
            db.commit()
        except Exception:
            # Don't break metrics endpoint if persistence fails.
            db.rollback()
        return metrics
    # Backwards-compat or unexpected agent output
    return payload if isinstance(payload, dict) else {}


@router.get("/{agent_id}/load-history")
def get_load_history(
    agent_id: str,
    since_seconds: int = 3600,
    limit: int = 600,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    """Return historical load data for the UI graph.

    Response shape: {"history": [{"time": <iso>, "load_1min": <float>, "load_5min": <float>, "load_15min": <float>}]}.
    """
    if since_seconds < 10:
        since_seconds = 10
    if since_seconds > 60 * 60 * 24 * 30:
        since_seconds = 60 * 60 * 24 * 30

    if limit < 1:
        limit = 1
    if limit > 5000:
        limit = 5000

    # Ensure host exists (helps catch typos)
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    cutoff = datetime.now(timezone.utc) - timedelta(seconds=since_seconds)
    rows = (
        db.execute(
            select(HostLoadMetric)
            .where(HostLoadMetric.agent_id == agent_id, HostLoadMetric.recorded_at >= cutoff)
            .order_by(HostLoadMetric.recorded_at.asc())
            .limit(limit)
        )
        .scalars()
        .all()
    )

    history = []
    for r in rows:
        try:
            l1 = float(r.load_1min)
        except Exception:
            l1 = None
        try:
            l5 = float(r.load_5min)
        except Exception:
            l5 = None
        try:
            l15 = float(r.load_15min)
        except Exception:
            l15 = None

        history.append(
            {
                "time": r.recorded_at.isoformat() if r.recorded_at else None,
                "load_1min": l1,
                "load_5min": l5,
                "load_15min": l15,
            }
        )

    return {"agent_id": agent_id, "history": history}


@router.get("/{agent_id}/top-processes")
async def get_top_processes(agent_id: str, wait: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    """Fetch top processes by CPU (fast polling endpoint used by UI)."""
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        raise HTTPException(404, "Host not found")
    if not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")

    if not is_host_online(host):
        t = seconds_since_seen(host)
        # Polling endpoint: tolerate longer heartbeat jitter before declaring unavailable.
        poll_grace = max(int(getattr(settings, "agent_online_grace_seconds", 30) or 30), 90)
        if t is None or t > poll_grace:
            return {
                "agent_id": agent_id,
                "top_processes": [],
                "unavailable": True,
                "reason": "agent_offline",
                "last_seen_seconds_ago": int(t) if t is not None else None,
            }

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-top-processes",
            payload={},
            agent_ids=[agent_id],
            commit=False,
        )
    job_id = created.job.id

    await push_job_to_agents(
        agent_ids=[agent_id],
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-top-processes"},
    )

    if not wait:
        return {"job_id": created.job_key, "status": "queued", "message": "Job queued, poll /jobs/{job_id} for results"}

    timeout = 6
    res = await wait_for_job_run(job_id=job_id, agent_id=agent_id, timeout_s=timeout, poll_interval_s=0.2)
    if not res.run:
        raise HTTPException(504, f"Timeout waiting for top-processes after {timeout}s")

    run = res.run
    if run.status == "failed":
        msg = run.error or run.stderr or "Unknown error"
        raise HTTPException(500, f"Top processes query failed: {msg}")

    from ..services.json_utils import loads_or

    payload = loads_or(run.stdout, {})
    if isinstance(payload, dict) and "top_processes" in payload:
        return payload
    return {"top_processes": []}


@router.get("/{agent_id}/application-health")
def application_health(agent_id: str, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    import json
    from ..services.recovery import protected
    host = db.scalar(select(Host).where(Host.agent_id == agent_id))
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")
    query = select(JobRun).join(Job).where(JobRun.agent_id == agent_id).order_by(Job.created_at.desc())
    last = db.scalar(query.where(Job.job_type == "application-health").limit(1))
    checks = []
    if last and last.stdout:
        try:
            data = json.loads(last.stdout)
            if isinstance(data, list):
                checks = [item for item in data[:13] if isinstance(item, dict)]
        except ValueError:
            pass
    history = db.scalars(query.where(JobRun.recovery_state.is_not(None)).order_by(None)
                         .order_by((JobRun.recovery_state == "review").desc(), Job.created_at.desc()).limit(10))
    return {"protected": agent_id in protected(), "checks": checks, "status": last.status if last else "not checked",
            "checked_at": last.finished_at if last else None,
            "recovery": [{"id": str(r.id), "phase": r.recovery_state, "time": r.recovery_at, "status": r.status} for r in history]}


@router.post("/{agent_id}/application-health")
async def check_application_health(agent_id: str, db: Session = Depends(get_db), user=Depends(require_admin_user)):
    host = db.scalar(select(Host).where(Host.agent_id == agent_id).with_for_update())
    if not host or not is_host_visible_to_user(db, user, host):
        raise HTTPException(404, "Host not found")
    if not is_host_online(host, datetime.now(timezone.utc)):
        raise HTTPException(409, "Host offline")
    pending = db.scalar(select(JobRun).join(Job).where(JobRun.agent_id == agent_id,
                        Job.job_type == "application-health", JobRun.status.in_(("queued", "running"))))
    if not pending:
        created = create_job_with_runs(db=db, job_type="application-health", agent_ids=[agent_id],
                                       created_by=user.username, payload={})
        await push_job_to_agents(agent_ids=[agent_id], job_payload_builder=lambda aid: {"job_id": created.job_key})
    return {"queued": True}


@router.post("/{agent_id}/application-health/review/{run_id}")
def acknowledge_recovery(agent_id: str, run_id: UUID, request: Request, db: Session = Depends(get_db),
                         user=Depends(require_admin_user)):
    """Unlock the next protected run without altering the failed job or deleting a snapshot."""
    with transaction(db):
        host = db.scalar(select(Host).where(Host.agent_id == agent_id).with_for_update())
        if not host or not is_host_visible_to_user(db, user, host):
            raise HTTPException(404, "Host not found")
        run = db.scalar(select(JobRun).where(JobRun.id == run_id, JobRun.agent_id == agent_id).with_for_update())
        if not run or run.status != "failed" or run.recovery_state != "review":
            raise HTTPException(409, "No failed recovery awaiting review")
        run.recovery_state, run.recovery_at = "reviewed", datetime.now(timezone.utc)
        log_event(db, action="recovery.reviewed", actor=user, request=request, target_type="job_run",
                  target_id=str(run.id), meta={"agent_id": agent_id})
    return {"reviewed": True}
