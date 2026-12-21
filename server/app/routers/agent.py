from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal, get_db
from ..dispatcher import dispatcher
from ..models import VerifiedRelatedFix, HostUser, Host, HostCVEStatus, HostLoadMetric, HostMetricsSnapshot, HostPackage, HostPackageUpdate, Job, JobRun
from ..schemas import AgentRegister, CVEAutoPatchResult, CVEMaintenanceRebootResult, JobEvent, PackageHistoryInventory, PackageUpdatesInventory, PackagesInventory, PatchHistoryInventory, RebootCheck
from ..services.agents import get_client_ip
from ..services.package_patch_evidence import record_cve_patch_evidence
from ..services.package_history import record_package_history
from ..services.agent_auth import hash_agent_token, require_agent_token_dep
from ..services.audit import log_event
from ..services.update_management import Observation, observe
from ..services.background import run_blocking
from ..services.hosts import repository_result, record_package_update_check, record_reboot_check
from ..services.jobs import CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT, claim_queued_job_for_agent, create_job_with_runs
from ..services.cve_maintenance import finish_cve_reboot, stage_cve_reboot
from ..services.package_manager import inventory_package_manager, package_version_comparator

router = APIRouter(prefix="/agent", tags=["agent"], dependencies=[Depends(require_agent_token_dep)])


def _preferred_reported_ip(ip_addresses: list[str] | None) -> str | None:
    for raw in ip_addresses or []:
        try:
            ip = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            continue
        return str(ip)
    return None


def _audit_unknown_agent(db: Session, request: Request, agent_id: str, action: str) -> None:
    try:
        log_event(
            db,
            action="agent.unknown",
            actor=None,
            request=request,
            target_type="agent",
            target_id=agent_id,
            meta={"agent_action": action},
        )
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass


def _audit_agent_ip_change(
    db: Session,
    request: Request,
    *,
    agent_id: str,
    old_ip: str | None,
    new_ip: str | None,
    reported_ip: str | None,
    client_ip: str | None,
) -> None:
    if not old_ip or not new_ip or old_ip == new_ip:
        return
    log_event(
        db,
        action="agent.ip.changed",
        actor=None,
        request=request,
        target_type="agent",
        target_id=agent_id,
        meta={
            "old_ip": old_ip,
            "new_ip": new_ip,
            "reported_ip": reported_ip,
            "client_ip": client_ip,
            "auth_kind": getattr(request.state, "agent_auth_kind", "shared"),
        },
    )


def _ensure_agent_identity(request: Request, agent_id: str) -> None:
    auth_kind = getattr(request.state, "agent_auth_kind", "shared")
    auth_agent_id = getattr(request.state, "agent_auth_agent_id", None)
    if auth_kind == "per_agent" and auth_agent_id != agent_id:
        raise HTTPException(403, "agent token does not match agent_id")


def _issue_agent_token(host: Host) -> str:
    token = secrets.token_urlsafe(32)
    host.agent_token_hash = hash_agent_token(token)
    return token


@router.post("/register")
def agent_register(payload: AgentRegister, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    host = db.execute(select(Host).where(Host.agent_id == payload.agent_id)).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    client_ip = get_client_ip(request)
    reported_ip = _preferred_reported_ip(payload.ip_addresses)
    host_ip = reported_ip or client_ip

    if not host:
        host_data = {
            "agent_id": payload.agent_id,
            "hostname": payload.hostname,
            "fqdn": payload.fqdn,
            "os_id": payload.os_id,
            "os_version": payload.os_version,
            "kernel": payload.kernel,
            "virtual_machine": payload.virtual_machine,
            "agent_version": payload.agent_version,
            "agent_update_key": payload.agent_update_key,
            "labels": payload.labels or {},
            "last_seen": now,
        }
        if host_ip and hasattr(Host, "ip_address"):
            host_data["ip_address"] = host_ip
        host = Host(**host_data)
        db.add(host)
    else:
        if (
            getattr(request.state, "agent_auth_kind", "shared") == "shared"
            and (getattr(host, "agent_token_hash", None) or "").strip()
            and not bool(getattr(settings, "agent_shared_token_allow_rebind", True))
        ):
            raise HTTPException(403, "existing agent requires per-agent token")

        host.hostname = payload.hostname
        host.fqdn = payload.fqdn
        if host_ip and hasattr(host, "ip_address"):
            _audit_agent_ip_change(
                db,
                request,
                agent_id=payload.agent_id,
                old_ip=host.ip_address,
                new_ip=host_ip,
                reported_ip=reported_ip,
                client_ip=client_ip,
            )
            host.ip_address = host_ip
        host.os_id = payload.os_id
        host.os_version = payload.os_version
        host.kernel = payload.kernel
        if payload.virtual_machine is not None:
            host.virtual_machine = payload.virtual_machine
        if payload.agent_version:
            host.agent_version = payload.agent_version
        host.agent_update_key = payload.agent_update_key

        # Preserve UI-managed metadata (e.g. role/env) when agent re-registers without labels.
        existing_labels = dict(host.labels or {}) if isinstance(host.labels, dict) else {}
        incoming_labels = payload.labels or {}
        if incoming_labels:
            merged_labels = dict(existing_labels)
            merged_labels.update(incoming_labels)
            host.labels = merged_labels
        else:
            host.labels = existing_labels

        host.last_seen = now

    agent_token = None
    if getattr(request.state, "agent_auth_kind", "shared") == "shared":
        agent_token = _issue_agent_token(host)

    # Use the durable queue so discovery also works without an active UI request.
    pending_users = db.execute(
        select(JobRun.id).join(Job, Job.id == JobRun.job_id).where(
            JobRun.agent_id == payload.agent_id,
            Job.job_type == "query-users",
            JobRun.status.in_(("queued", "running")),
        ).limit(1)
    ).scalar_one_or_none()
    if pending_users is None:
        create_job_with_runs(
            db=db, job_type="query-users", payload={"source": "agent-registration"},
            agent_ids=[payload.agent_id], created_by="system", commit=False,
        )

    db.commit()
    body = {"ok": True}
    if agent_token:
        body["agent_token"] = agent_token
    return body


@router.post("/heartbeat")
def agent_heartbeat(
    request: Request,
    agent_id: str,
    agent_version: str | None = None,
    db: Session = Depends(get_db),
):
    _ensure_agent_identity(request, agent_id)
    host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
    if not host:
        _audit_unknown_agent(db, request, agent_id, "heartbeat")
        raise HTTPException(404, "unknown agent")

    client_ip = get_client_ip(request)
    if client_ip and hasattr(host, "ip_address") and not host.ip_address:
        host.ip_address = client_ip

    if agent_version:
        host.agent_version = agent_version

    host.last_seen = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True}


@router.post("/inventory/packages")
def agent_inventory_packages(payload: PackagesInventory, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    # Serialize replacement snapshots for this host, including concurrent retries.
    host = db.scalar(select(Host).where(Host.agent_id == payload.agent_id).with_for_update())
    if not host:
        _audit_unknown_agent(db, request, payload.agent_id, "inventory_packages")
        raise HTTPException(404, "unknown agent")

    collected_at = datetime.fromtimestamp(payload.collected_at_unix, tz=timezone.utc)
    try:
        manager = inventory_package_manager(host.os_id, payload.manager)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    compare_versions = package_version_comparator(manager)
    packages: dict[tuple[str, str], tuple[str, str | None, str | None]] = {}
    for package in payload.packages:
        name = package.get("name")
        version = package.get("version")
        arch = package.get("arch") or "amd64"
        if not all(isinstance(value, str) and value for value in (name, version, arch)):
            continue
        if manager == "rpm" and name == "gpg-pubkey":
            continue  # RPM represents imported package-signing keys as entries in its database.
        key = (name, arch)
        previous = packages.get(key)
        # Inventory has one row per package and architecture; RPM can retain several versions.
        if previous is None or compare_versions(version, previous[0]) > 0:
            source, source_version = package.get("source_name"), package.get("source_version")
            if manager != "dpkg" or not all(isinstance(value, str) and 0 < len(value) <= 255
                                            for value in (source, source_version)):
                source, source_version = None, None
            packages[key] = (version, source, source_version)

    db.execute(delete(HostPackage).where(HostPackage.host_id == host.id))
    db.execute(delete(HostCVEStatus).where(HostCVEStatus.host_id == host.id))
    db.add_all(
        HostPackage(
            host_id=host.id, name=name, arch=arch, version=version, manager=manager, collected_at=collected_at,
            source_name=source, source_version=source_version,
        )
        for (name, arch), (version, source, source_version) in packages.items()
    )

    host.last_seen = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "packages": len(packages)}


@router.post("/inventory/patch-history")
def agent_inventory_patch_history(payload: PatchHistoryInventory, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    host = db.scalar(select(Host).where(Host.agent_id == payload.agent_id))
    if not host:
        _audit_unknown_agent(db, request, payload.agent_id, "inventory_patch_history")
        raise HTTPException(404, "unknown agent")
    record_cve_patch_evidence(db, host, payload)
    db.commit()
    return {"ok": True}


@router.post("/inventory/package-history")
def agent_inventory_package_history(payload: PackageHistoryInventory, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    host = db.scalar(select(Host).where(Host.agent_id == payload.agent_id))
    if not host:
        _audit_unknown_agent(db, request, payload.agent_id, "inventory_package_history")
        raise HTTPException(404, "unknown agent")
    record_package_history(db, host, payload)
    db.commit()
    return {"ok": True}


@router.post("/inventory/package-updates")
def agent_inventory_package_updates(payload: PackageUpdatesInventory, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    host = db.scalar(select(Host).where(Host.agent_id == payload.agent_id).with_for_update())
    if not host:
        _audit_unknown_agent(db, request, payload.agent_id, "inventory_package_updates")
        raise HTTPException(404, "unknown agent")

    checked_at = datetime.fromtimestamp(payload.checked_at_unix, tz=timezone.utc)

    if not record_package_update_check(host, checked_at, payload.reboot_required, payload.reboot_check):
        db.commit()
        return {"ok": True, "updates": len(payload.updates), "checked_at": checked_at.isoformat()}

    db.execute(delete(HostPackageUpdate).where(HostPackageUpdate.host_id == host.id))

    # Dedupe + sanitize package names coming from agents.
    # Some apt frontends can emit lines like "WARNING:" which should not become package rows.
    seen: set[str] = set()
    for u in payload.updates:
        name = (u.name or "").strip()
        if not name:
            continue
        if name.upper().startswith("WARNING"):
            continue
        # Basic allowlist: dpkg package names are typically [a-z0-9][a-z0-9+.-]+
        # Keep it permissive but exclude obviously bad tokens.
        if any(ch.isspace() for ch in name) or name.endswith(":"):
            continue

        if name in seen:
            continue
        seen.add(name)

        db.add(
            HostPackageUpdate(
                host_id=host.id,
                name=name,
                installed_version=u.installed_version,
                candidate_version=u.candidate_version,
                is_security=bool(getattr(u, "is_security", None) or False),
                update_available=True,
                checked_at=checked_at,
            )
        )

    host.last_seen = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "updates": len(payload.updates), "checked_at": checked_at.isoformat()}


def _claim_next_agent_job(agent_id: str, request: Request, *, touch_host: bool = False, job_key: str | None = None):
    """Own a short DB session inside the worker; return only the job payload."""
    with SessionLocal() as db:
        if touch_host:
            host = db.execute(select(Host).where(Host.agent_id == agent_id)).scalar_one_or_none()
            if not host:
                _audit_unknown_agent(db, request, agent_id, "next_job")
                raise HTTPException(404, "unknown agent")
            host.last_seen = datetime.now(timezone.utc)
            db.commit()

        if job_key:
            claimed = claim_queued_job_for_agent(db, agent_id, job_key=job_key)
            if claimed is not None:
                return claimed
        return claim_queued_job_for_agent(db, agent_id)


@router.get("/next-job")
async def agent_next_job(agent_id: str, request: Request):
    _ensure_agent_identity(request, agent_id)

    # Durable DB queue first. This survives process restarts and works without
    # relying on the in-memory dispatcher.
    claimed = await run_blocking(_claim_next_agent_job, agent_id, request, touch_host=True)
    if claimed is not None:
        return {"job": claimed}

    # No queued DB work right now. Wait for the in-memory wake-up signal used by
    # active long-poll requests, then claim from DB again so the database remains
    # the source of truth.
    wake = await dispatcher.pop_job(agent_id, timeout=settings.agent_poll_timeout_seconds)
    if wake is not None:
        # A restarted agent may still have an abandoned long poll. Do not claim
        # durable work on a connection that can no longer receive the response.
        if hasattr(request, "is_disconnected") and await request.is_disconnected():
            return {"job": None}
        job_key = str((wake or {}).get("job_id") or "").strip() or None
        claimed = await run_blocking(_claim_next_agent_job, agent_id, request, job_key=job_key)
        if claimed is not None:
            return {"job": claimed}

    return {"job": None}


@router.post("/job-event")
def agent_job_event(payload: JobEvent, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    job = db.execute(select(Job).where(Job.job_key == payload.job_id)).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "unknown job")

    run = db.execute(
        select(JobRun).where(JobRun.job_id == job.id, JobRun.agent_id == payload.agent_id).with_for_update()
    ).scalar_one_or_none()
    if not run:
        _audit_unknown_agent(db, request, payload.agent_id, "job_event_unknown_run")
        raise HTTPException(404, "unknown job run")

    expected_nonce = (getattr(run, "job_nonce", None) or "").strip()
    if expected_nonce and payload.job_nonce != expected_nonce:
        try:
            log_event(
                db,
                action="agent.job_event.invalid_nonce",
                actor=None,
                request=request,
                target_type="job_run",
                target_id=payload.job_id,
                meta={"agent_id": payload.agent_id, "status": payload.status},
            )
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
        raise HTTPException(403, "invalid job nonce")

    if payload.status not in ("running", "success", "failed"):
        raise HTTPException(400, "invalid status")
    # A retry gets a fresh nonce. Delayed/duplicate messages from this completed
    # attempt must not reopen it or overwrite its result and cached inventory.
    if run.status in ("success", "failed") or run.recovery_state in ("checking", "restoring", "review"):
        return {"ok": True}

    now = datetime.now(timezone.utc)
    if payload.status == "running":
        run.status = "running"
        run.started_at = run.started_at or now
    elif payload.status in ("success", "failed"):
        run.status = payload.status
        run.finished_at = now
        run.exit_code = payload.exit_code
        run.stdout = payload.stdout
        run.stderr = payload.stderr
        run.error = payload.error
    else:
        raise HTTPException(400, "invalid status")

    host = db.execute(select(Host).where(Host.agent_id == payload.agent_id)).scalar_one_or_none()
    if host:
        host.last_seen = now

    if host and payload.status == "success" and job.job_type == "security-baseline":
        from ..services.baseline import save_sample
        save_sample(db, host, run, now)

    # Persist successful user discovery even when no browser is waiting for it.
    # A malformed result must preserve the previous snapshot and job completion.
    if host and payload.status == "success" and job.job_type == "query-users" and payload.stdout:
        try:
            with db.begin_nested():
                users = json.loads(payload.stdout)["users"]
                if not isinstance(users, list):
                    raise ValueError("users must be a list")
                rows = []
                for item in users:
                    username = item["username"]
                    if not isinstance(username, str) or not username.strip():
                        raise ValueError("invalid username")
                    rows.append(HostUser(
                        host_id=host.id, username=username.strip(),
                        uid=int(item["uid"]) if item.get("uid") is not None else None,
                        gid=int(item["gid"]) if item.get("gid") is not None else None,
                        home=(item.get("home") or "")[:512],
                        shell=(item.get("shell") or "")[:128],
                        has_sudo=bool(item.get("has_sudo", False)),
                        is_locked=bool(item.get("is_locked", False)),
                    ))
                db.execute(delete(HostUser).where(HostUser.host_id == host.id))
                db.add_all(rows)
                db.flush()
        except Exception:
            # Roll back only the optional snapshot savepoint.
            pass

    # Persist CVE check results (best-effort)
    if payload.status in ("success", "failed") and job.job_type == "cve-check" and payload.stdout:
        try:
            with db.begin_nested():

                host = db.execute(select(Host).where(Host.agent_id == payload.agent_id)).scalar_one_or_none()
                if host:
                    data = json.loads(payload.stdout or "{}")
                    cve = str(data.get("cve") or job.payload.get("cve") or "").strip().upper()
                    if cve:
                        affected = bool(data.get("affected") or False)
                        summary = (str(data.get("summary") or "") or "").strip() or None
                        raw = (str(data.get("raw") or "") or "").strip() or None

                        row = db.execute(
                            select(HostCVEStatus).where(HostCVEStatus.host_id == host.id, HostCVEStatus.cve == cve)
                        ).scalar_one_or_none()
                        if not row:
                            row = HostCVEStatus(host_id=host.id, cve=cve)
                            db.add(row)

                        row.affected = affected
                        row.summary = summary
                        row.raw = raw
                        row.checked_at = now
        except Exception:
            # The savepoint preserves the job result and the previous cache on failure.
            pass

    auto_patch_result = None
    if host and job.job_type == CVE_AUTO_PATCH and payload.status in ("success", "failed") and payload.stdout:
        try:
            auto_patch_result = CVEAutoPatchResult.model_validate_json(payload.stdout)
        except ValueError:
            pass  # An older agent may not support this job type.
        else:
            run.result = auto_patch_result.model_dump(mode="json")
            related = set(job.payload.get("related_cves", []))
            if related:
                confirmed = related.intersection(auto_patch_result.verified_cves)
                if auto_patch_result.outcome == "applied" and auto_patch_result.packages:
                    recorded = set(db.scalars(select(VerifiedRelatedFix.cve).where(VerifiedRelatedFix.run_id == run.id)))
                    for cve in confirmed - recorded:
                        db.add(VerifiedRelatedFix(run_id=run.id, cve=cve))
                if confirmed != related and run.status == "success":
                    run.status, run.error = "failed", "Some grouped CVEs could not be verified"
            stage_cve_reboot(job, run, auto_patch_result)
            if auto_patch_result.reboot_check:
                db.flush()
                db.refresh(host, with_for_update=True)
                record_reboot_check(host, auto_patch_result.reboot_check)

    if (job.job_type == "dist-upgrade" and (job.payload or {}).get("reboot_if_needed")
            and payload.status in ("success", "failed") and payload.patch_maintenance):
        result = payload.patch_maintenance
        run.result = result.model_dump(mode="json")
        stage_cve_reboot(job, run, result)
        if host is not None and result.reboot_check:
            db.flush()
            db.refresh(host, with_for_update=True)
            record_reboot_check(host, result.reboot_check)

    if job.job_type == CVE_MAINTENANCE_REBOOT and payload.status in ("success", "failed"):
        confirmation = None
        if payload.stdout:
            try:
                confirmation = CVEMaintenanceRebootResult.model_validate_json(payload.stdout)
            except ValueError:
                pass
        if run.status == "success" and (
            confirmation is None or confirmation.boot_id == job.payload["previous_boot_id"]
            or confirmation.unavailable_services or confirmation.reboot_check.reboot_required is True
        ):
            run.status, run.error = "failed", "The agent did not confirm a healthy boot"
        finish_cve_reboot(db, job, run, confirmation.model_dump(mode="json") if confirmation else None)
        if host is not None and confirmation is not None and confirmation.boot_id != job.payload["previous_boot_id"]:
            db.flush()
            db.refresh(host, with_for_update=True)
            record_reboot_check(host, confirmation.reboot_check)

    # Package upgrades change installed versions and may resolve CVEs. Invalidate stale
    # host CVE results immediately and queue inventory so package snapshots catch up.
    if (payload.status == "success" and job.job_type in (
        "pkg-upgrade", "cve-upgrade", "pkg-install", "pkg-reinstall", "dist-upgrade", "pkg-autoremove",
        CVE_MAINTENANCE_REBOOT,
    ) and run.status == "success") or (auto_patch_result and auto_patch_result.outcome == "applied"):
        try:
            with db.begin_nested():
                host = db.execute(select(Host).where(Host.agent_id == payload.agent_id)).scalar_one_or_none()
                if host:
                    db.execute(delete(HostCVEStatus).where(HostCVEStatus.host_id == host.id))

                    # Avoid enqueueing duplicate refreshes if one is already pending/running for this host.
                    existing_refresh = (
                        db.execute(
                            select(JobRun)
                            .join(Job, Job.id == JobRun.job_id)
                            .where(
                                Job.job_type == "inventory-now",
                                JobRun.agent_id == payload.agent_id,
                                JobRun.status.in_(("queued", "running")),
                            )
                            .limit(1)
                        )
                        .scalar_one_or_none()
                    )
                    if not existing_refresh:
                        create_job_with_runs(
                            db=db,
                            job_type="inventory-now",
                            payload={"reason": f"post-{job.job_type}", "source_job_id": job.job_key},
                            agent_ids=[payload.agent_id],
                            commit=False,
                            created_by=job.created_by,
                        )
        except Exception:
            # best-effort cache invalidation/refresh scheduling
            pass

    # A cached inventory must never turn a failed refresh green.
    if host and payload.status in ("success", "failed") and job.job_type in ("query-pkg-updates", "query-rpm-cves"):
        if payload.status == "failed" or (job.payload or {}).get("refresh") or job.job_type == "query-rpm-cves":
            started = run.started_at or now
            stamp = (started if started.tzinfo else started.replace(tzinfo=timezone.utc)).timestamp()
            if stamp >= (host.repository_check or {}).get("time", 0):
                state = repository_result(f"{payload.error} {payload.stderr} {payload.stdout}") if payload.status == "failed" else "current"
                host.repository_check = {"state": state, "time": stamp}

    # Persist package update availability cache when an update-check job completes
    if payload.status == "success" and job.job_type == "query-pkg-updates" and payload.stdout:
        try:
            with db.begin_nested():
                host = db.scalar(
                    select(Host).where(Host.agent_id == payload.agent_id).with_for_update()
                    .execution_options(populate_existing=True)
                )
                data = json.loads(payload.stdout)
                checked_at_str = data.get("checked_at")
                try:
                    checked_at = datetime.fromisoformat(checked_at_str.replace("Z", "+00:00")) if checked_at_str else now
                except (AttributeError, ValueError):
                    checked_at = now
                reboot_required = data.get("reboot_required")
                reboot_check = RebootCheck.model_validate(data["reboot_check"]) if data.get("reboot_check") else None
                if host and record_package_update_check(host, checked_at, reboot_required, reboot_check):
                    updates = data.get("updates", []) or []
                    db.execute(delete(HostPackageUpdate).where(HostPackageUpdate.host_id == host.id))
                    for u in updates:
                        if not isinstance(u, dict):
                            continue
                        name = str(u.get("name") or "").strip()
                        if not name:
                            continue
                        db.add(
                            HostPackageUpdate(
                                host_id=host.id,
                                name=name,
                                installed_version=u.get("installed_version"),
                                candidate_version=u.get("candidate_version"),
                                is_security=bool(u.get("is_security") or False),
                                update_available=True,
                                checked_at=checked_at,
                            )
                        )
        except Exception:
            # The savepoint preserves the job result and the previous cache on failure.
            pass

    if host and payload.status == "success" and job.job_type == "check-reboot" and payload.stdout:
        try:
            check = RebootCheck.model_validate_json(payload.stdout)
        except ValueError:
            pass  # Legacy agents did not send a check timestamp.
        else:
            db.flush()
            db.refresh(host, with_for_update=True)
            record_reboot_check(host, check)

    # Persist a lightweight metrics snapshot when a metrics job completes
    if payload.status == "success" and job.job_type == "query-metrics" and payload.stdout:
        try:
            with db.begin_nested():

                host = db.execute(select(Host).where(Host.agent_id == payload.agent_id)).scalar_one_or_none()
                if host:
                    data = json.loads(payload.stdout or "{}")
                    metrics = data.get("metrics") if isinstance(data, dict) else None
                    if isinstance(metrics, dict):
                        cpu = metrics.get("cpu") if isinstance(metrics.get("cpu"), dict) else {}
                        disk = metrics.get("disk_usage") if isinstance(metrics.get("disk_usage"), dict) else {}
                        mem = metrics.get("memory") if isinstance(metrics.get("memory"), dict) else {}

                        snap = HostMetricsSnapshot(
                            agent_id=payload.agent_id,
                            disk_percent_used=str(disk.get("percent_used")) if disk.get("percent_used") is not None else None,
                            mem_percent_used=str(mem.get("percent_used")) if mem.get("percent_used") is not None else None,
                            load_1min=str(cpu.get("load_1min")) if cpu.get("load_1min") is not None else None,
                            vcpus=int(cpu.get("vcpus")) if cpu.get("vcpus") is not None else None,
                        )
                        db.add(snap)

                        if cpu.get("load_1min") is not None:
                            db.add(
                                HostLoadMetric(
                                    agent_id=payload.agent_id,
                                    load_1min=str(cpu.get("load_1min")),
                                    load_5min=str(cpu.get("load_5min")),
                                    load_15min=str(cpu.get("load_15min")),
                                )
                            )

                        # Retention: keep last 7 days
                        cutoff = datetime.now(timezone.utc) - timedelta(days=7)
                        db.execute(
                            delete(HostLoadMetric).where(
                                HostLoadMetric.agent_id == payload.agent_id,
                                HostLoadMetric.recorded_at < cutoff,
                            )
                        )
                        db.execute(
                            delete(HostMetricsSnapshot).where(
                                HostMetricsSnapshot.agent_id == payload.agent_id,
                                HostMetricsSnapshot.recorded_at < cutoff,
                            )
                        )
        except Exception:
            # The savepoint preserves the job result and the previous cache on failure.
            pass

    # Do not publish success or release a rollout wave before the independent probe.
    if run.status == "success" and run.recovery_state == "ready":
        run.status, run.finished_at = "running", None
        run.recovery_state, run.recovery_at = "checking", now
    db.commit()
    return {"ok": True}


@router.post("/update-management")
def report_update_management(payload: Observation, request: Request, db: Session = Depends(get_db)):
    _ensure_agent_identity(request, payload.agent_id)
    if (request.url.scheme != "https" or not getattr(request.state, "agent_hmac_verified", False)
            or getattr(request.state, "agent_auth_kind", None) != "per_agent"):
        raise HTTPException(403, "Use per-agent authentication")
    host = db.scalar(select(Host).where(Host.agent_id == payload.agent_id).with_for_update())
    if not host:
        raise HTTPException(404, "Unknown agent")
    return observe(db, host, payload, datetime.now(timezone.utc))
