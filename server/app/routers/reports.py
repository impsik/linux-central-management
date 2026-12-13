from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..services.hosts import repository_health
from ..db import SessionLocal, get_db
from ..deps import require_ui_user
from ..models import Host, HostPackageUpdate, HostUser, Job, JobRun
from ..services.cve_patch_history import CVE_ID, list_cve_patch_history
from ..services.package_history import PACKAGE_HISTORY_EXPORT_LIMIT, PackageHistoryFilters, list_package_history
from ..services.cve_reporting import collect_high_severity_findings, merge_findings_by_package
from ..services.db_utils import transaction
from ..services.audit import log_event
from ..services.firewall_edit import RuleEdit, describe_rules, replace_rule
from ..services.hosts import is_host_online, package_update_check_state, reboot_state
from ..services.background import run_blocking
from ..services.jobs import build_agent_job_payload, create_job_with_runs, push_job_to_agents
from ..services.json_utils import loads_or
from ..services.rbac import permissions_for
from ..services.user_scopes import is_host_visible_to_user

router = APIRouter(prefix="/reports", tags=["reports"])

ALLOWED_SORT = {
    "hostname": "hostname",
    "agent_id": "agent_id",
    "os_version": "os_version",
    "kernel": "kernel",
    "updates": "updates",
    "security_updates": "security_updates",
    "last_seen": "last_seen",
}

ALLOWED_CVE_SORT = {
    "severity": "severity",
    "hostname": "hostname",
    "package_name": "package_name",
    "cve_id": "cve_id",
}


class UserPresenceActionRequest(BaseModel):
    username: str
    agent_ids: list[str] | None = None


class ServicePresenceActionRequest(BaseModel):
    service_name: str
    agent_ids: list[str] | None = None


class FirewallRuleSelection(BaseModel):
    backend: str
    raw: str
    id: str = ""
    zone: str = ""


class FirewallFleetActionRequest(BaseModel):
    rules_by_agent: dict[str, list[FirewallRuleSelection]] | None = None
    agent_ids: list[str] | None = None
    port: int | None = None
    protocol: str | None = "tcp"
    source: str | None = None
    service: str | None = None


def _normalize_firewall_action(action: str, payload: FirewallFleetActionRequest) -> dict:
    action_norm = (action or "").strip().lower()
    if action_norm not in ("allow", "deny", "delete", "enable", "disable", "delete-rules"):
        raise HTTPException(400, "Invalid action. Must be allow, deny, delete, delete-rules, enable, or disable.")
    if action_norm == "delete-rules":
        selections = payload.rules_by_agent or {}
        if not selections or set(selections) != set(payload.agent_ids or []):
            raise HTTPException(400, "Select rules for each requested host")
        if sum(len(rules) for rules in selections.values()) > 500:
            raise HTTPException(400, "Select at most 500 rules per operation")
        for rules in selections.values():
            if not rules or len(rules) > 100:
                raise HTTPException(400, "Select between 1 and 100 rules per host")
            for rule in rules:
                if (
                    rule.backend not in ("ufw", "firewalld") or not rule.raw.strip()
                    or len(rule.raw) > 4096 or len(rule.id) > 80 or len(rule.zone) > 64
                ):
                    raise HTTPException(400, "Invalid firewall rule selection")
        return {
            "action": action_norm,
            "rules_by_agent": {aid: [r.model_dump() for r in rules] for aid, rules in selections.items()},
        }
    if action_norm in ("enable", "disable"):
        # Changing firewall state does not create or modify a specific rule.
        return {"action": action_norm}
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
        "action": action_norm,
        "port": int(port or 0),
        "protocol": protocol,
        "source": source,
        "service": service,
    }


async def _wait_for_job_runs(
    *,
    job_id,
    agent_ids: list[str],
    timeout_s: float,
    poll_interval_s: float = 0.5,
) -> list[JobRun]:
    wanted = sorted({str(a) for a in agent_ids if str(a).strip()})
    def read_runs():
        with SessionLocal() as db:
            rows = db.execute(
                select(JobRun).where(JobRun.job_id == job_id, JobRun.agent_id.in_(wanted))
            ).scalars().all()
            for row in rows:
                db.expunge(row)
            return rows

    start = time.monotonic()
    while time.monotonic() - start < timeout_s:
        rows = await run_blocking(read_runs)
        if len([row for row in rows if row.status in ("success", "failed")]) >= len(wanted):
            return rows
        await asyncio.sleep(poll_interval_s)
    return await run_blocking(read_runs)


def _visible_online_hosts(
    *,
    db: Session,
    user,
    agent_ids: list[str] | None = None,
    max_hosts: int = 200,
) -> tuple[list[Host], list[str]]:
    now = datetime.now(timezone.utc)
    requested = {str(a).strip() for a in (agent_ids or []) if str(a).strip()}
    stmt = select(Host).order_by(Host.hostname.asc(), Host.agent_id.asc())
    if requested:
        stmt = stmt.where(Host.agent_id.in_(requested))
    hosts = db.execute(stmt.limit(max_hosts)).scalars().all()

    visible_online: list[Host] = []
    skipped_offline: list[str] = []
    for h in hosts:
        if not is_host_visible_to_user(db, user, h):
            continue
        if is_host_online(h, now):
            visible_online.append(h)
        else:
            skipped_offline.append(h.agent_id)
    return visible_online, skipped_offline


async def _refresh_user_presence_live(
    *,
    db: Session,
    user,
    username: str,
    exact: bool,
    agent_ids: list[str] | None = None,
    max_hosts: int = 120,
) -> dict:
    hosts, skipped_offline = _visible_online_hosts(db=db, user=user, agent_ids=agent_ids, max_hosts=max_hosts)
    if not hosts:
        return {"scanned_hosts": 0, "failed_hosts": 0, "skipped_offline": skipped_offline}

    targets = [h.agent_id for h in hosts]
    host_by_agent = {h.agent_id: h for h in hosts}
    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-users",
            payload={"source": "user-presence-live-refresh", "username": username, "exact": exact},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-users"},
    )

    runs = await _wait_for_job_runs(job_id=created.job.id, agent_ids=targets, timeout_s=20, poll_interval_s=0.5)
    failed_hosts = 0
    for run in runs:
        if run.status != "success" or not run.stdout:
            failed_hosts += 1
            continue
        h = host_by_agent.get(run.agent_id)
        if not h:
            continue
        data = loads_or(run.stdout, {})
        users = data.get("users") or []
        with transaction(db):
            db.execute(delete(HostUser).where(HostUser.host_id == h.id))
            for item in users:
                uname = str(item.get("username") or "").strip()
                if not uname:
                    continue
                db.add(
                    HostUser(
                        host_id=h.id,
                        username=uname,
                        uid=(int(item.get("uid")) if str(item.get("uid") or "").isdigit() else None),
                        gid=(int(item.get("gid")) if str(item.get("gid") or "").isdigit() else None),
                        home=(item.get("home") or "")[:512],
                        shell=(item.get("shell") or "")[:128],
                        has_sudo=bool(item.get("has_sudo", False)),
                        is_locked=bool(item.get("is_locked", False)),
                    )
                )

    return {"scanned_hosts": len(hosts), "failed_hosts": failed_hosts, "skipped_offline": skipped_offline}


def _user_presence_rows(
    *,
    db: Session,
    user,
    username: str,
    exact: bool = True,
    online_only: bool = False,
    limit: int = 500,
    offset: int = 0,
) -> tuple[int, list[dict]]:
    u = (username or "").strip()
    if not u:
        raise HTTPException(400, "username is required")
    if limit < 1:
        limit = 1
    if limit > 5000:
        limit = 5000
    if offset < 0:
        offset = 0

    if exact:
        stmt = (
            select(HostUser, Host)
            .join(Host, Host.id == HostUser.host_id)
            .where(func.lower(HostUser.username) == u.lower())
            .order_by(Host.hostname.asc(), Host.agent_id.asc())
            .limit(5000)
        )
    else:
        stmt = (
            select(HostUser, Host)
            .join(Host, Host.id == HostUser.host_id)
            .where(func.lower(HostUser.username).like(f"%{u.lower()}%"))
            .order_by(Host.hostname.asc(), Host.agent_id.asc())
            .limit(5000)
        )

    rows: list[dict] = []
    now = datetime.now(timezone.utc)
    for hu, h in db.execute(stmt).all():
        if not is_host_visible_to_user(db, user, h):
            continue
        host_online = is_host_online(h, now)
        if online_only and not host_online:
            continue
        rows.append(
            {
                "agent_id": h.agent_id,
                "hostname": h.hostname,
                "fqdn": h.fqdn,
                "ip_address": h.ip_address,
                "os_id": h.os_id,
                "os_version": h.os_version,
                "labels": h.labels or {},
                "last_seen": h.last_seen,
                "is_online": host_online,
                "username": hu.username,
                "uid": hu.uid,
                "gid": hu.gid,
                "home": hu.home,
                "shell": hu.shell,
                "has_sudo": bool(getattr(hu, "has_sudo", False)),
                "is_locked": bool(getattr(hu, "is_locked", False)),
                "user_last_seen": hu.last_seen,
            }
        )

    total = len(rows)
    return total, rows[offset:offset + limit]


@router.get("/hosts-updates")
def hosts_updates_report(
    only_pending: bool = True,
    online_only: bool = False,
    sort: str = "security_updates",
    order: str = "desc",
    limit: int = 500,
    offset: int = 0,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    """Report: per-host counts of pending updates.

    Returns one row per host with:
      - total pending updates count
      - security pending updates count

    Sorting is server-side.
    """

    if limit < 1:
        limit = 1
    if limit > 5000:
        limit = 5000
    if offset < 0:
        offset = 0

    sort = (sort or "").strip()
    order = (order or "").strip().lower()
    if sort not in ALLOWED_SORT:
        raise HTTPException(400, f"invalid sort (allowed: {', '.join(sorted(ALLOWED_SORT))})")
    if order not in ("asc", "desc"):
        raise HTTPException(400, "invalid order (asc|desc)")

    now = datetime.now(timezone.utc)
    grace_s = int(getattr(settings, "agent_online_grace_seconds", 10) or 10)
    online_cutoff = now.timestamp() - grace_s

    updates_total = func.coalesce(
        func.sum(case((HostPackageUpdate.update_available == True, 1), else_=0)),  # noqa: E712
        0,
    ).label("updates")
    updates_security = func.coalesce(
        func.sum(
            case(
                (
                    (HostPackageUpdate.update_available == True) & (HostPackageUpdate.is_security == True),  # noqa: E712
                    1,
                ),
                else_=0,
            )
        ),
        0,
    ).label("security_updates")

    q = (
        select(
            Host.agent_id,
            Host.hostname,
            Host.fqdn,
            Host.ip_address,
            Host.os_id,
            Host.os_version,
            Host.kernel,
            Host.agent_version,
            Host.labels,
            Host.last_seen,
            Host.reboot_required,
            Host.reboot_status_known,
            Host.reboot_checked_at,
            Host.repository_check,
            Host.package_updates_checked_at,
            updates_total,
            updates_security,
        )
        .select_from(Host)
        .outerjoin(HostPackageUpdate, HostPackageUpdate.host_id == Host.id)
        .group_by(Host.id)
    )

    if online_only:
        q = q.where(Host.last_seen.is_not(None), func.extract("epoch", Host.last_seen) >= online_cutoff)

    if only_pending:
        q = q.having(updates_total > 0)

    sort_col_map = {
        "hostname": Host.hostname,
        "agent_id": Host.agent_id,
        "os_version": Host.os_version,
        "kernel": Host.kernel,
        "updates": updates_total,
        "security_updates": updates_security,
        "last_seen": Host.last_seen,
    }
    col = sort_col_map[sort]
    q = q.order_by(col.asc() if order == "asc" else col.desc(), Host.agent_id.asc())

    all_rows = db.execute(q).all()
    visible_rows = [
        r for r in all_rows
        if is_host_visible_to_user(db, user, SimpleNamespace(labels=r.labels or {}))
    ]
    total = len(visible_rows)
    rows = visible_rows[offset:offset + limit]

    items = []
    for r in rows:
        is_online = False
        if r.last_seen is not None:
            try:
                is_online = float(r.last_seen.timestamp()) >= online_cutoff
            except Exception:
                is_online = False

        items.append(
            {
                "agent_id": r.agent_id,
                "hostname": r.hostname,
                "fqdn": r.fqdn,
                "ip_address": r.ip_address,
                "os_id": r.os_id,
                "os_version": r.os_version,
                "kernel": r.kernel,
                "agent_version": getattr(r, "agent_version", None),
                "labels": r.labels or {},
                "last_seen": r.last_seen,
                "is_online": is_online,
                "reboot_required": bool(getattr(r, "reboot_required", False)),
                "reboot_state": reboot_state(r),
                "reboot_checked_at": r.reboot_checked_at,
                "updates_checked_at": r.package_updates_checked_at,
                "repository": repository_health(r, now),
                "update_check_state": ("stale" if repository_health(r, now)["state"] not in ("unknown", "current")
                                       else package_update_check_state(r.package_updates_checked_at, now)),
                "updates": int(r.updates or 0),
                "security_updates": int(r.security_updates or 0),
            }
        )

    return {
        "ts": now.isoformat(),
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@router.get("/cve-patch-history")
def cve_patch_history(
    cve: str = Query(default="", max_length=64),
    host: str = Query(default="", max_length=255),
    distribution: str = Query(default="", max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    cve = cve.strip().upper()
    if cve and not CVE_ID.fullmatch(cve):
        raise HTTPException(400, "Enter a CVE ID such as CVE-2026-66046")
    return list_cve_patch_history(db, user, cve, limit=limit, offset=offset, host=host, distribution=distribution)


class PackageHistoryPage(PackageHistoryFilters):
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


@router.get("/package-history")
def package_history(
    filters: Annotated[PackageHistoryPage, Query()],
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    return {**list_package_history(db, user, filters, limit=filters.limit, offset=filters.offset),
            "export_limit": PACKAGE_HISTORY_EXPORT_LIMIT}


@router.get("/cve-high-severity")
def cve_high_severity_report(
    min_severity: float = 7.0,
    sort: str = "severity",
    order: str = "desc",
    limit: int = 500,
    offset: int = 0,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    if limit < 1:
        limit = 1
    if limit > 5000:
        limit = 5000
    if offset < 0:
        offset = 0

    sort = (sort or "severity").strip()
    order = (order or "desc").strip().lower()
    if sort not in ALLOWED_CVE_SORT:
        raise HTTPException(400, f"invalid sort (allowed: {', '.join(sorted(ALLOWED_CVE_SORT))})")
    if order not in ("asc", "desc"):
        raise HTTPException(400, "invalid order (asc|desc)")

    findings = collect_high_severity_findings(db, min_severity=float(min_severity))
    package_findings = merge_findings_by_package(findings)
    host_ids = {item.host_id for item in package_findings}
    hosts = db.execute(select(Host).where(Host.id.in_(host_ids))).scalars().all() if host_ids else []
    visible_host_ids = {host.id for host in hosts if is_host_visible_to_user(db, user, host)}
    visible = [item for item in package_findings if item.host_id in visible_host_ids]

    reverse = order == "desc"
    key_map = {
        "severity": lambda item: (item.severity, item.hostname, item.package_name, item.cve_ids[0] if item.cve_ids else ""),
        "hostname": lambda item: (item.hostname, item.severity, item.package_name, item.cve_ids[0] if item.cve_ids else ""),
        "package_name": lambda item: (item.package_name, item.severity, item.hostname, item.cve_ids[0] if item.cve_ids else ""),
        "cve_id": lambda item: (item.cve_ids[0] if item.cve_ids else "", item.severity, item.hostname, item.package_name),
    }
    visible.sort(key=key_map[sort], reverse=reverse)

    total = len(visible)
    rows = visible[offset:offset + limit]

    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "min_severity": float(min_severity),
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "agent_id": item.agent_id,
                "hostname": item.hostname,
                "package_name": item.package_name,
                "installed_version": item.installed_version,
                "candidate_version": item.candidate_version,
                "candidate_fixes": item.candidate_fixes,
                "fixed_version": item.fixed_version,
                "cve_id": item.cve_ids[0] if item.cve_ids else None,
                "cve_ids": list(item.cve_ids),
                "cve_count": item.cve_count,
                "severity": item.severity,
                "release": item.release,
            }
            for item in rows
        ],
    }


@router.get("/user-presence")
async def user_presence_report(
    username: str,
    exact: bool = True,
    online_only: bool = False,
    live_scan: bool = False,
    agent_ids: list[str] | None = Query(None),
    limit: int = 500,
    offset: int = 0,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    live = None
    if live_scan:
        live = await _refresh_user_presence_live(
            db=db,
            user=user,
            username=username,
            exact=exact,
            agent_ids=agent_ids,
        )

    total, rows = _user_presence_rows(
        db=db,
        user=user,
        username=username,
        exact=exact,
        online_only=online_only,
        limit=limit,
        offset=offset,
    )
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "username": (username or "").strip(),
        "exact": bool(exact),
        "online_only": bool(online_only),
        "live_scan": bool(live_scan),
        "live": live,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": rows,
    }


@router.get("/service-presence")
async def service_presence_report(
    service_name: str,
    exact: bool = True,
    max_hosts: int = Query(200, ge=1, le=500),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    service_query = (service_name or "").strip()
    if not service_query:
        raise HTTPException(400, "service_name is required")
    service_query_norm = service_query.removesuffix(".service").lower()

    hosts, skipped_offline = _visible_online_hosts(db=db, user=user, max_hosts=max_hosts)
    targets = [h.agent_id for h in hosts]
    if not targets:
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "service_name": service_query,
            "exact": bool(exact),
            "total": 0,
            "items": [],
            "scanned_hosts": 0,
            "skipped_offline": skipped_offline,
            "failed_hosts": [],
        }

    host_by_agent = {h.agent_id: h for h in hosts}
    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-services",
            payload={"source": "service-presence", "service_name": service_query, "exact": exact},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-services"},
    )

    runs = await _wait_for_job_runs(job_id=created.job.id, agent_ids=targets, timeout_s=25, poll_interval_s=0.5)
    failed_hosts: list[str] = []
    items: list[dict] = []
    for run in runs:
        if run.status != "success" or not run.stdout:
            failed_hosts.append(run.agent_id)
            continue
        h = host_by_agent.get(run.agent_id)
        if not h:
            continue
        data = loads_or(run.stdout, {})
        for svc in data.get("services") or []:
            name = str(svc.get("name") or "").strip()
            if not name:
                continue
            name_norm = name.removesuffix(".service").lower()
            if exact and name_norm != service_query_norm:
                continue
            if (not exact) and service_query_norm not in name_norm:
                continue
            items.append(
                {
                    "agent_id": h.agent_id,
                    "hostname": h.hostname,
                    "fqdn": h.fqdn,
                    "ip_address": h.ip_address,
                    "os_id": h.os_id,
                    "os_version": h.os_version,
                    "labels": h.labels or {},
                    "last_seen": h.last_seen,
                    "is_online": True,
                    "service_name": name,
                    "status": str(svc.get("status") or ""),
                    "enabled": bool(svc.get("enabled", False)),
                    "unit_file_state": str(svc.get("unit_file_state") or ""),
                    "socket_unit_file_state": str(svc.get("socket_unit_file_state") or ""),
                    "can_enable": svc.get("can_enable") if isinstance(svc.get("can_enable"), bool) else None,
                    "can_disable": svc.get("can_disable") if isinstance(svc.get("can_disable"), bool) else None,
                    "description": str(svc.get("description") or ""),
                }
            )

    items.sort(key=lambda it: (str(it.get("hostname") or it.get("agent_id") or ""), str(it.get("service_name") or "")))
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "service_name": service_query,
        "exact": bool(exact),
        "total": len(items),
        "items": items,
        "scanned_hosts": len(targets),
        "skipped_offline": skipped_offline,
        "failed_hosts": sorted(failed_hosts),
    }


@router.post("/service-presence/{action}")
async def service_presence_action(
    action: str,
    payload: ServicePresenceActionRequest,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage services")

    action_norm = (action or "").strip().lower()
    if action_norm not in ("start", "stop", "disable", "enable"):
        raise HTTPException(400, "Invalid action. Must be start, stop, disable, or enable.")

    service_name = (payload.service_name or "").strip()
    if not service_name:
        raise HTTPException(400, "service_name is required")

    requested = sorted({str(a).strip() for a in (payload.agent_ids or []) if str(a).strip()})
    if not requested:
        raise HTTPException(400, "agent_ids is required")

    hosts, skipped_offline = _visible_online_hosts(db=db, user=user, agent_ids=requested, max_hosts=500)
    targets = sorted({h.agent_id for h in hosts})
    unknown_or_unavailable = sorted(set(requested) - set(targets) - set(skipped_offline))
    if not targets:
        raise HTTPException(400, "No online matching hosts selected for this service action")

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="service-control",
            payload={"service_name": service_name, "action": action_norm, "source": "service-presence"},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": "service-control",
            "service_name": service_name,
            "action": action_norm,
        },
    )

    with transaction(db):
        log_event(
            db,
            action=f"reports.service_presence.{action_norm}",
            actor=user,
            request=request,
            target_type="service",
            target_name=service_name,
            meta={
                "job_id": created.job_key,
                "target_count": len(targets),
                "offline_agent_ids": skipped_offline,
                "unknown_or_unavailable_agent_ids": unknown_or_unavailable,
            },
        )

    return {
        "job_id": created.job_key,
        "action": action_norm,
        "service_name": service_name,
        "targets": targets,
        "skipped_offline": sorted(skipped_offline),
        "unknown_or_unavailable": unknown_or_unavailable,
    }


@router.get("/firewall-rules")
async def firewall_rules_report(
    max_hosts: int = Query(200, ge=1, le=500),
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    hosts, skipped_offline = _visible_online_hosts(db=db, user=user, max_hosts=max_hosts)
    return await _scan_firewalls(db, hosts, skipped_offline)


async def _scan_firewalls(db, hosts, skipped_offline):
    targets = [h.agent_id for h in hosts]
    if not targets:
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "items": [],
            "scanned_hosts": 0,
            "skipped_offline": skipped_offline,
            "failed_hosts": [],
        }

    host_by_agent = {h.agent_id: h for h in hosts}
    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="query-firewall",
            payload={"source": "firewall-rules"},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {"job_id": created.job_key, "type": "query-firewall"},
    )

    runs = await _wait_for_job_runs(job_id=created.job.id, agent_ids=targets, timeout_s=25, poll_interval_s=0.5)
    failed_hosts: list[str] = []
    items: list[dict] = []
    for run in runs:
        h = host_by_agent.get(run.agent_id)
        if not h:
            continue
        if run.status != "success" or not run.stdout:
            failed_hosts.append(run.agent_id)
            continue
        data = describe_rules(loads_or(run.stdout, {}))
        rules = data.get("rules") if isinstance(data, dict) else []
        items.append(
            {
                "agent_id": h.agent_id,
                "hostname": h.hostname,
                "fqdn": h.fqdn,
                "ip_address": h.ip_address,
                "os_id": h.os_id,
                "os_version": h.os_version,
                "labels": h.labels or {},
                "last_seen": h.last_seen,
                "is_online": True,
                "backend": str(data.get("backend") or ""),
                "status": str(data.get("status") or ""),
                "zone": str(data.get("zone") or ""),
                "rules_scope": str(data.get("rules_scope") or "running"),
                "notice": str(data.get("notice") or ""),
                "rules": rules if isinstance(rules, list) else [],
            }
        )

    items.sort(key=lambda it: str(it.get("hostname") or it.get("agent_id") or ""))
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "items": items,
        "scanned_hosts": len(targets),
        "skipped_offline": skipped_offline,
        "failed_hosts": sorted(failed_hosts),
    }


@router.post("/firewall-rules/{action}")
async def firewall_rules_action(
    action: str,
    payload: FirewallFleetActionRequest,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    result, _ = await _queue_firewall_action(action, payload, request, db, user)
    return result


async def _queue_firewall_action(action, payload, request, db, user, trial_id=None):
    perms = permissions_for(user)
    if not perms.get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage firewall rules")

    rule = _normalize_firewall_action(action, payload)
    requested = sorted({str(a).strip() for a in (payload.agent_ids or []) if str(a).strip()})
    if not requested:
        raise HTTPException(400, "agent_ids is required")

    hosts, skipped_offline = _visible_online_hosts(db=db, user=user, agent_ids=requested, max_hosts=500)
    targets = sorted({h.agent_id for h in hosts})
    unknown_or_unavailable = sorted(set(requested) - set(targets) - set(skipped_offline))
    if not targets:
        raise HTTPException(400, "No online matching hosts selected for this firewall action")

    if rule["action"] == "delete-rules":
        rule["rules_by_agent"] = {aid: rule["rules_by_agent"][aid] for aid in targets}

    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type="firewall-control",
            payload={**rule, "source_context": "firewall-rules", **({"trial_id": trial_id} if trial_id else {})},
            agent_ids=targets, created_by=user.username,
            commit=False,
        )

    run_job_id = created.job.id
    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid),
    )

    if rule["action"] in ("enable", "disable"):
        target_name = rule["action"]
    elif rule["action"] == "delete-rules":
        target_name = "selected rules"
    else:
        target_name = rule.get("service") or f"{rule.get('port')}/{rule.get('protocol')}"

    with transaction(db):
        log_event(
            db,
            action=f"reports.firewall_rules.{rule['action']}",
            actor=user,
            request=request,
            target_type="firewall" if rule["action"] in ("enable", "disable") else "firewall_rule",
            target_name=target_name,
            meta={
                "job_id": created.job_key,
                "target_count": len(targets),
                "offline_agent_ids": skipped_offline,
                "unknown_or_unavailable_agent_ids": unknown_or_unavailable,
            },
        )

    return {
        "job_id": created.job_key,
        "action": rule["action"],
        "rule": rule,
        "targets": targets,
        "skipped_offline": sorted(skipped_offline),
        "unknown_or_unavailable": unknown_or_unavailable,
    }, run_job_id


@router.post("/firewall-rules/{agent_id}/edit")
async def edit_firewall_rule(
    agent_id: str, payload: RuleEdit, request: Request,
    db: Session = Depends(get_db), user=Depends(require_ui_user),
):
    if not permissions_for(user).get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage firewall rules")

    async def scan():
        hosts, _ = _visible_online_hosts(db=db, user=user, agent_ids=[agent_id])
        if len(hosts) != 1 or hosts[0].agent_id != agent_id:
            raise HTTPException(404, "Online host not found")
        report = await _scan_firewalls(db, hosts, [])
        if not report["items"]:
            raise HTTPException(503, "Could not read the current firewall rules.")
        return report["items"][0]

    trial_id = None
    expires_ms = None

    async def apply(action, fields):
        nonlocal trial_id, expires_ms
        if action == "delete-rules":
            fields = {"rules_by_agent": {agent_id: [fields]}}
        change = FirewallFleetActionRequest(agent_ids=[agent_id], **fields)
        # Reuse the same visibility checks, audit events and durable jobs as fleet actions.
        job, run_job_id = await _queue_firewall_action(action, change, request, db, user, trial_id)
        runs = await _wait_for_job_runs(job_id=run_job_id, agent_ids=[agent_id], timeout_s=65)
        if not runs or runs[0].status not in ("failed", "success"):
            raise HTTPException(504, f"Firewall job {job['job_id']} may still be running.")
        if runs[0].status != "success":
            raise HTTPException(409, runs[0].error or "Firewall change failed.")

        trial = loads_or(runs[0].stdout, {})
        trial_id = trial_id or job["job_id"]
        if trial.get("trial_id") != trial_id or not trial.get("expires_ms"):
            raise HTTPException(409, "Agent did not confirm the rollback timer.")
        expires_ms = trial["expires_ms"]

    await replace_rule(payload, scan, apply)
    return {"message": "Rule verified. Confirm access to keep it.", "trial_id": trial_id, "expires_ms": expires_ms}


@router.post("/firewall-rules/{agent_id}/trials/{trial_id}/{decision}")
async def decide_firewall_trial(
    agent_id: str, trial_id: str, decision: str, request: Request,
    db: Session = Depends(get_db), user=Depends(require_ui_user),
):
    if not permissions_for(user).get("can_manage_services"):
        raise HTTPException(403, "Insufficient permissions to manage firewall rules")
    if decision not in ("confirm", "rollback"):
        raise HTTPException(400, "Invalid firewall decision")
    hosts, _ = _visible_online_hosts(db=db, user=user, agent_ids=[agent_id])
    original = db.scalar(select(Job).join(JobRun, Job.id == JobRun.job_id).where(
        Job.job_key == trial_id, Job.job_type == "firewall-control", Job.created_by == user.username,
        JobRun.agent_id == agent_id, JobRun.status == "success",
    ))
    if (len(hosts) != 1 or hosts[0].agent_id != agent_id or not original
            or original.payload.get("trial_id") or original.payload.get("action") in ("confirm", "rollback")):
        raise HTTPException(404, "Firewall change not found on this online host")
    # The agent owns the deadline. A stale, reordered or duplicate decision
    # cannot commit a different trial on the same host.
    with transaction(db):
        created = create_job_with_runs(
            db=db, job_type="firewall-control", agent_ids=[agent_id], created_by=user.username,
            payload={"action": decision, "trial_id": trial_id}, commit=False,
        )
        log_event(db, action=f"reports.firewall_rules.{decision}", actor=user, request=request,
                  target_type="firewall", target_name=agent_id,
                  meta={"job_id": created.job_key, "trial_id": trial_id})
    await push_job_to_agents(agent_ids=[agent_id],
                             job_payload_builder=lambda aid: build_agent_job_payload(created.job, aid))
    runs = await _wait_for_job_runs(job_id=created.job.id, agent_ids=[agent_id], timeout_s=45)
    if not runs or runs[0].status not in ("success", "failed"):
        raise HTTPException(504, "No response from the agent. Scan again to check the firewall.")
    if runs[0].status != "success":
        raise HTTPException(409, runs[0].error or "Firewall decision rejected")
    return {"message": runs[0].stdout, "job_id": created.job_key}


@router.post("/user-presence/{action}")
async def user_presence_action(
    action: str,
    payload: UserPresenceActionRequest,
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_ui_user),
):
    perms = permissions_for(user)
    if not perms.get("can_lock_users"):
        raise HTTPException(403, "Insufficient permissions to lock or unlock users")

    action_norm = (action or "").strip().lower()
    if action_norm not in ("lock", "unlock"):
        raise HTTPException(400, "Invalid action. Must be lock or unlock.")

    username = (payload.username or "").strip()
    if not username:
        raise HTTPException(400, "username is required")
    if username.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_-]+", username):
        raise HTTPException(400, "Invalid username")
    if username == "root":
        raise HTTPException(400, "Cannot lock or unlock the root account")

    requested = {str(a).strip() for a in (payload.agent_ids or []) if str(a).strip()}
    if not requested and perms["role"] != "admin":
        raise HTTPException(400, "Select at least one host")

    total, rows = _user_presence_rows(
        db=db,
        user=user,
        username=username,
        exact=True,
        online_only=False,
        limit=5000,
        offset=0,
    )

    rows = [row for row in rows if row["username"] == username]
    matched_agent_ids = {str(r["agent_id"]) for r in rows if r.get("agent_id")}
    if requested:
        unknown = sorted(requested - matched_agent_ids)
        target_rows = [r for r in rows if str(r.get("agent_id") or "") in requested]
    else:
        unknown = []
        target_rows = list(rows)

    offline = sorted({str(r["agent_id"]) for r in target_rows if not r.get("is_online")})
    targets = sorted({str(r["agent_id"]) for r in target_rows if r.get("is_online")})
    if not targets:
        raise HTTPException(400, "No online matching hosts found for this user")

    job_type = "user-lock" if action_norm == "lock" else "user-unlock"
    with transaction(db):
        created = create_job_with_runs(
            db=db,
            job_type=job_type,
            payload={"username": username, "action": action_norm, "source": "user-presence"},
            agent_ids=targets,
            commit=False,
        )

    await push_job_to_agents(
        agent_ids=targets,
        job_payload_builder=lambda aid: {
            "job_id": created.job_key,
            "type": job_type,
            "service_name": username,
        },
    )

    with transaction(db):
        log_event(
            db,
            action=f"reports.user_presence.{action_norm}",
            actor=user,
            request=request,
            target_type="system_user",
            target_name=username,
            meta={
                "job_id": created.job_key,
                "target_count": len(targets),
                "matched_count": total,
                "offline_agent_ids": offline,
                "unknown_or_unmatched_agent_ids": unknown,
            },
        )

    return {
        "job_id": created.job_key,
        "action": action_norm,
        "username": username,
        "targets": targets,
        "skipped_offline": offline,
        "unknown_or_unmatched": unknown,
    }
