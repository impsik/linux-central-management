"""One durable state machine per watch/host. The agent always re-plans before installing."""
import asyncio
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import logging
import re
from uuid import UUID

import httpx
from sqlalchemy import select

from ..config import settings
from ..db import SessionLocal
from ..models import AppUser, CVEPackage, CVEPatchPolicy, CVEWatch, Host, Job, JobRun
from .audit import log_event
from .background import run_blocking
from .cve_maintenance import PATCH_JOB_TYPES
from .cve_patch_history import snapshot_cve_targets
from .cve_patch_policy import PICKUP_WINDOW, next_nightly_run, utc
from .hosts import is_host_online
from .jobs import CVE_AUTO_PATCH, CVE_MAINTENANCE_REBOOT, create_job_with_runs
from .maintenance import maintenance_window_end, is_action_guarded, next_maintenance_window_start
from .policy_rules import exception_for
from .rbac import is_admin
from .watch_alerts import deliver
from .watch_feeds import evidence

logger = logging.getLogger(__name__)
CHECK = "cve-watch-check"
PROBE_STATES = {"awaiting_advisory", "awaiting_vendor", "awaiting_repository", "available",
                "not_affected", "resolved", "reboot_required"}


def excluded(policy, aid, cve, now):
    return bool(policy and (aid in policy.excluded_agent_ids or cve in policy.excluded_cves
                            or exception_for(policy.options, aid, cve, now)))


def authorized(db, watch, aid, now):
    if not watch or not watch.enabled or settings.cve_patch_policy_scan_seconds <= 0:
        return False
    if watch.config["mode"] == "notify" or aid not in watch.config["agent_ids"]:
        return False
    owner = db.get(AppUser, watch.owner_id) if watch.owner_id else None
    return bool(owner and owner.is_active and is_admin(owner)
                and not excluded(db.get(CVEPatchPolicy, 1), aid, watch.cve, now))


def window_end(policy, now):
    if settings.maintenance_window_enabled:
        return maintenance_window_end(now)
    if not policy:
        return None
    start = next_nightly_run(now - PICKUP_WINDOW, policy.timezone, policy.night_time)
    return start + PICKUP_WINDOW if start <= now else None


def claim_allowed(db, job, aid, now):
    if job.job_type == CVE_MAINTENANCE_REBOOT and job.payload.get("source_patch_jobs") and "reboot_revision" in job.payload:
        from .cve_maintenance import reboot_claim_allowed
        return reboot_claim_allowed(db, job, aid, now)
    watch = db.get(CVEWatch, UUID(job.payload["watch_id"]))
    if not authorized(db, watch, aid, now):
        return False
    if job.job_type != CVE_AUTO_PATCH or watch.config["mode"] == "window" or (
            settings.maintenance_window_enabled and is_action_guarded(CVE_AUTO_PATCH)):
        return bool(window_end(db.get(CVEPatchPolicy, 1), now))
    return True


def set_state(row, state, detail, now):
    if row.get("state") != state:
        event = {"time": now.isoformat(), "state": state, "detail": detail[:300]}
        row["history"] = [*row.get("history", [])[-49:], event]
    row.update(state=state, detail=detail[:300])


def queue(db, watch, host, row, feed, now, owner, install=False, cutoff=None):
    aid = host.agent_id
    data = {"watch_id": str(watch.id), "watch": feed, "cve": watch.cve}
    if install:
        from .reboot_plan import critical_evidence
        if critical_evidence(db, host, watch.cve, now):
            data["critical_hosts"] = [aid]
        data.update(run_before_unix=int((cutoff or now + timedelta(minutes=15)).timestamp()),
                    reboot_if_needed=True, watch_reboot_owner_id=str(owner.id),
                    host_snapshots=snapshot_cve_targets(db, [aid]))
    job = create_job_with_runs(db=db, job_type=CVE_AUTO_PATCH if install else CHECK, payload=data,
                               agent_ids=[aid], created_by=owner.username, commit=False)
    row["job"] = job.job_key
    if install:
        row["patch_job"] = job.job_key
        set_state(row, "queued", "Vendor and repository checks passed", now)
        log_event(db, action="cve_watch.patch_queued", actor=owner, target_type="job",
                  target_id=job.job_key, meta={"cve": watch.cve, "agent_id": aid})
    elif not row.get("state"):
        set_state(row, "checking", "Checking installed packages", now)


def process(db, watch, row, host, owner, policy, now, feeds):
    aid = host.agent_id
    row.update(hostname=host.hostname, os=f"{host.os_id} {host.os_version}")
    if not row.get("job"):
        match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", host.agent_version or "")
        if not match or tuple(map(int, match.groups())) < (2, 8, 0):
            set_state(row, "agent_update_required", "Requires agent 2.8.0 or later", now)
            return
        if not is_host_online(host, now):
            set_state(row, "offline", "Will retry when online", now)
            return
        key = (host.os_id, host.os_version)
        if key not in feeds:
            feeds[key] = None
            feeds[key] = evidence(watch.cve, *key)
        feed = feeds[key]
        if feed is None:
            raise ValueError("Vendor data unavailable")
        row["source"] = {"ubuntu": "Ubuntu Security", "debian": "Debian Security Tracker"}.get(host.os_id, "DNF updateinfo")
        if host.os_id == "ubuntu":
            row["notices"] = feed.get("notices", [])
            row["oval"] = bool(db.scalar(select(CVEPackage.cve_id).where(
                CVEPackage.release == feed["release"], CVEPackage.cve_id == watch.cve,
                CVEPackage.status == "released").limit(1)))
        queue(db, watch, host, row, feed, now, owner)
        return
    pair = db.execute(select(Job, JobRun).join(JobRun, JobRun.job_id == Job.id).where(
        Job.job_key == row["job"], JobRun.agent_id == aid)).first()
    if not pair:
        row.pop("job")
        set_state(row, "failed", "Run no longer available, rechecking", now)
        return
    job, run = pair
    if run.recovery_state and run.recovery_state != "committed" and run.status not in ("running", "queued"):
        if run.recovery_state in ("restored", "review"):
            row.pop("job")
            row["review_required"] = True
            set_state(row, "failed", "Recovery needs review before another automatic install", now)
        else:
            set_state(row, "verifying", "Waiting for recovery checks", now)
        return
    if run.status in ("running", "queued"):
        if job.job_type == CVE_AUTO_PATCH and run.status == "running":
            set_state(row, "installing", "Applying verified update", now)
        return
    row.pop("job")
    row["checked_at"] = utc(run.finished_at or now).isoformat()
    result = run.result or {}
    if job.job_type == CVE_AUTO_PATCH:
        if result.get("installed_at"):
            row["installed_at"] = result["installed_at"]
            row["installed_packages"] = result.get("packages", [])
            row["services"] = result.get("restarted_services", [])
            row["health_ok"] = result.get("health_ok")
        reboot = (result.get("maintenance_reboot") or {}).get("status")
        if reboot in ("pending", "queued"):
            row["job"] = job.job_key
            set_state(row, "reboot_required", "Awaiting verified maintenance reboot", now)
            return
        if reboot and reboot != "verified":
            set_state(row, "failed", "Maintenance reboot " + reboot, now)
            return
        if run.status == "success" and result.get("outcome") == "applied" and result.get("health_ok"):
            set_state(row, "verifying", "Rechecking installed packages and active kernel", now)
            row["next"] = now.isoformat()
            return
        if run.status == "success" and result.get("outcome") == "awaiting_fix":
            set_state(row, "awaiting_repository", "Candidate changed before install", now)
            return
    if run.status != "success" or job.job_type != CHECK:
        set_state(row, "failed", (run.error or "Result could not be verified")[:300], now)
        return
    probe = json.loads(run.stdout or "{}")
    state = probe["state"]
    if state not in PROBE_STATES:
        raise ValueError("invalid agent state")
    feed = job.payload.get("watch") or {}
    row.update(sources=feed.get("sources", {}), assessment_sources=feed.get("assessment_sources", []),
               critical=feed.get("critical", False))
    row.update(kernel=str(probe.get("kernel", ""))[:120],
               packages=[str(p)[:200] for p in (probe.get("packages") or [])[:100]])
    if row.get("review_required"):
        set_state(row, "failed", "Recovery needs review before another automatic install", now)
        return
    if state == "resolved" and row.get("health_ok") is False:
        state, probe["detail"] = "failed", "Installed but service health check failed"
    if state == "available":
        from .reboot_plan import critical_evidence
        row["critical"] = row["critical"] or critical_evidence(db, host, watch.cve, now)
    if state == "awaiting_vendor":
        probe["detail"] = "Source package match only · exposure not confirmed"
    set_state(row, state, str(probe["detail"]), now)
    if state != "available" or watch.config["mode"] == "notify":
        return
    from .update_management import automatic_blocked
    if automatic_blocked(host):
        set_state(row, "available", "Automatic installation blocked by host update management", now)
        return
    if utc(job.created_at) < now - timedelta(minutes=15):
        row["next"] = now.isoformat()
        return
    cutoff = None
    if watch.config["mode"] == "window" or (settings.maintenance_window_enabled and is_action_guarded(CVE_AUTO_PATCH)):
        cutoff = window_end(policy, now)
        if not cutoff or cutoff <= now + timedelta(minutes=1):
            set_state(row, "scheduled", "Waiting for maintenance window", now)
            start = next_maintenance_window_start(now)
            if not settings.maintenance_window_enabled and policy:
                start = next_nightly_run(now, policy.timezone, policy.night_time)
            if start:
                row["next"] = min(start, now + timedelta(minutes=watch.config["minutes"])).isoformat()
            return
    if not authorized(db, watch, aid, now) or not is_host_online(host, now):
        return
    db.scalar(select(Host.id).where(Host.agent_id == aid).with_for_update())
    if db.scalar(select(JobRun.id).join(Job, JobRun.job_id == Job.id).where(JobRun.agent_id == aid,
                 Job.job_type.in_(PATCH_JOB_TYPES), JobRun.status.in_(("running", "queued"))).limit(1)):
        set_state(row, "waiting", "Another package operation is active", now)
        row["next"] = (now + timedelta(minutes=1)).isoformat()
        return
    queue(db, watch, host, row, job.payload["watch"], now, owner, True, cutoff)


def advance(db, watch, now):
    owner = db.get(AppUser, watch.owner_id) if watch.owner_id else None
    if not owner or not owner.is_active or not is_admin(owner):
        watch.enabled = False
        return
    policy = db.get(CVEPatchPolicy, 1)
    states = deepcopy(watch.states)
    feeds = {}
    interval = timedelta(minutes=watch.config["minutes"])
    wake = now + interval
    hosts = {h.agent_id: h for h in db.scalars(select(Host).where(Host.agent_id.in_(watch.config["agent_ids"])))}
    for aid in sorted(watch.config["agent_ids"]):
        row = states.setdefault(aid, {})
        if row.get("next") and datetime.fromisoformat(row["next"]) > now:
            wake = min(wake, datetime.fromisoformat(row["next"]))
            continue
        row["next"] = (now + interval).isoformat()
        if aid not in hosts or excluded(policy, aid, watch.cve, now):
            set_state(row, "excluded", "Removed host or policy exception", now)
            continue
        try:
            process(db, watch, row, hosts[aid], owner, policy, now, feeds)
        except (ValueError, KeyError, TypeError, AttributeError, OSError, httpx.HTTPError):
            logger.warning("Watch data unavailable for %s on %s", watch.cve, aid)
            set_state(row, "failed", "Vendor data or agent response unavailable", now)
        if row.get("job"):
            delay = 30 if row.get("state") == "reboot_required" else 5
            row["next"] = (now + timedelta(seconds=delay)).isoformat()
        elif row.get("state") == "failed":
            row["next"] = (now + min(interval, timedelta(minutes=5))).isoformat()
        wake = min(wake, datetime.fromisoformat(row["next"]))
    watch.next_at = wake
    watch.states = states
    return Counter(row["state"] for row in states.values() if row.get("state"))


def tick():
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        watch = db.scalar(select(CVEWatch).where(CVEWatch.enabled.is_(True), CVEWatch.next_at <= now)
                          .order_by(CVEWatch.next_at).limit(1).with_for_update(skip_locked=True))
        if not watch:
            return False
        previous = {aid: r.get("state") for aid, r in watch.states.items()}
        counts = advance(db, watch, now)
        channels, cve = watch.config["channels"], watch.cve
        changed = any(row.get("state") not in ("checking", "verifying") and previous.get(aid) != row.get("state")
                      for aid, row in watch.states.items())
        db.commit()
    if changed and counts:
        for channel in channels:
            try:
                deliver([channel], cve, counts)
            except Exception:
                logger.warning("Watch notification failed for %s via %s", cve, channel)
    return True


async def watch_loop(stop):
    while not stop.is_set():
        try:
            if await run_blocking(tick):
                continue
        except Exception:
            logger.exception("CVE watch iteration failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
        except asyncio.TimeoutError:
            pass
