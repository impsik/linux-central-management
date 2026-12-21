"""Fixed agent probes. No remote command parameters and no changes to guest policy."""
from datetime import datetime, timedelta, timezone
import json
import re

from sqlalchemy import delete, func, select

from ..models import BaselineException, BaselineSample, Host, Job, JobRun
from .audit import log_event
from .hosts import is_host_online
from .jobs import create_job_with_runs
from .rbac import is_admin
from .user_scopes import get_user_scope_selectors, selector_matches_labels

JOB = "security-baseline"
CHECKS = {
    "root_login": "SSH root login disabled",
    "ssh_password": "SSH password authentication disabled",
    "firewall": "UFW or firewalld active",
    "automatic_updates": "Native automatic package installation active",
    "audit": "Audit daemon active",
    "time_sync": "System clock synchronized",
}


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def save_sample(db, host, run, now):
    try:
        data = json.loads(run.stdout or "") if len(run.stdout or "") <= 2048 else None
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or set(data) != set(CHECKS) or any(
            v not in ("pass", "fail", "unknown") for v in data.values()):
        run.status, run.exit_code, run.error, run.stdout = "failed", 1, "Invalid security baseline report", None
        return
    db.execute(delete(BaselineSample).where(BaselineSample.host_id == host.id,
                       BaselineSample.observed_at < now - timedelta(days=30)))
    db.add(BaselineSample(host_id=host.id, run_id=run.id, observed_at=now, checks=data))


def eligible(host):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", host.agent_version or "")
    return bool(match and tuple(map(int, match.groups())) >= (1, 7, 0))


def visible_hosts(db, user):
    hosts = list(db.scalars(select(Host).order_by(Host.hostname, Host.agent_id)))
    if is_admin(user):
        return hosts
    selectors = get_user_scope_selectors(db, user)
    return [h for h in hosts if user.username and (
        str((h.labels or {}).get("owner", "")).strip() == user.username
        or any(selector_matches_labels(s, h.labels or {}) for s in selectors))]


def pending_scans(db):
    return set(db.scalars(select(JobRun.agent_id).join(Job).where(
        Job.job_type == JOB, JobRun.status.in_(("running", "queued")))))


def queue(db, now, agent=None, actor=None, request=None):
    query = select(Host).order_by(Host.agent_id)
    if agent is not None:
        query = query.where(Host.agent_id == agent)
    hosts = list(db.scalars(query.with_for_update()))
    pending = pending_scans(db)
    targets = [h.agent_id for h in hosts if h.agent_id not in pending and
               eligible(h) and is_host_online(h, now)]
    if not targets:
        return None, []
    job = create_job_with_runs(db=db, job_type=JOB, agent_ids=targets, payload={},
                               created_by=actor.username if actor else "scheduler", commit=False)
    log_event(db, action="baseline.scan", actor=actor, request=request, target_type="job",
              target_id=job.job_key, meta={"count": len(targets)})
    return job.job_key, targets


def last_failures(db, agents):
    return dict(db.execute(select(JobRun.agent_id, func.max(JobRun.finished_at)).join(Job)
        .where(Job.job_type == JOB, JobRun.status == "failed", JobRun.finished_at.is_not(None), JobRun.agent_id.in_(agents))
        .group_by(JobRun.agent_id)).all())


def overview(db, user, now):
    hosts = visible_hosts(db, user)
    ids = [h.id for h in hosts]
    pending = pending_scans(db)
    failures = last_failures(db, [h.agent_id for h in hosts])
    records, daily, exceptions = {}, {}, {}
    for exc in db.scalars(select(BaselineException).where(
            BaselineException.host_id.in_(ids), BaselineException.until > now)):
        details = dict(until=utc(exc.until))
        if is_admin(user):
            details.update(reason=exc.reason, actor=exc.actor)
        exceptions.setdefault(exc.host_id, {})[exc.control] = details
    samples = db.scalars(select(BaselineSample).where(BaselineSample.host_id.in_(ids),
                         BaselineSample.observed_at >= now - timedelta(days=30))
                         .order_by(BaselineSample.observed_at.desc()))
    for sample in samples:
        day = utc(sample.observed_at).date().isoformat()
        values = daily.setdefault(day, {})
        if sample.host_id not in values:
            values[sample.host_id] = sum(v == "pass" for v in sample.checks.values())
        pair = records.setdefault(sample.host_id, [])
        if len(pair) < 2:
            pair.append(sample)
    rows = []
    for h in hosts:
        history = records.get(h.id, [])
        latest = history[0] if history else None
        failure = failures.get(h.agent_id)
        failed = bool(failure and (not latest or utc(failure) > utc(latest.observed_at)))
        fresh = latest and not failed and utc(latest.observed_at) > now - timedelta(hours=36)
        checks = latest.checks if fresh else dict.fromkeys(CHECKS, "unknown")
        rows.append(dict(agent=h.agent_id, host=h.hostname, ip=h.ip_address, os=f"{h.os_id} {h.os_version}",
                         online=is_host_online(h, now), supported=eligible(h), pending=h.agent_id in pending,
                         at=utc(latest.observed_at) if latest else None, failed=failed, stale=bool(latest and not fresh and not failed),
                         checks=checks, exceptions=exceptions.get(h.id, {}),
                         passed=sum(v == "pass" for v in checks.values()),
                         changed={k: history[1].checks[k] for k, v in checks.items()
                                  if fresh and len(history) > 1 and history[1].checks[k] != v}))
    trend = [dict(day=d, hosts=len(values), passed=sum(values.values()), total=len(values)*len(CHECKS))
             for d, values in sorted(daily.items())]
    return dict(rows=rows, schedule=schedule_info(db) if is_admin(user) else None, trend=trend, controls=CHECKS, admin=is_admin(user), at=now)


def schedule_info(db):
    from ..models import BaselineSchedule
    schedule = db.get(BaselineSchedule, 1)
    if not schedule:
        return {"hours": 0}
    return dict(hours=schedule.hours, targets=schedule.targets,
                next=utc(schedule.next_at) if schedule.next_at else None,
                last=utc(schedule.last_at) if schedule.last_at else None)


def tick(db, now):
    from ..models import BaselineSchedule
    row = db.scalar(select(BaselineSchedule).where(
        BaselineSchedule.id == 1, BaselineSchedule.hours > 0, BaselineSchedule.next_at <= now
    ).with_for_update(skip_locked=True))
    if not row:
        return None, []
    key, targets = queue(db, now)
    row.last_at, row.targets = now, len(targets)
    row.next_at = now + timedelta(hours=row.hours)
    db.execute(delete(BaselineSample).where(BaselineSample.observed_at < now - timedelta(days=30)))
    db.commit()
    return key, targets


async def monitor(stop):
    import asyncio
    import logging
    from ..db import SessionLocal
    from .background import run_blocking
    from .jobs import push_job_to_agents

    def execute():
        with SessionLocal() as db:
            return tick(db, datetime.now(timezone.utc))

    while not stop.is_set():
        # Start after a short grace period for DB and agent reconnects.
        try:
            await asyncio.wait_for(stop.wait(), 30)
            return
        except asyncio.TimeoutError:
            pass
        try:
            key, targets = await run_blocking(execute)
            if targets:
                await push_job_to_agents(agent_ids=targets, job_payload_builder=lambda aid: {"job_id": key})
        except Exception:
            logging.getLogger(__name__).exception("Security baseline scheduler failed")


def notifications(db, now, agents):
    if not agents:
        return []
    recent = select(BaselineSample.host_id, func.max(BaselineSample.observed_at).label("at")).group_by(
        BaselineSample.host_id).subquery()
    rows = db.execute(select(Host, BaselineSample).join(recent, recent.c.host_id == Host.id)
                      .join(BaselineSample, (BaselineSample.host_id == Host.id) &
                            (BaselineSample.observed_at == recent.c.at)).where(Host.agent_id.in_(agents)))
    exceptions = set(db.execute(select(BaselineException.host_id, BaselineException.control)
                                .where(BaselineException.until > now)).all())
    notices = []
    failures = last_failures(db, agents)
    for host, sample in rows:
        failure = failures.get(host.agent_id)
        if failure and utc(failure) > utc(sample.observed_at):
            continue
        failures.pop(host.agent_id, None)
        stale = utc(sample.observed_at) <= now - timedelta(hours=36)
        failed = [CHECKS[k] for k, v in sample.checks.items() if v == "fail" and (host.id, k) not in exceptions]
        if not stale and not failed:
            continue
        key = f"baseline:{sample.id}:{'stale' if stale else len(failed)}"
        notices.append(dict(id=key, dedupe_key=key, kind="baseline", severity="warn",
                            ts=utc(sample.observed_at).isoformat(),
                            title=f"{host.hostname} · " + ("Baseline overdue" if stale else f"{len(failed)} baseline failures"),
                            detail="Run a new Compliance scan." if stale else " · ".join(failed)))
    if failures:
        for host in db.scalars(select(Host).where(Host.agent_id.in_(list(failures)))):
            at = utc(failures[host.agent_id]).isoformat()
            key = f"baseline:{host.id}:failed:{at}"
            notices.append(dict(id=key, dedupe_key=key, kind="baseline", severity="warn", ts=at,
                                title=f"{host.hostname} · Baseline scan failed",
                                detail="Review the job log and run a new Compliance scan."))
    return notices
