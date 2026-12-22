"""Plan CVE repairs from host and distribution evidence."""
from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal
from ..models import PolicyAdvisory, AppUser, CronJob, CVEPackage, CVEPatchPolicy, Host, HostPackage, Job, JobRun
from .audit import log_event
from .background import run_blocking
from .cve_patch_history import CVE_ID
from .cve_reporting import collect_high_severity_findings
from .cve_schedule_cleanup import CLEANUP_REASON, reconcile_schedules
from .db_utils import transaction
from .distro_release import release_key_for_host
from .hosts import is_host_online
from .jobs import CVE_AUTO_PATCH, create_job_with_runs, fail_queued_cve_patches
from .maintenance import is_action_guarded, is_within_maintenance_window, next_maintenance_window_start
from .package_manager import package_manager_for_os
from .package_names import sanitize_package_list
from .policy_rules import evaluate, exception_for, weekday_start
from .rbac import is_admin

logger = logging.getLogger(__name__)

POLICY_ID = 1
RPM_DISCOVERY = "query-rpm-cves"
APT_REFRESH = "query-pkg-updates"
PICKUP_WINDOW = timedelta(hours=2)
DISCOVERY_INTERVAL = timedelta(minutes=30)
METADATA_MAX_AGE = timedelta(hours=1)
REPLAN_AFTER = timedelta(hours=24)
VENDOR_RISK = {"critical": 10.0, "important": 8.9, "high": 8.9, "moderate": 6.9,
               "medium": 6.9, "low": 3.9, "negligible": 0.1}
MAX_NEW_PROBE_TARGETS = 40
MAX_NEW_SCHEDULES = 20
MAX_REPORT_ROWS = 1000


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def next_nightly_run(now: datetime, timezone_name: str, night_time: str) -> datetime:
    zone = ZoneInfo(timezone_name)
    local = now.astimezone(zone)
    tod = time.fromisoformat(night_time)
    candidate = datetime.combine(local.date(), tod, tzinfo=zone).astimezone(timezone.utc)
    if candidate <= now:
        candidate = datetime.combine(local.date() + timedelta(days=1), tod, tzinfo=zone).astimezone(timezone.utc)
    return candidate


def next_policy_nightly_run(now: datetime, policy: CVEPatchPolicy) -> datetime:
    start = next_nightly_run(now, policy.timezone, policy.night_time)
    if is_action_guarded(CVE_AUTO_PATCH):
        return next_maintenance_window_start(start) or start
    return start


def lock_policy(db: Session) -> CVEPatchPolicy | None:
    return db.scalar(
        select(CVEPatchPolicy).where(CVEPatchPolicy.id == POLICY_ID)
        .with_for_update().execution_options(populate_existing=True)
    )


def pending_policy_filter():
    return (
        CronJob.action == CVE_AUTO_PATCH,
        CronJob.status == "scheduled",
        CronJob.payload["policy_revision"].as_integer().is_not(None),
    )


def job_cves(payload):
    return [payload.get("cve"), *payload.get("related_cves", [])]


def supports_grouping(version):
    parsed = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", version or "")
    return bool(parsed and tuple(map(int, parsed.groups())) >= (1, 0, 3))


def policy_schedule_evidence(policy: CVEPatchPolicy | None, crons: list[CronJob]) -> dict[str, str]:
    """Compare entire jobs with the latest scan. Missing evidence is not proof of installation."""
    report = (policy.report or {}) if policy else {}
    findings = report.get("findings", [])
    complete = (report.get("mode") == "apply" and report.get("generated_at")
                and not report.get("discovery_pending") and report.get("total") == len(findings))
    ready = {host["agent_id"] for host in report.get("hosts", []) if host.get("state") == "ready"}
    pairs = {(row["cve"], row["agent_id"]) for row in findings}
    evidence = {}
    for cron in crons:
        payload = cron.payload or {}
        if cron.action != CVE_AUTO_PATCH or cron.status != "scheduled" or not payload.get("policy_revision"):
            continue
        targets = set((cron.selector or {}).get("agent_ids", []))
        state = "unverified"
        if (complete and targets and targets <= ready and policy.revision == payload["policy_revision"]
                and payload.get("cve")):
            matches = sum((cve, aid) in pairs for aid in targets for cve in job_cves(payload))
            if matches == len(targets) * len(job_cves(payload)):
                state = "matched"
            elif not matches:
                state = "absent"
        evidence[str(cron.id)] = state
    return evidence


def pending_policy_summary(db: Session, policy: CVEPatchPolicy) -> dict:
    crons = list(db.scalars(select(CronJob).where(*pending_policy_filter())))
    evidence = policy_schedule_evidence(policy, crons)
    return {"pending_cronjobs": len(crons), "absent_cronjobs": sum(v == "absent" for v in evidence.values())}


def cancel_policy_work(db: Session, now: datetime) -> int:
    # Called under the singleton policy lock. Running work may finish.
    canceled = db.execute(update(CronJob).where(*pending_policy_filter()).values(
        status="canceled", finished_at=now, last_error="CVE policy replaced or disabled",
    ).execution_options(synchronize_session=False))
    fail_queued_cve_patches(
        db, select(Job.id).where(Job.payload["policy_revision"].as_integer().is_not(None)),
        "Cancelled by a change to the CVE patch policy", now,
    )
    return canceled.rowcount


@dataclass
class Candidate:
    agent_id: str
    cve: str
    source: str
    score: float | None = None
    vendor_severity: str | None = None
    packages: set[str] = field(default_factory=set)
    has_fix: bool = False


def _find_apt_candidates(db: Session, hosts: list[Host]) -> list[Candidate]:
    by_pair: dict[tuple[str, str], Candidate] = {}
    for entry in collect_high_severity_findings(db, min_severity=-2, hosts=hosts, include_unrated=True):
        if not CVE_ID.fullmatch(entry.cve_id):
            continue
        key = (entry.agent_id, entry.cve_id)
        if key not in by_pair:
            by_pair[key] = Candidate(*key, "distribution feed")
        candidate = by_pair[key]
        if entry.severity >= 0 and (candidate.score is None or entry.severity > candidate.score):
            candidate.score = entry.severity
            candidate.vendor_severity = entry.vendor_severity
        if entry.candidate_fixes is True:
            candidate.has_fix = True
            candidate.packages.add(entry.package_name)
    return list(by_pair.values())


def _latest_probes(db: Session, agents: list[str], now: datetime) -> dict:
    numbered = select(
        JobRun.id.label("id"), JobRun.agent_id.label("agent_id"), Job.job_type.label("job_type"),
        Job.created_at.label("created_at"),
        func.row_number().over(
            partition_by=(JobRun.agent_id, Job.job_type), order_by=(Job.created_at.desc(), Job.id.desc()),
        ).label("position"),
    ).join(Job, Job.id == JobRun.job_id).where(
        JobRun.agent_id.in_(agents), Job.job_type.in_((APT_REFRESH, RPM_DISCOVERY)),
        Job.payload["policy_discovery"].as_boolean().is_(True),
        or_(Job.created_at >= now - METADATA_MAX_AGE, JobRun.status.in_(("queued", "running"))),
    ).subquery()
    return {(aid, kind): (run, created_at) for aid, kind, created_at, run in db.execute(
        select(numbered.c.agent_id, numbered.c.job_type, numbered.c.created_at, JobRun)
        .join(JobRun, JobRun.id == numbered.c.id).where(numbered.c.position == 1)
    )}


def _rpm_candidates(agent: str, run: JobRun) -> list[Candidate] | None:
    try:
        entries = json.loads(run.stdout or "")
    except (TypeError, ValueError):
        return None
    if not isinstance(entries, list):
        return None
    result = []
    for item in entries:
        if not isinstance(item, dict):
            return None
        cve = item.get("cve")
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
            return None
        raw_packages = item.get("packages")
        packages = set(sanitize_package_list(raw_packages)) if isinstance(raw_packages, list) else set()
        if not packages or any(not isinstance(value, str) or value not in packages for value in raw_packages):
            return None
        severity = str(item.get("severity") or "").lower()
        result.append(Candidate(agent, cve, "RPM repository", VENDOR_RISK.get(severity),
                                severity if severity in VENDOR_RISK else None, packages, True))
    return result


def rpm_package_advisories(
    db: Session, agent: str, now: datetime, *, urgent_only: bool,
) -> tuple[dict[str, set[str]], datetime | None]:
    """Use actual DNF evidence, independent of policy mode, decisions and report limits."""
    run = db.scalar(
        select(JobRun).join(Job, Job.id == JobRun.job_id).where(
            JobRun.agent_id == agent, Job.job_type == RPM_DISCOVERY,
            JobRun.status == "success", JobRun.finished_at >= now - METADATA_MAX_AGE,
        ).order_by(JobRun.finished_at.desc(), Job.created_at.desc()).limit(1)
    )
    candidates = _rpm_candidates(agent, run) if run else None
    if candidates is None:
        return {}, None
    by_package: dict[str, set[str]] = {}
    for entry in candidates:
        if urgent_only and (entry.score is None or entry.score < 7):
            continue
        for package in entry.packages:
            by_package.setdefault(package, set()).add(entry.cve)
    return by_package, utc(run.finished_at)


def upcoming_package_patches(db: Session, agent: str, cves: set[str], now: datetime) -> dict[str, str]:
    """Only real, future jobs for the current host and policy revision."""
    policy = db.get(CVEPatchPolicy, POLICY_ID)
    if (not policy or policy.mode != "apply" or agent not in policy.apply_agent_ids
            or agent in policy.excluded_agent_ids or settings.cve_patch_policy_scan_seconds <= 0):
        return {}
    rows = db.execute(select(CronJob.payload, CronJob.selector, CronJob.run_at).where(
        CronJob.action == CVE_AUTO_PATCH, CronJob.status == "scheduled", CronJob.run_at > now,
        CronJob.user_id == policy.owner_id,
        CronJob.payload["policy_revision"].as_integer() == policy.revision,

    ).order_by(CronJob.run_at))
    scheduled = {}
    for payload, selector, run_at in rows:
        if agent in selector.get("agent_ids", []):
            for cve in set(job_cves(payload)) & cves - set(policy.excluded_cves):
                scheduled.setdefault(cve, utc(run_at).isoformat())
    return scheduled


def dispatch_block_reason(policy: CVEPatchPolicy | None, cron: CronJob, now: datetime) -> str | None:
    payload = cron.payload or {}
    if settings.cve_patch_policy_scan_seconds <= 0:
        return "CVE patch policy scanner disabled"
    if (policy is None or policy.mode != "apply" or policy.revision != payload.get("policy_revision")
            or policy.owner_id != cron.user_id):
        return "CVE patch policy replaced or disabled"
    if set(job_cves(payload)).intersection(policy.excluded_cves):
        return "CVE excluded by policy"
    targets = set((cron.selector or {}).get("agent_ids", []))
    if any(exception_for(policy.options or {}, aid, cve, now) for aid in targets for cve in job_cves(payload)):
        return "Active exception for a scheduled CVE"
    allowed = set(policy.apply_agent_ids) - set(policy.excluded_agent_ids)
    if not targets or not targets <= allowed:
        return "Targets outside the CVE patch policy scope"
    if now >= utc(cron.run_at) + PICKUP_WINDOW:
        return "CVE patch window expired"
    if is_action_guarded(CVE_AUTO_PATCH) and not is_within_maintenance_window(now):
        return "CVE patch blocked by the maintenance window"
    return None


def _discover(db: Session, hosts: list[Host], now: datetime, policy: CVEPatchPolicy):
    probes = _latest_probes(db, [host.agent_id for host in hosts], now)
    releases = {release_key_for_host(host.os_id, host.os_version) for host in hosts
                if package_manager_for_os(host.os_id) == "dpkg"} - {None}
    advisory_releases = set(db.scalars(select(CVEPackage.release)
                                      .where(CVEPackage.release.in_(releases)).distinct())) if releases else set()
    apt_host_ids = [host.id for host in hosts if package_manager_for_os(host.os_id) == "dpkg"]
    inventory_times = dict(db.execute(select(HostPackage.host_id, func.max(HostPackage.collected_at))
                                     .where(HostPackage.host_id.in_(apt_host_ids))
                                     .group_by(HostPackage.host_id)).all()) if apt_host_ids else {}
    # A single RPM upgrade (notably a kernel) can resolve many other CVEs.
    # Do not plan more work from a probe that predates that transaction.
    rpm_ids = [h.agent_id for h in hosts if package_manager_for_os(h.os_id) == "rpm"]
    patched_at = dict(db.execute(
        select(JobRun.agent_id, func.max(JobRun.finished_at)).join(Job, Job.id == JobRun.job_id)
        .where(Job.job_type == CVE_AUTO_PATCH, JobRun.agent_id.in_(rpm_ids),
               JobRun.finished_at >= now - METADATA_MAX_AGE)
        .group_by(JobRun.agent_id)
    ).all()) if rpm_ids else {}
    apt_hosts = []
    rpm_candidates = []
    eligible = set()
    checked = {}
    states = []
    queue = {APT_REFRESH: [], RPM_DISCOVERY: []}
    min_probe_age = timedelta(minutes=1) if policy.next_scan_at is None else DISCOVERY_INTERVAL
    pending = False
    for host in hosts:
        aid = host.agent_id
        manager = package_manager_for_os(host.os_id)
        kind = RPM_DISCOVERY if manager == "rpm" else APT_REFRESH
        previous = probes.get((aid, kind))
        active = previous is not None and previous[0].status in ("queued", "running")
        probe_fresh = (previous is not None and previous[0].status == "success"
                     and previous[0].finished_at is not None
                     and now - utc(previous[0].finished_at) <= METADATA_MAX_AGE)
        patched_since_probe = (previous is not None and aid in patched_at
                               and utc(patched_at[aid]) >= utc(previous[1]))
        apt_fresh = (probe_fresh and host.package_updates_checked_at is not None
                     and now - utc(host.package_updates_checked_at) <= METADATA_MAX_AGE)
        release = release_key_for_host(host.os_id, host.os_version) if manager == "dpkg" else None
        inventory_at = inventory_times.get(host.id)
        state = "ready"
        if aid in policy.excluded_agent_ids:
            state = "excluded"
        elif not is_host_online(host, now):
            state = "offline"
        elif manager not in ("dpkg", "rpm") or (manager == "dpkg" and not release):
            state = "unsupported"
        else:
            if manager == "rpm":
                if probe_fresh and not patched_since_probe:
                    entries = _rpm_candidates(aid, previous[0])
                    if entries is None:
                        state = "discovery_failed"
                    else:
                        rpm_candidates.extend(entries)
                        eligible.add(aid)
                else:
                    state = ("discovery_failed" if previous and previous[0].status == "failed"
                             else "awaiting_repository_scan")
            else:
                if inventory_at is None or now - utc(inventory_at) > METADATA_MAX_AGE:
                    state = "awaiting_inventory"
                elif release not in advisory_releases:
                    state = "awaiting_advisory_feed"
                elif apt_fresh:
                    apt_hosts.append(host)
                    eligible.add(aid)
                else:
                    state = ("discovery_failed" if previous and previous[0].status == "failed"
                             else "awaiting_package_metadata")
            pending = pending or active
            probe_age = timedelta(minutes=1) if patched_since_probe else min_probe_age
            needs_probe = previous is None or now - utc(previous[1]) >= probe_age
            if needs_probe and not active and sum(map(len, queue.values())) < MAX_NEW_PROBE_TARGETS:
                queue[kind].append(aid)

        if aid in eligible:
            # Use when the probe was requested, not when this cached result was read.
            checked[aid] = utc(previous[1])
        status = {"agent_id": aid, "hostname": host.hostname, "state": state}
        if state == "discovery_failed" and previous:
            status["detail"] = (previous[0].error or previous[0].stderr or "Package metadata unavailable")[:500]
        states.append(status)

    for job_type, agents in queue.items():
        if agents:
            create_job_with_runs(db=db, job_type=job_type, agent_ids=agents, created_by="cve-policy",
                                 payload={"refresh": True, "policy_discovery": True}, commit=False)
    return _find_apt_candidates(db, apt_hosts) + rpm_candidates, checked, states, pending or any(queue.values())


def cron_plan_state(cron: CronJob, now: datetime) -> dict:
    run_at = utc(cron.run_at)
    state = {"cron_status": cron.status, "run_at": None}
    if cron.status == "scheduled":
        if run_at > now:
            return {**state, "decision": "scheduled", "run_at": run_at.isoformat()}
        decision = "dispatch_pending" if now < run_at + PICKUP_WINDOW else "missed_window"
    else:
        decision = "dispatched" if cron.status == "done" else "retry_held"
    return {**state, "decision": decision}


REPLACED = "Replanned from updated risk or matching package targets"


def _recent_policy_schedules(db: Session, policy: CVEPatchPolicy, now: datetime):
    by_pair = {}
    mergeable = {}
    rows = db.scalars(select(CronJob).where(
        CronJob.action == CVE_AUTO_PATCH,
        CronJob.payload["policy_revision"].as_integer() == policy.revision,
        or_(CronJob.status == "scheduled", CronJob.created_at >= now - REPLAN_AFTER),
    ).order_by(CronJob.created_at.desc(), CronJob.id))
    for cron in rows:
        # A reappearing CVE (e.g. after a downgrade) needs a new plan immediately.
        if cron.status == "canceled" and cron.last_error in {CLEANUP_REASON, REPLACED}:
            continue
        cve = (cron.payload or {}).get("cve")
        state = cron_plan_state(cron, now)
        if state["decision"] == "missed_window":
            continue
        if state["decision"] == "scheduled":
            mergeable.setdefault((tuple(job_cves(cron.payload)), utc(cron.run_at)), cron)
        for aid in (cron.selector or {}).get("agent_ids", []):
            for planned in job_cves(cron.payload):
                key = (planned, aid)
                previous = by_pair.get(key)
                if previous is None or (cron.status == "scheduled" and previous.status != "scheduled"):
                    by_pair[key] = cron
    return by_pair, mergeable


def _plan(db: Session, policy: CVEPatchPolicy, candidates: list[Candidate], eligible: set[str], now: datetime) -> list[dict]:
    night = next_nightly_run(now, policy.timezone, policy.night_time)
    seen = {(r["agent_id"], r["cve"]): r.get("first_seen") for r in (policy.report or {}).get("findings", [])}
    from .update_management import NATIVE
    native = set(db.scalars(select(Host.agent_id).where(Host.update_mode.in_(NATIVE))))
    allow = set(policy.apply_agent_ids)
    excluded = set(policy.excluded_cves)
    owner = db.get(AppUser, policy.owner_id) if policy.mode == "apply" and policy.owner_id is not None else None
    can_schedule = owner is not None and owner.is_active and is_admin(owner)
    history, mergeable = _recent_policy_schedules(db, policy, now) if can_schedule else ({}, {})
    intelligence = {item.cve: item.data for item in db.scalars(select(PolicyAdvisory).where(
        PolicyAdvisory.checked_at >= now - timedelta(hours=36),
        PolicyAdvisory.cve.in_({item.cve for item in candidates})
    ))} if settings.policy_public_feeds else {}
    capable = {aid for aid, version in db.execute(select(Host.agent_id, Host.agent_version))
               if supports_grouping(version)}
    desired = {}
    rows = []
    guard = is_action_guarded(CVE_AUTO_PATCH)
    for entry in sorted(candidates, key=lambda x: (-(x.score if x.score is not None else -1), x.cve, x.agent_id)):
        intel = intelligence.get(entry.cve, {})
        score = None if entry.vendor_severity else entry.score
        origin = "Distribution" if score is not None else None
        if score is None:
            for source, label in (("redhat", "Red Hat"), ("nvd", "NVD")):
                if source == "redhat" and entry.source != "RPM repository":
                    continue
                if intel.get(source) is not None:
                    score, origin = intel[source], label
                    break
        action, weekday, hours, rule = evaluate(policy.options or {}, entry, score, policy.immediate_score, now)
        # Signals can expedite authorized installations only. They cannot
        # bypass exclusions, "manual review", report-only or unknown risk.
        options = policy.options or {}
        epss = intel.get("epss")
        known = intel.get("kev")
        if action in ("weekly", "nightly"):
            if options.get("prioritize_kev") and known is True:
                action, rule = "immediate", rule + " · CISA KEV priority"
            elif options.get("epss_threshold") and epss is not None and epss*100 >= options["epss_threshold"]:
                action, rule = "immediate", rule + " · EPSS priority"
        immediate = action == "immediate"
        evidence = f"{origin} CVSS {score:g}" if score is not None else f"Vendor rating: {entry.vendor_severity or 'unrated'}"
        reason = f"{evidence} · {rule} · {action}"
        first = seen.get((entry.agent_id, entry.cve)) or now.isoformat()
        deadline = datetime.fromisoformat(first) + timedelta(hours=hours) if hours else None
        due = now if immediate else night
        if action == "weekly":
            due = weekday_start(night, weekday, policy.timezone)
        if guard and not is_within_maintenance_window(due):
            due = next_maintenance_window_start(due) or due
        decision = "immediate" if immediate and due <= now else "scheduled"
        row = dict(cve=entry.cve, agent_id=entry.agent_id, source=entry.source, severity=score,
                   kev=known, epss=epss, epss_date=intel.get("epss_date"), kev_date=intel.get("kev_date"),
                   score_source=origin, reason=reason, first_seen=first,
                   deadline=deadline.isoformat() if deadline else None, action=action,
                   vendor_severity=entry.vendor_severity, packages=sorted(entry.packages), run_at=None)
        if entry.cve in excluded or action == "excluded":
            decision = "excluded"
        elif not entry.has_fix:
            decision = "awaiting_fix"
        elif action in {"review", "report", "below_minimum"}:
            decision = action
        elif entry.agent_id not in eligible:
            decision = "awaiting_fresh_metadata"
        elif entry.agent_id in native:
            decision = "excluded"
            row["reason"] = "Automatic installation blocked by host update management"
        elif policy.mode == "apply" and not can_schedule:
            decision = "owner_unavailable"
        elif policy.mode == "apply" and entry.agent_id not in allow:
            decision = "outside_apply_scope"
        else:
            row["run_at"] = due.isoformat()
        row["decision"] = decision
        desired[entry.cve, entry.agent_id] = row
        rows.append(row)

    rollout = (policy.options or {}).get("rollout")
    # Replace complete, not-yet-due plans atomically. Never use an offline or
    # truncated host report to infer that a scheduled fix is no longer needed.
    for previous in set(history.values()):
        if previous.status != "scheduled":
            continue
        ids = job_cves(previous.payload)
        targets = previous.selector["agent_ids"]
        members = [desired.get((c, a)) for c in ids for a in targets]
        # A confirmed veto invalidates the entire grouped job even when it
        # is due or a different member is missing. Rebuild eligible members.
        veto = bool(native.intersection(targets)) or any(r and r["action"] in {"below_minimum", "review", "report", "excluded"}
                   for r in members)
        if not veto and (not members or not all(members) or utc(previous.run_at) <= now):
            continue
        changed = veto or any(r["decision"] == "excluded" or
                              (r["run_at"] and r["action"] != previous.payload.get("rule_action", "nightly")
                               and datetime.fromisoformat(r["run_at"]) != utc(previous.run_at))
                              for r in members)
        upgrade = (not veto and "related_cves" not in previous.payload and all(a in capable for a in targets)
                   and all(r["run_at"] for r in members))
        if not (changed or upgrade):
            continue
        previous.status, previous.finished_at, previous.last_error = "canceled", now, REPLACED
        mergeable.pop((tuple(ids), utc(previous.run_at)), None)
        for c in ids:
            for a in targets:
                history.pop((c, a), None)
        log_event(db, action="cve_policy.replan", actor=owner, target_type="cronjob",
                  target_id=str(previous.id), target_name=previous.name,
                  meta={"cves": ids, "targets": targets, "revision": policy.revision})
    bundles = {}
    for (cve, aid), row in desired.items():
        if not can_schedule or not row["run_at"]:
            continue
        previous = history.get((cve, aid))
        if previous:
            row.update(cron_plan_state(previous, now), cron_id=str(previous.id),
                       grouped_cves=job_cves(previous.payload), wave=previous.payload.get("wave"))
            continue
        key = tuple(row["packages"]) if aid in capable and row["packages"] else (cve,)
        bundles.setdefault((aid, datetime.fromisoformat(row["run_at"]), key), []).append(row)
    groups = {}
    for (aid, due, _), bundle in bundles.items():
        for start in range(0, len(bundle), 32):
            batch = bundle[start:start + 32]
            ids = tuple(sorted({r["cve"] for r in batch}))
            groups.setdefault((ids, due, aid if rollout else ""), []).extend(batch)
    created = 0
    slots = {}
    for ids, due, aid in sorted(groups, key=lambda group: (group[1], group[2])):
        window = due.isoformat()
        slot = slots.setdefault(window, {})
        index = slot.setdefault(aid, len(slot))
        wave = 0 if not rollout or index < rollout["canary"] else 1 + (index - rollout["canary"]) // rollout["size"]
        planned = groups[ids, due, aid]
        cve = ids[0]
        cron = None if rollout else mergeable.get((ids, utc(due)))
        if cron is None:
            if created >= MAX_NEW_SCHEDULES and not rollout:
                for row in planned:
                    row["decision"] = "deferred"
                    row["run_at"] = None
                continue
            lane = "immediate" if due <= now else "scheduled"
            cron = CronJob(
                user_id=owner.id, name=cve if len(ids) == 1 else f"{cve} (+{len(ids)-1})", run_at=due, action=CVE_AUTO_PATCH,
                selector={"agent_ids": sorted({row["agent_id"] for row in planned})},
                payload={"cve": cve, **({"wave": wave, "window": window} if rollout else {}), "rule_action": planned[0]["action"], "related_cves": list(ids[1:]), "policy_revision": policy.revision, "policy_lane": lane,
                         "schedule": {"kind": "once", "timezone": policy.timezone}},
            )
            db.add(cron)
            db.flush()
            created += 1
            log_event(db, action="cve_policy.plan", actor=owner, target_type="cronjob",
                      target_id=str(cron.id), target_name=cve,
                      meta={"run_at": due.isoformat(), "targets": cron.selector["agent_ids"]})
        else:
            cron.selector = {"agent_ids": sorted(set(cron.selector["agent_ids"]) | {r["agent_id"] for r in planned})}
        critical = {r["agent_id"] for r in planned if (
            9 <= r["severity"] <= 10 if r["severity"] is not None else r.get("vendor_severity") == "critical"
        )}
        if critical:
            cron.payload = {**cron.payload, "critical_hosts": sorted(set(cron.payload.get("critical_hosts", [])) | critical)}
        for row in planned:
            row["cron_id"] = str(cron.id)
            row["grouped_cves"] = list(ids)
            row["wave"] = cron.payload.get("wave")
    return rows


def scan_policy(db: Session, now: datetime, interval_seconds: int, *, force: bool = False) -> CVEPatchPolicy | None:
    with transaction(db):
        policy = lock_policy(db)
        if policy is None or policy.mode == "disabled":
            return policy
        if not force and policy.next_scan_at and utc(policy.next_scan_at) > now:
            return policy
        hosts = list(db.scalars(select(Host).order_by(Host.agent_id)))
        candidates, checked, hosts_report, pending = _discover(db, hosts, now, policy)
        if not pending:
            # Use the full in-memory scan, never the truncated display report.
            reconcile_schedules(db, policy, now, METADATA_MAX_AGE, checked,
                                {(item.agent_id, item.cve) for item in candidates})
        rows = _plan(db, policy, candidates, set(checked), now)
        counts: dict[str, int] = {}
        for row in rows:
            name = row["decision"]
            counts[name] = counts.get(name, 0) + 1
        reboot_hosts = [{"agent_id": h.agent_id, "hostname": h.hostname} for h in hosts if h.reboot_required]
        policy.report = {"generated_at": now.isoformat(), "mode": policy.mode, "counts": counts,
                         "discovery_pending": pending,
                         "total": len(rows), "findings": rows[:MAX_REPORT_ROWS],
                         "hosts": hosts_report, "reboot_required": reboot_hosts}
        seconds = min(interval_seconds, 30) if pending else interval_seconds
        policy.next_scan_at = now + timedelta(seconds=max(15, seconds))
        return policy


async def policy_loop(stop_event: asyncio.Event, interval_seconds: int) -> None:
    def tick():
        with SessionLocal() as db:
            scan_policy(db, datetime.now(timezone.utc), interval_seconds)

    while not stop_event.is_set():
        try:
            await run_blocking(tick)
        except Exception:
            logger.exception("CVE patch policy scan failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=15)
        except TimeoutError:
            pass
