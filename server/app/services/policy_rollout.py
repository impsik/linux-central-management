"""Wave gate. The policy lock serializes dispatch and approval changes."""
from datetime import timedelta
from sqlalchemy import select
from ..models import CronJob, Job, JobRun, Host
from .cve_patch_policy import utc
from .jobs import CVE_AUTO_PATCH


def gate(db, cron, policy, now):
    config = (policy.options or {}).get("rollout")
    if not config:
        return None
    target = cron.selector["agent_ids"][0]
    version = db.scalar(select(Host.agent_version).where(Host.agent_id == target))
    if not supports_checks(version):
        return "Waiting for an agent with health checks (1.2.0+)"
    revision = policy.revision
    wave = cron.payload["wave"]
    window = cron.payload["window"]
    if wave and db.scalar(select(CronJob.id).where(
            CronJob.payload["policy_revision"].as_integer() == revision,
            CronJob.payload["window"].as_string() == window,
            CronJob.payload["wave"].as_integer() < wave, CronJob.status == "scheduled").limit(1)):
        return "Waiting for previous wave to dispatch"
    if wave and db.scalar(select(CronJob.id).where(
            CronJob.payload["policy_revision"].as_integer() == revision,
            CronJob.payload["window"].as_string() == window,
            CronJob.payload["wave"].as_integer() < wave, CronJob.last_error.is_not(None)).limit(1)):
        return "Paused after an incomplete wave"
    runs = db.execute(select(JobRun, Job.payload).join(Job, Job.id == JobRun.job_id).where(
        Job.job_type == CVE_AUTO_PATCH, Job.payload["policy_revision"].as_integer() == revision,
        Job.payload["window"].as_string() == window))
    finished, failed, busy = set(), set(), set()
    for run, payload in runs:
        previous = payload.get("wave", 0) < wave
        if run.status in ("running", "queued"):
            if previous or run.agent_id == target:
                return "Waiting for running maintenance"
            busy.add(run.agent_id)
            continue
        data = run.result or {}
        reboot = (data.get("maintenance_reboot") or {}).get("status")
        if reboot in ("pending", "queued"):
            if previous or (reboot == "queued" and run.agent_id == target):
                return "Waiting for reboot verification"
            # Reboot dispatch waits for this host's due patch queue to drain.
            # Do not count unverified hosts as successes in the failure budget.
            if (run.status == "success" and data.get("preflight_ok") and data.get("health_ok")
                    and data.get("outcome") in ("applied", "no_change")):
                continue
        if previous and run.finished_at and utc(run.finished_at) + timedelta(minutes=config["soak"]) > now:
            return "Observing previous wave"
        finished.add(run.agent_id)
        verified = (data.get("health_ok") and data.get("preflight_ok") and
                    data.get("outcome") in ("applied", "no_change") and
                    reboot in (None, "verified", "superseded"))
        if not verified or (run.status != "success" and reboot != "verified"):
            failed.add(run.agent_id)
    if len(busy) >= config["size"]:
        return "Waiting for a free maintenance slot"
    if 100 * len(failed) > config["failure_percent"] * len(finished):
        return "Paused · failure budget exceeded"
    return None


def supports_checks(version):
    import re
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", version or "")
    return bool(match and tuple(map(int, match.groups())) >= (1, 2, 0))
