"""Populate a per-test SQLite portal without contacting package repositories."""

from datetime import datetime, timedelta, timezone
import json
import os
import sys

os.environ["DATABASE_URL"] = "sqlite+pysqlite:////tmp/selenium-performance.sqlite3"

from sqlalchemy import select
from app.db import SessionLocal
from app.models import AppUser, CronJob, CronJobRun, CVEPatchPolicy, Host, Job, JobRun
from app.services.cve_patch_policy import RPM_DISCOVERY, scan_policy


def seed(db, scenario, now):
    host = db.scalar(select(Host))
    host.hostname, host.ip_address = "rpm-preview", "192.0.2.41"
    host.os_id, host.os_version, host.last_seen = "rhel", "9.9", now
    admin = db.scalar(select(AppUser.id))
    selector = {"agent_ids": [host.agent_id]}
    policy = CVEPatchPolicy(id=1, mode="apply" if scenario == "scheduled" else "dry-run",
                            apply_agent_ids=[host.agent_id], owner_id=admin, timezone="UTC",
                            night_time=(now + timedelta(hours=4)).strftime("%H:%M"),
                            next_scan_at=now + timedelta(hours=1))
    db.add(policy)
    if scenario == "warning":
        cve = "CVE-2026-99991"
        cron = CronJob(user_id=admin, name=cve, action="cve-auto-patch", payload={"cve": cve},
                       selector=selector, run_at=now, status="done", started_at=now, finished_at=now)
        db.add(cron)
        db.flush()
        job = Job(job_key="warning-job", job_type=cron.action, selector=selector,
                  payload={"cronjob_id": str(cron.id), "cve": cve}, created_at=now)
        db.add(job)
        db.flush()
        db.add(CronJobRun(cron_job_id=cron.id, job_key=job.job_key, status="failed", finished_at=now))
        db.add(JobRun(job_id=job.id, agent_id=host.agent_id, status="failed", finished_at=now,
                      error="manual service restart required: docker.service", stderr="Complete!\n",
                      result={"outcome": "applied", "packages": ["libtest.x86_64"], "installed_at": now.isoformat()}))
        return
    probe = Job(job_key="rpm-probe", job_type=RPM_DISCOVERY, payload={"policy_discovery": True},
                created_at=now, selector=selector)
    db.add(probe)
    db.flush()
    advisories = [{"cve": f"CVE-2026-{99000+i}", "packages": [f"libtest{i}.x86_64"],
                   "severity": "critical" if scenario == "preview" and i == 0 else "important"}
                  for i in range(18)]
    db.add(JobRun(job_id=probe.id, agent_id=host.agent_id, status="success",
                  stdout=json.dumps(advisories), finished_at=now))


if __name__ == "__main__":
    scenario = sys.argv[1]
    now = datetime.now(timezone.utc)
    if scenario != "scan":
        with SessionLocal.begin() as db:
            seed(db, scenario, now)
    if scenario in ("preview", "scheduled", "scan"):
        # The scenario portal has no patch dispatcher. For a manual scan,
        # only process a request actually queued by the browser.
        with SessionLocal() as db:
            scan_policy(db, now, 300, force=scenario != "scan")
