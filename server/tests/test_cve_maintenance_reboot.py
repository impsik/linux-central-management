from datetime import datetime, timedelta, timezone
import json

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from starlette.requests import Request

OLD_BOOT = "11111111-2222-3333-4444-555555555555"
NEW_BOOT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.fixture
def scenario(monkeypatch):
    from app.config import settings
    from app.models import AppUser, Base, CronJob, CVEPatchPolicy, Host

    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        now = datetime.now(timezone.utc)
        owner = AppUser(username="maintenance-admin", role="admin", password_hash="fixture")
        db.add_all([owner, Host(agent_id="rhel10", hostname="rhel10", last_seen=now, reboot_required=True)])
        db.flush()
        policy = CVEPatchPolicy(id=1, mode="apply", owner_id=owner.id, timezone="UTC",
                                night_time="19:00", apply_agent_ids=["rhel10"])
        cron = CronJob(name="Nightly CVE", action="cve-auto-patch", status="done",
                       user_id=owner.id, run_at=now - timedelta(minutes=5), payload={}, selector={"agent_ids": ["rhel10"]})
        db.add_all([policy, cron])
        db.commit()
        yield db, now, cron
    engine.dispose()


def patched_run(db, now, cron, *, cutoff=None, policy_revision=None, agent="rhel10", job_type="cve-auto-patch"):
    from app.models import Job, JobRun
    from app.schemas import CVEAutoPatchResult, RebootCheck
    from app.services.cve_maintenance import stage_cve_reboot

    payload = {"cronjob_id": str(cron.id), "reboot_if_needed": True,
               "run_before_unix": int((cutoff or now + timedelta(hours=1)).timestamp())}
    if policy_revision is not None:
        payload["policy_revision"] = policy_revision
    job = Job(job_key=f"patch-{len(db.scalars(select(Job)).all())}", job_type=job_type, payload=payload, selector={})
    db.add(job)
    db.flush()
    result = CVEAutoPatchResult(outcome="applied", manager="rpm", packages=["expat.x86_64"],
                                manual_services=["dbus-broker.service"], restarted_services=["firewalld.service"],
                                reboot_boot_id=OLD_BOOT, reboot_check=RebootCheck(reboot_required=True, checked_at=now))
    run = JobRun(job_id=job.id, agent_id=agent, status="failed", finished_at=now - timedelta(minutes=1),
                 error="host reboot required", result=result.model_dump(mode="json"))
    stage_cve_reboot(job, run, result)
    db.add(run)
    db.commit()
    return job, run


@pytest.mark.parametrize("boot_id,expected", [(OLD_BOOT, "failed"), (NEW_BOOT, "verified")])
def test_maintenance_waits_for_the_host_queue_and_confirms_boot(scenario, monkeypatch, boot_id, expected):
    from app.models import Host, Job, JobRun
    from app.routers import agent as agent_router
    from app.schemas import JobEvent
    from app.services.cve_maintenance import queue_cve_maintenance_reboots
    from app.services.jobs import CVE_MAINTENANCE_REBOOT, claim_queued_job_for_agent, create_job_with_runs

    db, now, cron = scenario
    first, first_run = patched_run(db, now, cron)
    second, second_run = patched_run(db, now, cron, job_type="dist-upgrade")
    other = create_job_with_runs(db=db, job_type="cve-auto-patch", payload={}, agent_ids=["rhel10"])
    assert queue_cve_maintenance_reboots(db, now) == []
    busy = db.scalar(select(JobRun).where(JobRun.job_id == other.job.id))
    busy.status, busy.finished_at = "success", now - timedelta(minutes=1)
    db.commit()

    [(agent, reboot)] = queue_cve_maintenance_reboots(db, now)
    assert agent == "rhel10"
    assert reboot.job.job_type == CVE_MAINTENANCE_REBOOT
    assert set(reboot.job.payload["source_patch_jobs"]) == {first.job_key, second.job_key}
    assert reboot.job.payload["verify_services"] == ["dbus-broker.service", "firewalld.service"]
    assert queue_cve_maintenance_reboots(db, now) == []
    wire = claim_queued_job_for_agent(db, "rhel10")
    assert wire["type"] == CVE_MAINTENANCE_REBOOT and wire["previous_boot_id"] == OLD_BOOT

    monkeypatch.setattr(agent_router, "_ensure_agent_identity", lambda *args: None)
    request = Request({"type": "http", "headers": []})
    event = JobEvent(
        agent_id="rhel10", job_id=wire["job_id"], job_nonce=wire["job_nonce"], status="success",
        stdout=json.dumps({"boot_id": boot_id, "reboot_check": {"reboot_required": False, "checked_at": now.isoformat()}}),
    )
    assert agent_router.agent_job_event(event, request, db) == {"ok": True}
    assert [r.result["maintenance_reboot"]["status"] for r in (first_run, second_run)] == [expected] * 2
    assert queue_cve_maintenance_reboots(db, now) == []
    refreshed = db.scalar(select(Job).where(Job.job_type == "inventory-now"))
    assert bool(refreshed) is (expected == "verified")
    assert db.scalar(select(Host)).reboot_required is (expected != "verified")


def test_maintenance_reboot_respects_authorization_and_windows(scenario, monkeypatch):
    from app.config import settings
    from app.models import CVEPatchPolicy, Host
    from app.services.cve_maintenance import queue_cve_maintenance_reboots

    db, now, cron = scenario
    daytime = now.replace(hour=15, minute=0, second=0, microsecond=0)
    _, late = patched_run(db, daytime, cron, cutoff=daytime + timedelta(seconds=10))
    _, unselected = patched_run(db, daytime, cron, agent="slave")
    policy = db.get(CVEPatchPolicy, 1)
    policy.night_time = "19:00"
    _, nightly = patched_run(db, daytime, cron, policy_revision=policy.revision)
    assert queue_cve_maintenance_reboots(db, daytime) == []
    assert nightly.result["maintenance_reboot"]["status"] == "pending"
    assert unselected.result["maintenance_reboot"]["status"] == "canceled"

    monkeypatch.setattr(settings, "maintenance_window_enabled", True)
    monkeypatch.setattr(settings, "maintenance_window_timezone", "UTC")
    monkeypatch.setattr(settings, "maintenance_window_start_hhmm", "23:00")
    monkeypatch.setattr(settings, "maintenance_window_end_hhmm", "01:00")
    outside = daytime.replace(hour=19)
    assert queue_cve_maintenance_reboots(db, outside) == []
    inside = daytime.replace(hour=23, minute=5)
    db.scalar(select(Host)).last_seen = inside
    db.commit()
    [(agent, reboot)] = queue_cve_maintenance_reboots(db, inside)
    assert agent == "rhel10"
    assert reboot.job.payload["run_before_unix"] == int((inside + timedelta(hours=1, minutes=55)).timestamp())
    expired_at = inside + timedelta(hours=2)
    assert queue_cve_maintenance_reboots(db, expired_at) == []
    assert nightly.result["maintenance_reboot"]["status"] == "failed"
    assert late.result["maintenance_reboot"]["status"] == "expired"


def test_scheduled_security_campaign_requires_confirmed_reboot(scenario, monkeypatch):
    import asyncio

    from app.models import Job, JobRun, PatchCampaignHost
    from app.services import patching
    from app.services.jobs import CVE_MAINTENANCE_REBOOT, create_job_with_runs

    db, now, _ = scenario
    monkeypatch.setattr(patching, "_now", lambda: now)
    campaign = patching.create_patch_campaign(
        db=db, created_by="cron", kind="security-updates", labels=None, agent_ids=["rhel10"],
        rings=None, window_start=now - timedelta(minutes=5), window_end=now + timedelta(minutes=45),
        concurrency=1, reboot_if_needed=True,
    )
    host = db.scalar(select(PatchCampaignHost).where(PatchCampaignHost.campaign_id == campaign.id))
    upgrade = create_job_with_runs(db=db, job_type="pkg-upgrade", payload={}, agent_ids=["rhel10"])
    upgraded = db.scalar(select(JobRun).where(JobRun.job_id == upgrade.job.id))
    upgraded.status = "success"
    host.status, host.job_key_upgrade = "running", upgrade.job_key
    asyncio.run(patching._reconcile_host(db, campaign, host))
    check = db.scalar(select(Job).where(Job.job_key == host.job_key_reboot_check))
    assert check.payload["scheduled_maintenance"] is True
    result = db.scalar(select(JobRun).where(JobRun.job_id == check.id))
    result.status = "success"
    result.stdout = json.dumps({"reboot_required": True, "boot_id": OLD_BOOT, "verify_services": ["dbus-broker.service"]})
    asyncio.run(patching._reconcile_host(db, campaign, host))
    scheduled = db.scalar(select(Job).where(Job.job_key == host.job_key_reboot))
    assert scheduled.job_type == CVE_MAINTENANCE_REBOOT
    assert scheduled.payload["verify_services"] == ["dbus-broker.service"]
    assert scheduled.payload["run_before_unix"] == int((now + timedelta(minutes=45)).timestamp())
    assert host.status == "running"
    db.scalar(select(JobRun).where(JobRun.job_id == scheduled.id)).status = "success"
    asyncio.run(patching._reconcile_host(db, campaign, host))
    assert host.status == "success"


def test_missed_one_shot_cve_does_not_create_new_maintenance_window(scenario):
    import asyncio

    from app.models import CronJobRun, Job
    from app.services.cronjobs import _dispatch_one

    db, now, cron = scenario
    cron.status = "scheduled"
    cron.run_at = now - timedelta(hours=3)
    cron.payload = {"cve": "CVE-2026-93990", "schedule": {"kind": "once"}}
    db.commit()
    asyncio.run(_dispatch_one(db, cron))
    assert db.scalars(select(Job)).all() == []
    run = db.scalar(select(CronJobRun).where(CronJobRun.cron_job_id == cron.id))
    assert run.status == "skipped"
    assert "window ended" in run.error
