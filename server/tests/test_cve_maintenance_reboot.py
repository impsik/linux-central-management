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


def _plan_config(**extra):
    from app.services.reboot_plan import Plan
    return Plan(**{"mode": "custom", "hosts": ["rhel10"], "zone": "Europe/Tallinn",
                   "days": [0], "start": "23:00", "end": "02:00", **extra})


def test_independent_reboot_window_and_postpone(scenario):
    from app.models import CVEPatchPolicy, Host
    from app.services.cve_maintenance import queue_cve_maintenance_reboots
    from app.services.reboot_plan import appointment

    db, _, cron = scenario
    now = datetime(2026, 12, 14, 20, tzinfo=timezone.utc)
    policy = db.get(CVEPatchPolicy, 1)
    policy.reboot_plan = _plan_config(services=["sshd.service"]).model_dump()
    job, run = patched_run(db, now, cron, policy_revision=1)
    slot = appointment(policy, job, run, now)
    assert slot["start"] == now + timedelta(hours=1)
    assert slot["end"] == now + timedelta(hours=4)
    assert not slot["missed"]
    assert not queue_cve_maintenance_reboots(db, now)
    assert appointment(policy, job, run, slot["end"])["missed"]
    db.scalar(select(Host)).last_seen = slot["start"]
    db.commit()
    [(aid, reboot)] = queue_cve_maintenance_reboots(db, slot["start"])
    assert aid == "rhel10"
    assert "sshd.service" in reboot.job.payload["verify_services"]


@pytest.mark.parametrize("consent,critical,delay,eligible", [
    (True, True, 60, True), (False, True, 60, False), (True, False, 60, False),
    (True, True, 3600, False), (True, True, -30, False),
])
def test_critical_reboot_requires_prospective_consent(scenario, consent, critical, delay, eligible):
    from app.models import CVEPatchPolicy
    from app.services.cve_maintenance import queue_cve_maintenance_reboots, reboot_claim_allowed

    db, now, cron = scenario
    policy = db.get(CVEPatchPolicy, 1)
    policy.reboot_plan = dict(_plan_config(critical=consent, days=[(now.weekday()+3)%7]).model_dump(),
                              saved=(now - timedelta(seconds=delay + 1)).isoformat(), revision=3)
    job, run = patched_run(db, now, cron, policy_revision=1)
    run.status = "success"
    run.finished_at = now - timedelta(seconds=max(60,delay))
    job.payload = dict(job.payload, critical_hosts=["rhel10"] if critical else [], policy_lane="immediate")
    db.commit()
    queued = queue_cve_maintenance_reboots(db, now)
    assert bool(queued) == eligible
    if eligible:
        reboot = queued[0][1].job
        assert reboot_claim_allowed(db, reboot, "rhel10", now)
        policy.reboot_plan = {"mode": "paused", "revision": 4}
        assert not reboot_claim_allowed(db, reboot, "rhel10", now)


def test_service_reboot_api_permissions_and_one_time_changes(scenario):
    from app.models import AppUser, CVEPatchPolicy
    from app.routers import reboots as api
    from fastapi import HTTPException

    db, now, cron = scenario
    user = db.get(AppUser, cron.user_id)
    with pytest.raises(HTTPException) as exc:
        api.admin(AppUser(role="operator"))
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException):
        api.save(api.Save(config=_plan_config(critical=True), revision=0), None, db, user)
    assert db.get(CVEPatchPolicy,1).reboot_plan is None
    api.save(api.Save(config=_plan_config(critical=True), revision=0, confirm="IMMEDIATE_CRITICAL_REBOOT"),None,db,user)
    job, run = patched_run(db, now, cron, policy_revision=1)
    assert api.overview(db,user)["revision"] == 1
    def change(action, **kw):
        api.change("rhel10", api.Change(revision=1, jobs=[job.job_key], action=action, **kw), None, db, user)
    with pytest.raises(HTTPException):
        change("now")
    with pytest.raises(HTTPException):
        change("at", at=now-timedelta(hours=1))
    first = api.overview(db,user)["items"][0]
    change("postpone")
    assert api.overview(db,user)["items"][0]["start"] >= first["end"]
    change("at", at=now+timedelta(days=1))
    assert api.overview(db,user)["items"][0]["start"] == now+timedelta(days=1)
    change("reset")
    assert api.overview(db,user)["items"][0]["reason"] == "Reboot window"
    change("now",confirm="REBOOT_NOW")
    assert api.overview(db,user)["items"][0]["reason"] == "Reboot now"
    with pytest.raises(HTTPException):
        api.save(api.Save(config=_plan_config(), revision=0),None,db,user)


def test_parallel_limit_and_global_guard(scenario, monkeypatch):
    from app.models import CVEPatchPolicy, Host
    from app.config import settings
    from app.services.cve_maintenance import queue_cve_maintenance_reboots
    db, _, cron = scenario
    now = datetime(2026,12,14,21,30,tzinfo=timezone.utc)
    policy = db.get(CVEPatchPolicy,1)
    db.scalar(select(Host)).last_seen = now
    db.add(Host(hostname="peer",agent_id="peer",last_seen=now))
    cron.selector = {"agent_ids":["peer","rhel10"]}
    policy.apply_agent_ids = ["rhel10","peer"]
    policy.reboot_plan = _plan_config(hosts=policy.apply_agent_ids).model_dump()
    for aid in policy.apply_agent_ids:
        patched_run(db,now,cron,policy_revision=1,agent=aid)
    monkeypatch.setattr(settings, "maintenance_window_enabled", True)
    monkeypatch.setattr(settings, "maintenance_window_timezone", "UTC")
    monkeypatch.setattr(settings, "maintenance_window_start_hhmm", "02:00")
    monkeypatch.setattr(settings, "maintenance_window_end_hhmm", "03:00")
    assert not queue_cve_maintenance_reboots(db, now)
    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    assert len(queue_cve_maintenance_reboots(db, now)) == 1
    assert not queue_cve_maintenance_reboots(db, now)


def _request_now(db):
    from app.models import AppUser
    from app.routers import reboots as api

    user = db.scalar(select(AppUser))
    state = api.overview(db, user)
    return user, api.RebootRequest(revision=state["revision"], action="now", confirm="REBOOT_NOW",
        targets=[api.Target(id=h["id"], requirement=h["requirement"], jobs=[]) for h in state["hosts"]])


@pytest.mark.parametrize("case", ["healthy", "revoked", "invalid_boot", "expired", "replaced"])
def test_one_time_probe_and_recheck(scenario, case):
    from app.models import CVEPatchPolicy, Host
    from app.routers import agent, reboots
    from app.schemas import JobEvent
    from app.services.cve_maintenance import queue_cve_maintenance_reboots
    from app.services.jobs import claim_queued_job_for_agent

    db, now, _ = scenario
    db.get(CVEPatchPolicy, 1).reboot_plan = {"mode": "paused"}
    db.commit()
    user, body = _request_now(db)
    reboots.request_reboots(body, None, db, user)
    assert not queue_cve_maintenance_reboots(db, now)
    wire = claim_queued_job_for_agent(db, "rhel10")
    assert wire["type"] == "check-reboot" and wire["scheduled_maintenance"] and wire["run_before_unix"] == 0
    request = Request({"type": "http", "headers": []})
    request.state.agent_auth_kind = "per_agent"
    request.state.agent_auth_agent_id = "rhel10"
    event = JobEvent(agent_id="rhel10", job_id=wire["job_id"], job_nonce=wire["job_nonce"], status="success",
                     stdout=json.dumps({"boot_id": "invalid" if case == "invalid_boot" else OLD_BOOT,
                                        "reboot_required": True, "checked_at": now.isoformat()}))
    assert agent.agent_job_event(event, request, db) == {"ok": True}
    if case == "replaced":
        db.scalar(select(Host)).reboot_required_since = now + timedelta(hours=1)
    db.commit()
    due = datetime.now(timezone.utc) + timedelta(minutes=16 if case == "expired" else 0)
    jobs = queue_cve_maintenance_reboots(db, due)
    if case in ("invalid_boot", "expired", "replaced"):
        state = reboots.overview(db, user)
        assert not jobs and not state["items"]
        if case in ("expired", "invalid_boot"):
            assert state["hosts"][0]["last_request_error"]
        return
    assert len(jobs) == 1
    if case == "revoked":
        user.is_active = False
        db.commit()
        assert claim_queued_job_for_agent(db, "rhel10") is None
        return
    wire = claim_queued_job_for_agent(db, "rhel10")
    assert wire["type"] == "cve-maintenance-reboot" and wire["previous_boot_id"] == OLD_BOOT


def test_bulk_reboot_is_atomic_and_requires_fresh_confirmation(scenario, monkeypatch):
    from fastapi import HTTPException
    from app.models import Host, Job
    from app.routers import reboots as api

    db, now, _ = scenario
    db.add(Host(agent_id="slave", hostname="slave", last_seen=now, reboot_required=True))
    db.commit()
    user, body = _request_now(db)
    for change in ({"confirm": "SCHEDULE_REBOOT"}, {"revision": 99},
                   {"action": "at", "at": now, "confirm": "SCHEDULE_REBOOT"},
                   {"action": "window", "at": now + timedelta(hours=5), "confirm": "SCHEDULE_REBOOT"}):
        with pytest.raises(HTTPException):
            api.request_reboots(body.model_copy(update=change), None, db, user)
    monkeypatch.setattr(api.settings, "maintenance_window_enabled", True)
    monkeypatch.setattr(api, "maintenance_window_end", lambda now: None)
    with pytest.raises(HTTPException):
        api.request_reboots(body, None, db, user)
    monkeypatch.setattr(api.settings, "maintenance_window_enabled", False)
    db.scalar(select(Host).where(Host.agent_id == "slave")).reboot_required = False
    db.commit()
    with pytest.raises(HTTPException):
        api.request_reboots(body, None, db, user)
    assert db.scalar(select(Job)) is None


def test_next_window_skips_active_period_and_uses_local_weekday(scenario):
    from app.models import CVEPatchPolicy
    from app.services.reboot_plan import next_reboot_window

    db, _, _ = scenario
    policy = db.get(CVEPatchPolicy, 1)
    policy.reboot_plan = {"mode": "custom", "days": [0], "zone": "Europe/Tallinn", "start": "23:00", "end": "04:00"}
    now = datetime(2026, 12, 21, 23, 30, tzinfo=timezone.utc)
    slot = next_reboot_window(policy, now)
    assert slot["start"] == datetime(2026, 12, 28, 21, tzinfo=timezone.utc)
    assert slot["end"] == datetime(2026, 12, 29, 2, tzinfo=timezone.utc)
