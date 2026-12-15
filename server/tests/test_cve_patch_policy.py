import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session


@pytest.fixture
def db():
    from app.models import Base, CVEPatchPolicy

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(CVEPatchPolicy(id=1))
        session.commit()
        yield session
    engine.dispose()


@pytest.mark.parametrize(("day", "expected"), [
    ("2026-01-15T00:01:00+00:00", "2026-01-16T00:00:00+00:00"),
    ("2026-07-14T20:01:00+00:00", "2026-07-14T23:00:00+00:00"),
])
def test_nightly_uses_tallinn_wall_clock(day, expected):
    from app.services.cve_patch_policy import next_nightly_run

    assert next_nightly_run(datetime.fromisoformat(day), "Europe/Tallinn", "02:00").isoformat() == expected


def test_policy_reports_next_nightly_start_after_today_has_passed(db, monkeypatch):
    from app.config import settings
    from app.models import CVEPatchPolicy
    from app.routers import cve_patch_policy

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 11, 20, 9, tzinfo=timezone.utc).astimezone(tz)

    monkeypatch.setattr(cve_patch_policy, "datetime", FrozenDatetime)
    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    policy = db.get(CVEPatchPolicy, 1)
    policy.night_time, policy.timezone = "19:13", "Europe/Tallinn"

    assert cve_patch_policy.get_policy(db, None)["next_scan_at"] is None
    policy.next_scan_at = datetime(2026, 12, 11, 20, 10, tzinfo=timezone.utc)
    assert cve_patch_policy.get_policy(db, None)["next_scan_at"] == policy.next_scan_at.isoformat()
    assert cve_patch_policy.get_policy(db, None)["next_nightly_run_at"] == "2026-12-12T17:13:00+00:00"

    monkeypatch.setattr(settings, "maintenance_window_enabled", True)
    monkeypatch.setattr(settings, "maintenance_window_guarded_actions", "cve-auto-patch")
    monkeypatch.setattr(settings, "maintenance_window_start_hhmm", "20:00")
    monkeypatch.setattr(settings, "maintenance_window_end_hhmm", "21:00")
    monkeypatch.setattr(settings, "maintenance_window_timezone", "Europe/Tallinn")
    assert cve_patch_policy.get_policy(db, None)["next_nightly_run_at"] == "2026-12-12T18:00:00+00:00"

    policy.mode = "disabled"
    assert cve_patch_policy.get_policy(db, None)["next_nightly_run_at"] is None
    assert cve_patch_policy.get_policy(db, None)["next_scan_at"] is None


def test_read_only_discovery_and_dry_run_from_native_sources(db):
    from app.models import CronJob, CVEDefinition, CVEPackage, CVEPatchPolicy, Host, HostPackage, HostPackageUpdate, Job, JobRun
    from app.services.cve_patch_policy import APT_REFRESH, RPM_DISCOVERY, scan_policy

    now = datetime.now(timezone.utc)
    apt = Host(agent_id="debian-1", hostname="debian", os_id="debian", os_version="sid", last_seen=now,
               package_updates_checked_at=now)
    rpm = Host(agent_id="rhel-1", hostname="rhel", os_id="rhel", os_version="9.9", last_seen=now,
               reboot_required=True)
    excluded = Host(agent_id="ignored", hostname="ignored", os_id="ubuntu", os_version="24.04", last_seen=now)
    db.add_all([apt, rpm, excluded])
    db.get(CVEPatchPolicy, 1).excluded_agent_ids = ["ignored"]
    db.flush()
    db.add(HostPackage(host_id=apt.id, manager="dpkg", name="ffplay", arch="amd64", version="7:9.0.2-6+b1",
                       source_name="ffmpeg", source_version="7:9.0.2-6", collected_at=now))
    db.add(HostPackageUpdate(host_id=apt.id, name="ffplay", candidate_version="7:9.1-3",
                             update_available=True, checked_at=now))
    db.add(CVEDefinition(cve_id="CVE-2026-120243", definition_data={}))
    db.add(CVEPackage(cve_id="CVE-2026-120243", release="sid", package_name="ffmpeg",
                      status="released", fixed_version="7:9.1-3", severity="9.0"))
    db.commit()

    report = scan_policy(db, now, 300, force=True).report
    assert report["discovery_pending"] is True
    assert {host["agent_id"]: host["state"] for host in report["hosts"]} == {
        "debian-1": "awaiting_package_metadata", "rhel-1": "awaiting_repository_scan", "ignored": "excluded",
    }
    assert set(db.scalars(select(Job.job_type))) == {APT_REFRESH, RPM_DISCOVERY}
    assert sorted(db.scalars(select(JobRun.agent_id))) == ["debian-1", "rhel-1"]

    for run in db.scalars(select(JobRun)):
        run.status, run.finished_at = "success", now
        if run.agent_id == "rhel-1":
            run.stdout = """[
              {"cve": "CVE-2026-22900", "severity": "critical", "packages": ["kernel.x86_64"]},
              {"cve": "CVE-2026-22901", "severity": "important", "packages": ["openssl.x86_64"]},
              {"cve": "CVE-2026-22902", "severity": "", "packages": ["curl.x86_64"]}
            ]"""
    db.commit()
    report = scan_policy(db, now, 300, force=True).report
    findings = {row["cve"]: row for row in report["findings"]}
    assert report["discovery_pending"] is False
    assert report["mode"] == "dry-run"
    assert report["reboot_required"] == [{"agent_id": "rhel-1", "hostname": "rhel"}]
    assert findings["CVE-2026-120243"]["packages"] == ["ffplay"]
    assert findings["CVE-2026-120243"]["decision"] == "immediate"
    assert findings["CVE-2026-22900"]["decision"] == "immediate"
    assert findings["CVE-2026-22900"]["severity"] is None
    assert findings["CVE-2026-22901"]["decision"] == "scheduled"
    assert findings["CVE-2026-22902"]["decision"] == "review"
    assert db.scalars(select(CronJob)).first() is None
    assert set(db.scalars(select(Job.job_type))) == {APT_REFRESH, RPM_DISCOVERY}


def test_apply_groups_targets_and_cancels_pending_work_on_policy_change(db, monkeypatch):
    from app.config import settings
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host, Job, JobRun
    from app.services.cronjobs import _dispatch_one
    from app.services.cve_patch_policy import Candidate, _plan, cancel_policy_work, dispatch_block_reason
    from app.services.jobs import CVE_AUTO_PATCH

    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    now = datetime.now(timezone.utc)
    owner = AppUser(username="policy-admin", role="admin", password_hash="fixture")
    db.add(owner)
    db.flush()
    db.add_all([Host(agent_id=aid, hostname=aid, last_seen=now) for aid in ("a", "b", "c")])
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id = "apply", owner.id
    policy.apply_agent_ids = ["a", "b"]
    policy.excluded_cves = ["CVE-2026-22902"]
    candidates = [
        Candidate(aid, "CVE-2026-22901", "repository", 9.0, packages={"bash"}, has_fix=True)
        for aid in ("a", "b", "c")
    ] + [Candidate("a", "CVE-2026-22902", "repository", 10.0, packages={"bash"}, has_fix=True)]
    outcomes = _plan(db, policy, candidates, {"a", "b", "c"}, now)
    db.commit()

    job = db.scalars(select(CronJob)).one()
    assert job.name == "CVE-2026-22901"
    assert job.selector == {"agent_ids": ["a", "b"]}
    assert {row["decision"] for row in outcomes} == {"immediate", "outside_apply_scope", "excluded"}
    assert dispatch_block_reason(policy, job, now + timedelta(hours=2)) == "CVE patch window expired"
    assert [row["decision"] for row in _plan(db, policy, candidates[:2], {"a", "b"}, now)] == ["dispatch_pending"] * 2

    asyncio.run(_dispatch_one(db, job))
    queued = db.scalars(select(Job).where(Job.job_type == CVE_AUTO_PATCH)).one()
    assert queued.payload["policy_revision"] == policy.revision
    assert queued.selector["agent_ids"] == ["a", "b"]
    queued_runs = select(JobRun).where(JobRun.job_id == queued.id)
    assert {run.status for run in db.scalars(queued_runs)} == {"queued"}

    cancel_policy_work(db, now)
    policy.mode, policy.revision = "dry-run", 2
    db.commit()
    assert {run.status for run in db.scalars(queued_runs)} == {"failed"}
    assert dispatch_block_reason(policy, job, now) == "CVE patch policy replaced or disabled"


def test_cron_and_host_progress_follow_dispatched_agent_runs(db):
    from fastapi import HTTPException

    from app.models import AppUser, CronJob, CronJobRun, Host, Job, JobRun
    from app.routers.cronjobs import list_cronjobs
    from app.routers.hosts import host_cve_patch_progress
    from app.services.jobs import CVE_AUTO_PATCH

    now = datetime.now(timezone.utc)
    admin = AppUser(username="policy-admin", role="admin", password_hash="fixture")
    other = AppUser(username="other", role="operator", password_hash="fixture")
    db.add_all([admin, other, Host(agent_id="rhel10", hostname="rhel10"), Host(agent_id="ubuntu", hostname="ubuntu")])
    db.flush()
    cron = CronJob(name="CVE-2026-22901", action=CVE_AUTO_PATCH, status="done", run_at=now,
                   user_id=admin.id, payload={"cve": "CVE-2026-22901"}, selector={"agent_ids": ["rhel10", "ubuntu"]})
    job = Job(job_key="active", job_type=CVE_AUTO_PATCH, payload={"cve": "CVE-2026-22901"}, selector={})
    old_job = Job(job_key="old", job_type=CVE_AUTO_PATCH, payload={"cve": "CVE-2026-22900"}, selector={})
    db.add_all([cron, job, old_job])
    db.flush()
    rhel_run = JobRun(job_id=job.id, agent_id="rhel10", status="running", started_at=now)
    db.add_all([
        CronJobRun(cron_job_id=cron.id, job_key=job.job_key, status="success"),
        rhel_run,
        JobRun(job_id=job.id, agent_id="ubuntu", status="queued"),
        JobRun(job_id=old_job.id, agent_id="rhel10", status="failed", finished_at=now - timedelta(hours=2)),
    ])
    db.commit()

    cron_item = list_cronjobs(db, admin)["items"][0]
    assert cron_item["status"] == "done"
    assert cron_item["target_status_counts"] == {"queued": 1, "running": 1}
    assert cron_item["can_cancel"] is True
    assert list_cronjobs(db, other)["items"] == []
    with pytest.raises(HTTPException) as denied:
        host_cve_patch_progress("rhel10", db, other)
    assert denied.value.status_code == 404

    progress = host_cve_patch_progress("rhel10", db, admin)
    assert progress["counts"] == {"queued": 0, "running": 1, "success": 0, "failed": 0, "applied_with_warnings": 0}
    assert progress["current"] == {"job_id": "active", "cve": "CVE-2026-22901", "status": "running"}
    rhel_run.status, rhel_run.finished_at = "success", now
    db.commit()

    assert list_cronjobs(db, admin)["items"][0]["target_status_counts"] == {"queued": 1, "success": 1}
    progress = host_cve_patch_progress("rhel10", db, admin)
    assert progress["counts"] == {"queued": 0, "running": 0, "success": 1, "failed": 0, "applied_with_warnings": 0}
    assert progress["current"] is None
    assert progress["last_finished"]["job_id"] == "active"


    rhel_run.status = "failed"
    rhel_run.result = {"outcome": "applied"}
    rhel_run.error = "manual service restart required: dbus-broker.service"
    db.commit()

    cron_item = list_cronjobs(db, admin)["items"][0]
    assert cron_item["target_status_counts"] == {"queued": 1, "applied_with_warnings": 1}
    progress = host_cve_patch_progress("rhel10", db, admin)
    assert progress["counts"] == {"queued": 0, "running": 0, "success": 0, "failed": 0, "applied_with_warnings": 1}
    assert progress["last_finished"]["status"] == "applied_with_warnings"
    assert progress["last_finished"]["warning"] == rhel_run.error

    rhel_run.result = {"outcome": "unconfirmed"}
    db.commit()

    assert list_cronjobs(db, admin)["items"][0]["target_status_counts"] == {"queued": 1, "failed": 1}
    assert host_cve_patch_progress("rhel10", db, admin)["counts"]["failed"] == 1

def test_live_report_only_shows_future_times_for_active_cve_plans(db):
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host
    from app.routers.cve_patch_policy import _report
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.jobs import CVE_AUTO_PATCH

    now = datetime.now(timezone.utc)
    admin = AppUser(username="policy-reader", role="admin", password_hash="fixture")
    db.add_all([admin, Host(agent_id="rhel10", hostname="rhel10")])
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["rhel10"]
    states = {
        "CVE-2026-22900": ("scheduled", now + timedelta(hours=4), "scheduled"),
        "CVE-2026-22901": ("scheduled", now - timedelta(minutes=5), "dispatch_pending"),
        "CVE-2026-22902": ("scheduled", now - timedelta(hours=3), "missed_window"),
        "CVE-2026-22903": ("done", now - timedelta(minutes=10), "dispatched"),
        "CVE-2026-22904": ("canceled", now - timedelta(minutes=10), "retry_held"),
    }
    snapshot = []
    for cve, (status, time, _) in states.items():
        cron = CronJob(name=cve, user_id=admin.id, status=status, action=CVE_AUTO_PATCH, run_at=time,
                       payload={"cve": cve, "policy_revision": policy.revision}, selector={"agent_ids": ["rhel10"]})
        db.add(cron)
        db.flush()
        snapshot.append({"cve": cve, "agent_id": "rhel10", "decision": "previously_planned",
                         "run_at": time.isoformat(), "cron_id": str(cron.id)})
    policy.report = {"mode": "apply", "findings": snapshot, "counts": {"previously_planned": len(snapshot)}}
    db.commit()

    report = _report(db, policy)
    assert report["counts"] == {value[2]: 1 for value in states.values()}
    assert policy.report["counts"] == {"previously_planned": len(snapshot)}
    for finding in report["findings"]:
        _, due, decision = states[finding["cve"]]
        assert finding["decision"] == decision
        assert finding["run_at"] == (due.isoformat() if decision == "scheduled" else None)

    missed = "CVE-2026-22902"
    candidate = Candidate("rhel10", missed, "repository", 8.0, packages={"expat"}, has_fix=True)
    [replanned] = _plan(db, policy, [candidate], {"rhel10"}, now)
    assert replanned["decision"] == "scheduled"
    assert datetime.fromisoformat(replanned["run_at"]) > now
    assert replanned["cron_id"] != snapshot[2]["cron_id"]


def test_packages_use_host_dnf_evidence_and_only_live_policy_schedules(db, monkeypatch):
    from app.config import settings
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host, HostPackage, HostPackageUpdate, Job, JobRun
    from app.routers.hosts import list_host_packages
    from app.services.cve_patch_policy import RPM_DISCOVERY
    from app.services.jobs import CVE_AUTO_PATCH

    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    now = datetime.now(timezone.utc)
    admin = AppUser(username="admin", role="admin", password_hash="unused")
    host = Host(agent_id="rhel", hostname="rhel", os_id="rhel", os_version="9.9", labels={"owner": "ops"})
    job = Job(job_key="scan", job_type=RPM_DISCOVERY, payload={"policy_discovery": True}, selector={})
    db.add_all([admin, host, job])
    db.flush()
    for arch in ["i686", "x86_64"]:
        db.add(HostPackage(host_id=host.id, manager="rpm", name="krb5-libs", arch=arch, version="1", collected_at=now))
    update = HostPackageUpdate(host_id=host.id, name="krb5-libs", installed_version="1",
                               candidate_version="2", is_security=True, update_available=True, checked_at=now)
    run = JobRun(job_id=job.id, agent_id="rhel", status="success", finished_at=now, stdout="""[
        {"cve":"CVE-2026-107364","severity":"important","packages":["krb5-libs.x86_64"]},
        {"cve":"CVE-2026-107708","severity":"moderate","packages":["krb5-libs.x86_64"]},
        {"cve":"CVE-2026-107364","severity":"important","packages":["krb5-libs.x86_64"]}
    ]""")
    db.add_all([update, run, JobRun(job_id=job.id, agent_id="other", status="success", finished_at=now,
                                   stdout='[{"cve":"CVE-2026-1000","packages":["krb5-libs.i686"]}]')])
    db.commit()

    def packages(user=admin, **filters):
        return list_host_packages("rhel", db=db, user=user, **filters)

    assert packages(package_token="krb5-libs.i686")["packages"][0]["cves"] == []
    rpm_name = "krb5-libs.x86_64"
    exact = packages(package_token=rpm_name)
    assert exact["total"] == 1 and exact["packages"][0]["arch"] == "x86_64"
    assert packages(package_token="krb5")["total"] == 0
    found = packages(search="krb5")
    assert found["scheduled_cves"] == {}
    assert {row["arch"]: row["cves"] for row in found["packages"]} == {
        "i686": [], "x86_64": ["CVE-2026-107364", "CVE-2026-107708"],
    }
    assert packages(cves_only=True, update_type="security")["total"] == 1
    assert packages(cves_only=True, offset=1)["packages"] == []
    urgent = packages(cves_only=True, cve_severity="urgent")
    assert urgent["total"] == 1 and urgent["packages"][0]["cves"] == ["CVE-2026-107364"]

    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["rhel"]
    due = now + timedelta(hours=1)
    for agent, cve, status, revision, when in [
        ("rhel", "107364", "scheduled", 1, due), ("other", "107708", "scheduled", 1, due),
        ("rhel", "107708", "canceled", 1, due), ("rhel", "107708", "scheduled", 2, due),
        ("rhel", "107708", "scheduled", 1, now - timedelta(minutes=1)),
    ]:
        db.add(CronJob(action=CVE_AUTO_PATCH, user_id=admin.id, status=status, run_at=when,
                       payload={"policy_revision": revision, "cve": f"CVE-2026-{cve}"}, selector={"agent_ids": [agent]}))
    db.commit()
    assert packages()["scheduled_cves"] == {"CVE-2026-107364": due.isoformat()}
    assert packages(user=AppUser(username="ops", role="operator"))["scheduled_cves"] == {}
    update.update_available = False
    db.commit()
    assert packages(cves_only=True)["total"] == 0
    db.delete(update)
    host.package_updates_checked_at = now + timedelta(seconds=1)
    db.commit()
    assert packages(cves_only=True)["total"] == 0
    host.package_updates_checked_at = None
    run.finished_at = now - timedelta(hours=2)
    db.commit()
    assert packages()["rpm_cves_checked_at"] is None
    assert packages(cves_only=True)["total"] == 0
    run.finished_at, run.stdout = now, "truncated"
    db.commit()
    assert packages()["rpm_cves_checked_at"] is None
    run.stdout = "[]"
    db.commit()
    assert packages()["rpm_cves_checked_at"] is not None
    assert packages()["scheduled_cves"] == {}


@pytest.fixture
def scheduled_policy(db):
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host
    from app.services.jobs import CVE_AUTO_PATCH

    now = datetime.now(timezone.utc)
    admin = AppUser(username="policy-owner", role="admin", password_hash="fixture")
    db.add_all([admin, Host(agent_id="a", hostname="rhel10", last_seen=now, os_id="rhel", os_version="9.9")])
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["a"]
    jobs = []
    for i, status in enumerate(["scheduled", "scheduled", "scheduled", "done", "scheduled"]):
        cve = f"CVE-2026-9849{i}"
        payload = {"cve": cve}
        if i != 4:
            payload["policy_revision"] = policy.revision
        jobs.append(CronJob(name=cve, user_id=admin.id, status=status, action=CVE_AUTO_PATCH,
                            run_at=now + timedelta(days=1), payload=payload, selector={"agent_ids": ["a"]}))
    db.add_all(jobs)
    db.flush()
    policy.report = {"generated_at": now.isoformat(), "mode": "apply", "total": 1,
                     "hosts": [{"agent_id": "a", "state": "ready"}], "counts": {"scheduled": 1},
                     "findings": [{"agent_id": "a", "cve": jobs[0].name, "decision": "scheduled",
                                   "cron_id": str(jobs[0].id)}]}
    db.commit()
    return admin, policy, jobs


def test_clear_last_approval_pauses_only_policy_work(db, scheduled_policy):
    from fastapi import HTTPException
    from app.routers import cve_patch_policy as api
    from app.services.cve_patch_policy import scan_policy

    admin, policy, jobs = scheduled_policy
    data = api.get_policy(db, admin)
    assert data["report"]["pending_cronjobs"] == 3
    assert data["report"]["absent_cronjobs"] == 2
    body = data["config"].model_dump(exclude={"apply_agent_ids"})
    with pytest.raises(HTTPException) as missing:
        api.save_policy(api.PolicyConfig(**body), None, db, admin)
    assert missing.value.status_code == 422
    draft = api.PolicyConfig(**body, apply_agent_ids=[])
    saved = api.save_policy(draft, None, db, admin)
    assert saved["config"].mode == "disabled"
    assert saved["config"].apply_agent_ids == []
    assert saved["canceled_cronjobs"] == 3
    assert saved["report"]["pending_cronjobs"] == 0
    assert not saved["report"].get("findings")
    assert saved["next_nightly_run_at"] is saved["next_scan_at"] is None
    scan_policy(db, datetime.now(timezone.utc), 60, force=True)
    assert [job.status for job in jobs] == ["canceled"] * 3 + ["done", "scheduled"]
    with pytest.raises(HTTPException) as stale:
        api.save_policy(draft, None, db, admin)
    assert stale.value.status_code == 409
    dry = saved["config"].model_copy(update={"mode": "dry-run"})
    assert api.save_policy(dry, None, db, admin)["config"].mode == "dry-run"


def test_bulk_cancel_is_scoped_atomic_and_rechecks_scan(db, scheduled_policy):
    from fastapi import HTTPException
    from app.models import AppUser, AuditEvent
    from app.routers.cronjobs import CancelScheduled, cancel_selected, list_cronjobs

    admin, policy, jobs = scheduled_policy
    other = AppUser(username="other", role="operator", password_hash="fixture")
    db.add(other)
    db.commit()
    states = {c["name"]: c["policy_evidence"] for c in list_cronjobs(db, admin)["items"]}
    assert [states[c.name] for c in jobs] == ["matched", "absent", "absent", None, None]
    ids = [job.id for job in jobs]
    for user, chosen, absent, code in [(other, [1], False, 404), (admin, [1, 3], False, 409),
                                       (admin, [1, 0], True, 409)]:
        with pytest.raises(HTTPException) as error:
            cancel_selected(CancelScheduled(ids=[ids[i] for i in chosen], absent_only=absent), None, db, user)
        assert error.value.status_code == code
        assert jobs[1].status == "scheduled"
    report = policy.report
    for changes in ({"total": 1001}, {"discovery_pending": True}, {"hosts": [{"agent_id": "a", "state": "offline"}]}):
        policy.report = {**report, **changes}
        db.commit()
        with pytest.raises(HTTPException) as error:
            cancel_selected(CancelScheduled(ids=ids[1:3], absent_only=True), None, db, admin)
        assert error.value.status_code == 409
    policy.report = report
    db.commit()
    result = cancel_selected(CancelScheduled(ids=ids[1:3], absent_only=True), None, db, admin)
    assert result == {"canceled": 2}
    assert [job.status for job in jobs] == ["scheduled", "canceled", "canceled", "done", "scheduled"]
    assert policy.mode == "apply"
    assert len(list(db.scalars(select(AuditEvent).where(AuditEvent.action == "cronjob.cancel")))) == 2


def test_rpm_discovery_cannot_replan_from_before_patch(db, scheduled_policy):
    from app.models import Job, JobRun
    from app.services.cve_patch_policy import RPM_DISCOVERY, scan_policy
    from app.services.jobs import CVE_AUTO_PATCH

    now = datetime.now(timezone.utc)
    for job_type, age in [(RPM_DISCOVERY, 15), (CVE_AUTO_PATCH, 2)]:
        started = now - timedelta(minutes=age)
        job = Job(job_key=job_type, job_type=job_type, payload={"policy_discovery": True},
                  selector={}, created_at=started)
        db.add(job)
        db.flush()
        db.add(JobRun(job_id=job.id, agent_id="a", status="success", finished_at=started + timedelta(seconds=5),
                      stdout='[{"cve":"CVE-2026-98499","packages":["kernel.x86_64"],"severity":"important"}]'))
    db.commit()
    report = scan_policy(db, now, 300, force=True).report
    assert not report["findings"]
    assert report["discovery_pending"]
    assert report["hosts"][0]["state"] == "awaiting_repository_scan"


def _cleanup_case(db, scheduled_policy, *, apt=False):
    from app.models import CVEDefinition, CVEPackage, CVEPackageHistory, Host, HostPackage, Job, JobRun
    from app.services.cve_patch_policy import APT_REFRESH, RPM_DISCOVERY

    admin, policy, jobs = scheduled_policy
    host = db.scalar(select(Host).where(Host.agent_id == "a"))
    now = datetime.now(timezone.utc)
    policy.next_scan_at = now
    job = jobs[0]
    job.created_at = now - timedelta(minutes=20)
    job.payload = {**job.payload, "policy_lane": "scheduled", "schedule": {"kind": "once"}}
    if apt:
        host.os_id, host.os_version = "ubuntu", "24.04"
        host.package_updates_checked_at = now - timedelta(minutes=2)
        from app.services.distro_release import release_key_for_host
        db.add(CVEDefinition(cve_id=job.name, definition_data={}))
        db.flush()
        db.add(CVEPackage(cve_id=job.name, package_name="libtest", status="released", fixed_version="2",
                          release=release_key_for_host(host.os_id, host.os_version)))
    manager, arch, suffix = ("dpkg", "amd64", ":amd64") if apt else ("rpm", "x86_64", ".x86_64")
    package = HostPackage(host_id=host.id, manager=manager, name="libtest", arch=arch, version="3",
                          collected_at=now - timedelta(minutes=1))
    proof = CVEPackageHistory(id="proof", agent_id="a", cve=job.name, package="libtest" + suffix,
                              installed_at=now - timedelta(minutes=21), before_version="1",
                              fixed_version="2", after_version="2", source="dpkg" if apt else "dnf",
                              manager=manager, host_snapshot={"os_id": host.os_id, "os_version": host.os_version})
    probe = Job(job_key="cleanup-check", job_type=APT_REFRESH if apt else RPM_DISCOVERY,
                payload={"policy_discovery": True}, selector={}, created_at=now - timedelta(minutes=3))
    db.add_all([package, probe, proof])
    db.flush()
    run = JobRun(job_id=probe.id, agent_id="a", status="success", finished_at=now - timedelta(minutes=2),
                 stdout="[]")
    db.add(run)
    db.commit()
    return now, job, run, package, proof


@pytest.mark.parametrize("apt", [False, True])
def test_cleanup_after_verified_patch(db, scheduled_policy, apt):
    from app.models import AuditEvent
    from app.routers.cve_patch_policy import get_policy
    from app.services.cve_patch_policy import scan_policy, Candidate, _plan
    from app.services.cve_schedule_cleanup import CLEANUP_ACTION

    admin, policy, jobs = scheduled_policy
    now, job, run, package, proof = _cleanup_case(db, scheduled_policy, apt=apt)
    db.autoflush = False
    for _ in range(2):
        scan_policy(db, now, 300, force=True)
    assert [j.status for j in jobs] == ["canceled", "scheduled", "scheduled", "done", "scheduled"]
    [event] = list(db.scalars(select(AuditEvent).where(AuditEvent.action == CLEANUP_ACTION)))
    assert event.target_id == str(job.id) and event.meta["canceled"] is True
    assert event.meta["removed"][0]["packages"][0]["version"] == "3"
    report = get_policy(db, admin)["report"]
    assert report["pending_cronjobs"] == 2
    assert report["recent_cleanup"][0]["cve"] == job.name
    # A downgrade can make this CVE actionable again within 24 hours.
    item = Candidate("a", job.name, "repository", 7.0, packages={"libtest"}, has_fix=True)
    [row] = _plan(db, policy, [item], {"a"}, now)
    assert row["decision"] == "scheduled" and row["cron_id"] != str(job.id)


@pytest.mark.parametrize("case", [
    "offline", "failed", "incomplete", "stale", "partial", "downgrade", "no_history",
    "old_history", "before_install", "other_arch", "other_release", "dry-run", "manual",
    "running", "old_revision", "already_due", "still_affected", "probe_before_schedule",
])
def test_cleanup_requires_positive_fresh_evidence(db, scheduled_policy, case):
    from app.models import AuditEvent, Host, Job
    from app.services.cve_patch_policy import scan_policy
    from app.services.cve_schedule_cleanup import CLEANUP_ACTION

    admin, policy, _ = scheduled_policy
    now, job, run, package, proof = _cleanup_case(db, scheduled_policy)
    if case == "offline":
        db.scalar(select(Host)).last_seen = now - timedelta(days=1)
    elif case == "failed":
        run.status = "failed"
    elif case == "incomplete":
        run.stdout = '[{"cve":"invalid"}]'
    elif case == "stale":
        package.collected_at = now - timedelta(hours=2)
    elif case == "partial":
        run.status = "running"
    elif case == "downgrade":
        package.version = "1"
    elif case == "no_history":
        db.delete(proof)
    elif case == "old_history":
        proof.installed_at = now - timedelta(days=30)
    elif case == "before_install":
        proof.installed_at = now - timedelta(minutes=2)
    elif case == "other_arch":
        proof.package = "libtest.i686"
    elif case == "other_release":
        proof.host_snapshot = {"os_id": "rhel", "os_version": "8.9"}
    elif case == "dry-run":
        policy.mode = "dry-run"
    elif case == "manual":
        job.payload = {"cve": job.name}
    elif case == "running":
        job.status = "running"
    elif case == "old_revision":
        policy.revision += 1
    elif case == "already_due":
        job.run_at = now
    elif case == "still_affected":
        run.stdout = '[{"cve":"%s","severity":"moderate","packages":["libtest.x86_64"]}]' % job.name
    elif case == "probe_before_schedule":
        db.get(Job, run.job_id).created_at = now - timedelta(minutes=22)
    db.commit()
    scan_policy(db, now, 300, force=True)
    assert job.status == ("running" if case == "running" else "scheduled")
    assert not db.scalar(select(AuditEvent).where(AuditEvent.action == CLEANUP_ACTION))


def test_cleanup_keeps_other_targets(db, scheduled_policy):
    from app.models import AuditEvent
    from app.services.cve_patch_policy import scan_policy
    from app.services.cve_schedule_cleanup import CLEANUP_ACTION

    admin, policy, _ = scheduled_policy
    now, job, *_ = _cleanup_case(db, scheduled_policy)
    job.selector = {"agent_ids": ["a", "b"]}
    policy.apply_agent_ids = ["a", "b"]
    db.commit()
    scan_policy(db, now, 300, force=True)
    assert job.status == "scheduled" and job.selector == {"agent_ids": ["b"]}
    event = db.scalar(select(AuditEvent).where(AuditEvent.action == CLEANUP_ACTION))
    assert event.meta["remaining"] == ["b"] and not event.meta["canceled"]


def test_pause_then_resume_rebuilds_schedule_from_current_findings(db, scheduled_policy):
    from app.models import CronJob, Host, Job, JobRun
    from app.routers import cve_patch_policy as api
    from app.services.cve_patch_policy import RPM_DISCOVERY, scan_policy

    admin, policy, jobs = scheduled_policy
    config = api.get_policy(db, admin)["config"]
    paused = api.save_policy(config.model_copy(update={"apply_agent_ids": []}), None, db, admin)
    assert paused["config"].mode == "disabled"
    assert paused["report"]["pending_cronjobs"] == 0
    # Older clients saved approvals while paused. That alone must never start work.
    saved = api.save_policy(paused["config"].model_copy(update={"apply_agent_ids": ["a"]}), None, db, admin)
    assert saved["config"].mode == "disabled"
    assert saved["next_scan_at"] is None
    now = datetime.now(timezone.utc)
    resume = saved["config"].model_copy(update={
        "mode": "apply", "timezone": "UTC", "night_time": (now + timedelta(hours=1)).strftime("%H:%M"),
    })
    active = api.save_policy(resume, None, db, admin)
    assert active["config"].mode == "apply"
    assert active["next_scan_at"] is None
    scan_policy(db, now, 300)
    assert policy.report["discovery_pending"]
    run = db.scalar(select(JobRun).join(Job).where(Job.job_type == RPM_DISCOVERY))
    run.status = "success"
    run.finished_at = now + timedelta(seconds=5)
    run.stdout = '[{"cve":"%s","severity":"moderate","packages":["libtest.x86_64"]}]' % jobs[0].name
    db.commit()
    for seconds in (31, 332):
        tick = now + timedelta(seconds=seconds)
        db.scalar(select(Host)).last_seen = tick
        db.commit()
        scan_policy(db, tick, 300)
        report = api.get_policy(db, admin)["report"]
        assert report["pending_cronjobs"] == 1, report
        [finding] = report["findings"]
        assert finding["decision"] == "scheduled" and finding["agent_id"] == "a"
        assert finding["cve"] == jobs[0].name and finding["cron_id"] != str(jobs[0].id)
        [new] = db.scalars(select(CronJob).where(CronJob.status == "scheduled",
                        CronJob.payload["policy_revision"].as_integer() == active["config"].revision)).all()
        assert new.selector == {"agent_ids": ["a"]} and str(new.id) == finding["cron_id"]
    assert jobs[0].status == "canceled" and jobs[4].status == "scheduled"


def test_grouped_decision_has_one_schedule_and_verified_history(db, monkeypatch):
    from app.config import settings
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host, Job, JobRun, PolicyAdvisory, VerifiedRelatedFix
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.cve_patch_history import list_cve_patch_history
    from app.services.policy_intelligence import redhat_score

    now = datetime.now(timezone.utc)
    admin = AppUser(username="operator", role="admin", password_hash="fixture")
    db.add_all([admin, Host(agent_id="a", hostname="a", agent_version="1.0.3")])
    ids = ["CVE-2026-103242", "CVE-2026-1234"]
    for cve in ids:
        info = {"name": cve, "cvss3": {"status": "verified", "cvss3_base_score": "7.1"}}
        assert redhat_score(info, "unrelated") is None
        db.add(PolicyAdvisory(cve=cve, data={"redhat": redhat_score(info, cve)}, checked_at=now))
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["a"]
    monkeypatch.setattr(settings, "policy_public_feeds", True)
    candidates = [Candidate("a", cve, "RPM repository", 6.9, "moderate", {"rpm"}, True) for cve in ids]
    for _ in range(2):
        findings = _plan(db, policy, candidates, {"a"}, now)
        db.flush()
        assert {r["severity"] for r in findings} == {7.1}
        assert len({r["cron_id"] for r in findings}) == 1
        assert db.scalars(select(CronJob)).one().payload["related_cves"] == ids[1:]
    job = Job(job_key="batch", job_type="cve-auto-patch", selector={}, payload={"cve": ids[0]})
    db.add(job)
    db.flush()
    run = JobRun(job_id=job.id, agent_id="a", status="success", finished_at=now,
                 result={"outcome": "applied", "manager": "rpm", "packages": ["rpm"]})
    db.add(run)
    db.flush()
    assert not list_cve_patch_history(db, admin, ids[1], limit=10)["total"]
    db.add(VerifiedRelatedFix(run_id=run.id, cve=ids[1]))
    db.flush()
    for cve in ids:
        assert list_cve_patch_history(db, admin, cve, limit=10)["items"][0]["cve"] == cve
    assert list_cve_patch_history(db, admin, "", limit=10)["total"] == 2


def test_profiles_and_exception_expiry(db):
    from app.models import CVEPatchPolicy
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.policy_rules import Options
    from pydantic import ValidationError

    now = datetime(2026, 12, 12, 21, tzinfo=timezone.utc)
    policy = db.get(CVEPatchPolicy, 1)
    bands = [{"minimum": score, "action": action, "hours": 24}
             for score, action in [(9, "immediate"), (7, "nightly"), (4, "weekly"), (0, "report")]]
    profile = {"agents": ["a"], "name": "Canary", "bands": bands, "weekday": 0}
    with pytest.raises(ValidationError):
        Options(profiles=[profile, profile])
    policy.options = Options(profiles=[profile]).model_dump(mode="json")
    def plan(score):
        item = Candidate("a", "CVE-2026-103242", "test", score, packages={"rpm"}, has_fix=True)
        return _plan(db, policy, [item], {"a"}, now)[0]
    assert [plan(n)["action"] for n in (9.1, 9.0, 8.9, 6.9, 0, None)] == [
        "immediate", "immediate", "nightly", "weekly", "report", "review"]
    assert datetime.fromisoformat(plan(6)["run_at"]).weekday() == 0
    policy.options["exceptions"] = [dict(agent="a", cve="CVE-2026-103242", actor="admin",
                                         reason="QA", until=(now + timedelta(seconds=1)).isoformat())]
    assert plan(9)["decision"] == "excluded"
    now += timedelta(seconds=1)
    assert plan(9)["decision"] == "immediate"


def test_staged_rollout_waits_for_confirmed_healthy_canary(db, monkeypatch):
    from app.config import settings
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host, Job, JobRun
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.cronjobs import _dispatch_one

    now = datetime.now(timezone.utc)
    admin = AppUser(username="operator", role="admin", password_hash="fixture")
    db.add(admin)
    db.add_all(Host(agent_id=name, hostname=name, agent_version="1.2.0", last_seen=now) for name in "ab")
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["a", "b"]
    policy.options = dict(rollout=dict(size=2, canary=1, soak=0, failure_percent=0))
    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    candidates = [Candidate(a, "CVE-2026-1234", "test", 9.0, packages={"rpm"}, has_fix=True) for a in "ab"]
    rows = _plan(db, policy, candidates, {"a", "b"}, now)
    db.commit()
    assert [r["wave"] for r in rows] == [0, 1]
    first, second = db.scalars(select(CronJob).order_by(CronJob.payload["wave"].as_integer())).all()
    asyncio.run(_dispatch_one(db, second))
    assert second.status == "scheduled"
    asyncio.run(_dispatch_one(db, first))
    run = db.scalars(select(JobRun)).one()
    from app.services.policy_rollout import gate
    run.status = "success"
    run.result = dict(outcome="applied", health_ok=True, preflight_ok=True,
                      maintenance_reboot={"status":"pending"})
    db.commit()
    assert gate(db, first, policy, now) is None
    assert gate(db, second, policy, now) == "Waiting for reboot verification"
    run.result = {**run.result, "maintenance_reboot":{"status":"queued"}}
    db.commit()
    assert gate(db, first, policy, now) == "Waiting for reboot verification"
    for status in ("queued", "failed", "success"):
        run.status = status
        run.result = {"outcome": "applied", "health_ok": status == "success", "preflight_ok": True}
        db.commit()
        asyncio.run(_dispatch_one(db, second))
        assert second.status == ("done" if status == "success" else "scheduled")
    assert len(list(db.scalars(select(Job)))) == 2


def test_daily_digest_is_local_by_default_and_idempotent(db, monkeypatch):
    from app.models import PolicySummary
    from app.services import policy_digest as digest
    from contextlib import nullcontext
    now = datetime.now(timezone.utc).replace(hour=10)
    calls = []
    monkeypatch.setattr(digest, "SessionLocal", lambda: nullcontext(db))
    monkeypatch.setattr(digest, "deliver", lambda data: calls.append(data) or {})
    digest.tick(now)
    digest.tick(now)
    assert len(calls) == 1
    assert digest.pdf(calls[0]).startswith(b"%PDF")
    assert db.scalars(select(PolicySummary)).one().data["compliance"] is None


def test_intelligence_promotes_only_when_authorized_and_keeps_exclusions(db, monkeypatch):
    from app.config import settings
    from app.models import CVEPatchPolicy, PolicyAdvisory, AppUser, CronJob, Host
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.policy_intelligence import fetch_risk, nvd_score
    import httpx

    cve = "CVE-2026-103242"
    def feeds(request):
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json=dict(count=1, vulnerabilities=[{"cveID": cve}], dateReleased="2026-12-10"))
        return httpx.Response(200, json=dict(data=[dict(cve=cve, epss="0.5", date="2026-12-10")]))
    result = {cve: {}}
    async def collect():
        async with httpx.AsyncClient(transport=httpx.MockTransport(feeds)) as client:
            await fetch_risk(client, [cve], result)
    asyncio.run(collect())
    assert result[cve]["kev"] and result[cve]["epss"] == 0.5
    info = {"id": cve, "metrics":{"cvssMetricV31":[{"type":"Primary", "cvssData":{"baseScore":7.1}}]}}
    assert nvd_score({"vulnerabilities":[{"cve":info}]}, cve) == 7.1
    now = datetime.now(timezone.utc)
    admin = AppUser(username="operator", role="admin", password_hash="fixture")
    db.add_all([PolicyAdvisory(cve=cve, data=result[cve], checked_at=now), admin,
                Host(hostname="a", agent_id="a", agent_version="1.4.0")])
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["a"]
    monkeypatch.setattr(settings, "policy_public_feeds", True)
    candidates = [Candidate("a", cve, "test", 7.1, packages={"rpm"}, has_fix=True)]
    assert _plan(db, policy, candidates, {"a"}, now)[0]["decision"] == "scheduled"
    policy.options = {"prioritize_kev":True}
    assert _plan(db, policy, candidates, {"a"}, now)[0]["decision"] == "immediate"
    assert db.scalars(select(CronJob).where(CronJob.status == "scheduled")).one().payload["policy_lane"] == "immediate"
    policy.mode = "dry-run"
    policy.options = {"epss_threshold":50}
    assert _plan(db, policy, candidates, {"a"}, now)[0]["decision"] == "immediate"
    policy.excluded_cves = [cve]
    assert _plan(db, policy, candidates, {"a"}, now)[0]["decision"] == "excluded"


def test_cleanup_requires_evidence_for_every_group_member(db, scheduled_policy):
    from app.models import CVEPackageHistory
    from app.services.cve_patch_policy import scan_policy

    now, job, _, _, proof = _cleanup_case(db, scheduled_policy)
    related = "CVE-2026-1234567"
    job.payload = {**job.payload, "related_cves": [related]}
    db.commit()
    scan_policy(db, now, 300, force=True)
    assert job.status == "scheduled"
    db.add(CVEPackageHistory(id="proof2", agent_id="a", cve=related, package=proof.package,
                             installed_at=proof.installed_at, before_version="1",
                             fixed_version="2", after_version="2", source="dnf",
                             manager="rpm", host_snapshot=proof.host_snapshot))
    db.commit()
    scan_policy(db, now, 300, force=True)
    assert job.status == "canceled"


def test_minimum_score_precedes_profile_priority_and_exceptions(db, monkeypatch):
    from app.config import settings
    from app.models import CronJob, CVEPatchPolicy, PolicyAdvisory
    from app.services.cve_patch_policy import Candidate, _plan
    from app.services.policy_rules import Options
    from pydantic import ValidationError

    now = datetime.now(timezone.utc)
    policy = db.get(CVEPatchPolicy, 1)
    monkeypatch.setattr(settings, "policy_public_feeds", True)
    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    for invalid in (-0.1, 10.1, 4.01, True, "4"):
        with pytest.raises(ValidationError):
            Options(minimum_score=invalid)
    policy.options = Options(minimum_score=4.1).model_dump(mode="json", exclude_defaults=True)
    def plan(score, vendor=None):
        item = Candidate("a", "CVE-2026-106582", "RPM repository", score, vendor, {"openssh"}, True)
        return _plan(db, policy, [item], {"a"}, now)[0]

    assert [plan(n)["action"] for n in (0, 3.7, 4, 4.1, 8.9, 9.0, 10)] == [
        "below_minimum", "below_minimum", "below_minimum", "nightly", "nightly", "immediate", "immediate"]
    assert plan(None, "critical")["decision"] == "review"
    assert plan(3.7)["run_at"] is None
    assert not db.scalars(select(CronJob)).all()
    db.add(PolicyAdvisory(cve="CVE-2026-106582", checked_at=now,
                          data={"redhat": 3.7, "kev": True, "epss": .99}))
    db.flush()
    policy.options.update(prioritize_kev=True, epss_threshold=15, profiles=[dict(
        agents=[], name="All", weekday=0, bands=[dict(minimum=0, action="immediate", hours=1)])])
    row = plan(None, "moderate")
    assert row["decision"] == "below_minimum" and row["severity"] == 3.7
    policy.excluded_cves = ["CVE-2026-106582"]
    assert plan(None, "moderate")["decision"] == "excluded"


def test_minimum_score_apply_replans_due_group_when_one_score_drops(db, monkeypatch):
    from app.config import settings
    from app.models import AppUser, CronJob, CVEPatchPolicy, Host
    from app.services.cve_patch_policy import Candidate, _plan, job_cves

    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    now = datetime.now(timezone.utc)
    admin = AppUser(username="operator", role="admin", password_hash="fixture")
    db.add_all([admin, Host(agent_id="a", hostname="host", agent_version="2.8.0", last_seen=now)])
    db.flush()
    policy = db.get(CVEPatchPolicy, 1)
    policy.mode, policy.owner_id, policy.apply_agent_ids = "apply", admin.id, ["a"]
    policy.options = {"minimum_score": 4}
    items = [Candidate("a", f"CVE-2026-1234{i}", "test", 9.0, packages={"rpm"}, has_fix=True)
             for i in range(2)]
    _plan(db, policy, items, {"a"}, now)
    db.commit()
    first = db.scalars(select(CronJob)).one()
    assert len(job_cves(first.payload)) == 2
    items[0].score = 3.7
    _plan(db, policy, items, {"a"}, now + timedelta(seconds=1))
    db.commit()
    assert first.status == "canceled"
    active = db.scalars(select(CronJob).where(CronJob.status == "scheduled")).one()
    assert job_cves(active.payload) == [items[1].cve]
