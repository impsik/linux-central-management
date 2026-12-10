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
    assert [row["decision"] for row in _plan(db, policy, candidates[:2], {"a", "b"}, now)] == ["previously_planned"] * 2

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
