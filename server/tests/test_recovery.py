from datetime import datetime, timedelta, timezone
from types import SimpleNamespace


def test_rehearsal_never_accepts_unknown_format(tmp_path):
    from app.services.backup_verification import rehearse_restore

    for suffix, data in [("dump", b"text"), ("dump", b"PGDMP"), ("db", b""), ("db", b"SQLite format 3\0broken")]:
        path = tmp_path / ("sample." + suffix)
        path.write_bytes(data)
        assert rehearse_restore(path, None)[:2] == (False, False)


def test_repository_failure_survives_cached_inventory():
    from app.services.hosts import repository_health, repository_result

    now = datetime.now(timezone.utc)
    for error, state in [("GPG error", "signature_error"), ("not registered", "subscription_error"),
                         ("no enabled repositories", "no_repositories"), ("Failed to fetch", "unavailable")]:
        host = SimpleNamespace(repository_check=dict(state=repository_result(error), time=now.timestamp()),
                               package_updates_checked_at=now)
        assert repository_health(host, now)["state"] == state
    host.repository_check["state"] = "current"
    assert repository_health(host, now + timedelta(hours=25))["state"] == "stale"


def test_worker_fail_closed_and_rollback(monkeypatch, tmp_path):
    import hashlib
    import json
    import pytest
    from fastapi import HTTPException
    from app.services import recovery

    config = tmp_path / "hosts.json"
    config.write_text(json.dumps({"vm": hashlib.sha256(b"test-token").hexdigest()}))
    monkeypatch.setattr(recovery, "CONFIG", config)
    recovery.authorize("vm", "test-token")
    with pytest.raises(HTTPException):
        recovery.authorize("other", "test-token")
    now = datetime.now(timezone.utc)
    run = SimpleNamespace(agent_id="vm", status="queued", recovery_state="preparing", result={})
    job = SimpleNamespace(job_type="pkg-upgrade")
    assert not recovery.allowed(run, job, now)
    recovery.transition(run, "ready", now)
    assert recovery.allowed(run, job, now)
    assert not recovery.allowed(run, job, now + timedelta(minutes=6))
    run.started_at, run.status = now, "running"
    with pytest.raises(HTTPException):
        recovery.transition(run, "restoring", now)
    run.recovery_state = "checking"
    recovery.transition(run, "restoring", now)
    recovery.transition(run, "restored", now)
    assert run.status == "failed"
    assert not recovery.allowed(run, job, now)


def test_real_queue_waits_for_verified_snapshot_and_external_check(tmp_path, monkeypatch):
    import json
    from uuid import UUID

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from app.models import Base, Host, JobRun
    from app.services import recovery
    from app.services.jobs import claim_queued_job_for_agent, create_job_with_runs
    from app.routers.agent import agent_job_event
    from app.schemas import JobEvent

    config = tmp_path / "hosts.json"
    config.write_text(json.dumps({"vm": "a" * 64}))
    monkeypatch.setattr(recovery, "CONFIG", config)
    monkeypatch.setattr(recovery, "recovery_status", lambda now: {"status": "verified"})
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(Host(hostname="vm", agent_id="vm"))
        db.commit()
        job = create_job_with_runs(db=db, job_type="pkg-upgrade", payload={"packages": ["jq"]}, agent_ids=["vm"])
        assert claim_queued_job_for_agent(db, "vm") is None
        row = recovery.worker_step(db, "vm", None, None)
        assert row["phase"] == "preparing"
        rid = UUID(row["run"])
        recovery.worker_step(db, "vm", rid, "ready")
        claim = claim_queued_job_for_agent(db, "vm")
        assert claim["job_id"] == job.job_key
        request = SimpleNamespace(state=SimpleNamespace(agent_auth_kind="per_agent", agent_auth_agent_id="vm"))
        event = JobEvent(agent_id="vm", job_id=job.job_key, job_nonce=claim["job_nonce"], status="success")
        agent_job_event(event, request, db)
        assert recovery.worker_step(db, "vm", None, None)["phase"] == "checking"
        assert db.get(JobRun, rid).status == "running"
        recovery.worker_step(db, "vm", rid, "committed")
        assert db.get(JobRun, rid).status == "success"
        monkeypatch.setattr(recovery, "recovery_status", lambda now: {"status": "stale"})
        create_job_with_runs(db=db, job_type="pkg-upgrade", payload={"packages": ["patch"]}, agent_ids=["vm"])
        assert recovery.worker_step(db, "vm", None, None)["phase"] == "blocked"
        assert db.scalar(select(JobRun).where(JobRun.recovery_state == "blocked")).status == "failed"
    engine.dispose()


def test_reverted_patch_is_not_applied_or_reboot_pending():
    from app.services.recovery import transition
    from app.services.jobs import cve_patch_outcome
    from app.services.cve_patch_report import patch_report_result
    run = SimpleNamespace(status="running", recovery_state="restoring",
                          result={"outcome": "applied", "maintenance_reboot": {"status": "pending"}})
    transition(run, "restored", datetime.now(timezone.utc))
    assert run.result["maintenance_reboot"]["status"] == "rolled_back"
    assert cve_patch_outcome(run.status, run.result["outcome"]) == "failed"
    assert patch_report_result(run.result) == "Update rolled back"


def test_snapshot_driver_validation(monkeypatch):
    from pathlib import Path
    import pytest
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    from guardian_snapshot import command, snapshot

    name = "lg-" + "0" * 32
    for backend, resource, action in [("libvirt", "vm", "snapshot-revert"),
                                      ("proxmox", "102", "rollback"),
                                      ("vsphere", "node", "snapshot.revert"),
                                      ("zfs", "pool/node", "rollback")]:
        config = {"backend": backend, "resource": resource}
        assert action in command(config, "restore", name)
        with pytest.raises(ValueError):
            command(config, "restore", "--invalid")
        with pytest.raises(ValueError):
            command({**config, "resource": "../node"}, "restore", name)
    with pytest.raises(ValueError):
        snapshot({"backend": "proxmox", "resource": "102"}, "restore", name)


def test_kvm_checks_guest_clock_after_snapshot_and_revert(monkeypatch):
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import guardian_snapshot as driver

    calls = []
    config = {"backend": "libvirt", "resource": "pilot", "workload": "stateless"}
    name = "lg-" + "a" * 32

    def fake_run(args, **kwargs):
        calls.append(args[3:])

    def fake_read(args, **kwargs):
        calls.append(args[3:])
        return f"Time: {int(driver.time.time())}"

    monkeypatch.setattr(driver.subprocess, "run", fake_run)
    monkeypatch.setattr(driver.subprocess, "check_output", fake_read)
    for action in ("create", "restore"):
        driver.snapshot(config, action, name)
        assert calls[-3:] == [driver.command(config, action, name)[3:],
                              ["domtime", "pilot", "--now"], ["domtime", "pilot"]]
