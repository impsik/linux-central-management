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
    run.status = "success"
    recovery.transition(run, "restoring", now)
    recovery.transition(run, "restored", now)
    assert run.status == "failed"
    assert not recovery.allowed(run, job, now)
