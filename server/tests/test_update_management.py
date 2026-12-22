from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Base, Host, AppUser, CVEPatchPolicy, JobRun
from app.routers.update_management import Change, change, overview
from app.services.update_management import Observation, observe
from app.services.jobs import create_job_with_runs, claim_queued_job_for_agent


@pytest.fixture
def fleet(monkeypatch):
    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    with Session(engine) as db:
        owner = AppUser(username="maintainer", role="admin", password_hash="unused")
        db.add(owner)
        db.flush()
        hosts = [Host(agent_id=name, hostname=name, os_id="ubuntu", last_seen=now,
                      repository_check={"state": "current", "time": int(now.timestamp())})
                 for name in ("alpha", "beta")]
        policy = CVEPatchPolicy(id=1, mode="apply", owner_id=owner.id, apply_agent_ids=["alpha", "beta"],
                                next_scan_at=now + timedelta(minutes=5),
                                report={"generated_at": now.isoformat(), "mode": "apply", "hosts": [
                                    {"agent_id": h.agent_id, "state": "ready"} for h in hosts]})
        db.add_all([*hosts, policy])
        db.commit()
        for h in hosts:
            observe(db, h, report(h), now)
        yield db, owner, hosts, policy
    engine.dispose()


def report(h, held=False):
    return Observation(agent_id=h.agent_id, backend="apt", can_manage=True, sources=[
        dict(timer="apt-daily-upgrade.timer", active=True, enabled=True, installs=True, held=held)])


def apply(db, owner, mode):
    return change(Change(mode=mode, agent_ids=["alpha", "beta"], confirm=True), None, db, owner)


def test_modes_and_reversible_handoff(fleet):
    db, owner, hosts, policy = fleet
    assert all(r["warning"] for r in overview(db, owner)["hosts"])
    assert apply(db, owner, "guardian")["updated"] == 2
    for host in hosts:
        assert observe(db, host, report(host, True), datetime.now(timezone.utc))["hold"]
    assert all(not r["warning"] and not r["pending"] for r in overview(db, owner)["hosts"])
    policy.mode = "dry-run"
    assert not observe(db, hosts[0], report(hosts[0], True), datetime.now(timezone.utc))["hold"]
    assert overview(db, owner)["hosts"][0]["warning"]
    apply(db, owner, "restore")
    assert all(h.update_mode is None for h in hosts)


@pytest.mark.parametrize("reason", ["disabled", "dry-run", "owner", "scope", "offline", "stale", "excluded",
                                   "no scan", "repository", "scanner", "no agent", "report only"])
def test_guardian_is_all_or_nothing(fleet, reason, monkeypatch):
    db, owner, hosts, p = fleet
    h = hosts[1]
    if reason in ("disabled", "dry-run"):
        p.mode = reason
    elif reason == "owner":
        p.owner_id = None
    elif reason == "scope":
        p.apply_agent_ids = ["alpha"]
    elif reason == "offline":
        h.last_seen = None
    elif reason == "excluded":
        p.excluded_agent_ids = ["beta"]
    elif reason == "stale":
        p.next_scan_at -= timedelta(days=1)
    elif reason == "repository":
        h.repository_check = {"state": "signature_error"}
    elif reason == "scanner":
        monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 0)
    elif reason == "no scan":
        p.report = {}
    elif reason == "no agent":
        h.update_evidence = None
    else:
        p.options = {"profiles": [{"agents": ["beta"], "bands": [{"action": "report"}]}]}
    db.commit()
    with pytest.raises(HTTPException) as exc:
        apply(db, owner, "guardian")
    assert exc.value.status_code == 409
    assert all(h.update_mode is None for h in hosts)


def test_mode_change_is_admin_only(fleet):
    db, owner, hosts, p = fleet
    owner.role = "operator"
    with pytest.raises(HTTPException) as exc:
        apply(db, owner, "os")
    assert exc.value.status_code == 403
    assert overview(db, owner)["hosts"] == []


@pytest.mark.parametrize("mode,kind,payload,allowed", [
    ("os", "cve-auto-patch", {}, False), ("os", "pkg-upgrade", {}, True),
    ("os", "dist-upgrade", {"cronjob_id": "id"}, False),
    ("monitor", "pkg-upgrade", {}, False), ("monitor", "inventory-now", {}, True),
    ("restore", "pkg-upgrade", {}, True)])
def test_claim_rechecks_mode_for_existing_queue(fleet, mode, kind, payload, allowed):
    db, owner, hosts, _ = fleet
    create_job_with_runs(db=db, job_type=kind, payload=payload, agent_ids=["alpha"])
    apply(db, owner, mode)
    claimed = claim_queued_job_for_agent(db, "alpha")
    assert bool(claimed) == allowed
    if not allowed:
        assert "update management" in db.scalar(select(JobRun)).error


def test_no_coverage_warning_ignores_makecache(fleet):
    db, owner, hosts, policy = fleet
    policy.mode = "dry-run"
    h = hosts[0]
    obs = Observation(agent_id=h.agent_id, backend="dnf", can_manage=True, sources=[
        dict(timer="dnf-makecache.timer", active=True, enabled=True, installs=False, held=False)])
    observe(db, h, obs, datetime.now(timezone.utc))
    row = overview(db, owner)["hosts"][0]
    assert row["native"] == "No automatic timer" and "Check coverage" in row["warning"]
    policy.mode = "apply"
    assert not overview(db, owner)["hosts"][0]["warning"]


def test_agent_evidence_requires_own_signed_https_session(fleet):
    from app.routers.agent import report_update_management
    from starlette.requests import Request
    db, owner, hosts, policy = fleet
    req = Request({"type": "http", "scheme": "https", "server": ("testserver", 443), "path": "/agent/update-management", "headers": []})
    req.state.agent_auth_kind = "per_agent"
    req.state.agent_auth_agent_id = "alpha"
    for signed, host in [(False, hosts[0]), (True, hosts[1])]:
        req.state.agent_hmac_verified = signed
        with pytest.raises(HTTPException) as exc:
            report_update_management(report(host), req, db)
        assert exc.value.status_code == 403
    assert report_update_management(report(hosts[0]), req, db) == {"hold": False}
