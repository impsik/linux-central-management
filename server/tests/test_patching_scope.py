"""Campaign access checks against a disposable SQLite database, with no scheduler."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool


@pytest.fixture
def portal(monkeypatch):
    from app.db import Base, get_db
    from app.deps import require_admin_user, require_ui_user
    from app.models import AppUser, AppUserScope, Host, HostPackageUpdate
    from app.routers import approvals, patching

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    app = FastAPI()
    app.include_router(patching.router)
    app.include_router(approvals.router)
    monkeypatch.setattr(patching, "is_approval_required", lambda action: False)
    monkeypatch.setattr(patching, "assert_action_allowed_now", lambda action: None)
    with Session(engine) as db:
        user = AppUser(username="operator", role="operator", password_hash="")
        admin = AppUser(username="approver", role="admin", password_hash="")
        owned = Host(agent_id="own", hostname="one", labels={"owner": "operator", "env": "qa"})
        team = Host(agent_id="team", hostname="two", labels={"team": "blue", "env": "qa"})
        other = Host(agent_id="other", hostname="three", labels={"team": "red", "env": "qa"})
        db.add_all([user, admin, owned, team, other])
        db.flush()
        db.add(AppUserScope(user_id=user.id, selector={"team": ["blue"]}))
        for host, name, available in [(owned, "a", True), (owned, "b", True), (team, "c", False), (other, "d", True)]:
            db.add(HostPackageUpdate(host_id=host.id, name=name, update_available=available))
        db.commit()
        app.dependency_overrides[get_db] = lambda: db
        app.dependency_overrides[require_ui_user] = lambda: user
        app.dependency_overrides[require_admin_user] = lambda: admin
        with TestClient(app) as client:
            yield client, db, user, team
    engine.dispose()


CREATE = "/patching/campaigns/security-updates"


def payload(*ids):
    return {
        "agent_ids": list(ids),
        "rings": [{"name": agent, "agent_ids": [agent]} for agent in ids],
        "window_start": "2030-01-01T01:00:00Z",
        "window_end": "2030-01-01T02:00:00Z",
        "rollout_controls": {"progressive": True, "auto_pause_enabled": True, "failure_threshold_percent": 25},
    }


def test_dashboard_and_preview_intersect_label_filter_with_owner_and_scope(portal):
    client, db, user, _ = portal
    dashboard = client.get("/patching/dashboard?labels=env=qa").json()
    assert dashboard["hosts"] == {"total": 2, "with_updates": 1}
    assert dashboard["updates"] == {"total": 2}
    assert client.get("/patching/dashboard?labels=team=red").json()["hosts"]["total"] == 0
    preview = client.post(CREATE + "/preview", json={"agent_ids": ["own", "other"]}).json()
    assert preview["resolved_agent_ids"] == preview["selector"]["agent_ids"] == ["own"]
    user.role = "admin"
    db.commit()
    assert client.get("/patching/dashboard").json()["hosts"] == {"total": 3, "with_updates": 2}


def test_readonly_can_view_but_not_create_or_change_campaign(portal):
    client, db, user, _ = portal
    cid = client.post(CREATE, json=payload("own", "team")).json()["campaign_id"]
    path = "/patching/campaigns/" + cid
    user.role = "readonly"
    db.commit()
    assert client.get(path).status_code == client.get(path + "/rollout").status_code == 200
    assert client.post(CREATE, json=payload("own")).status_code == 403
    for action in ("pause", "resume", "approve-next"):
        assert client.post(path + "/" + action).status_code == 403


def test_partial_campaign_visibility_denies_the_entire_rollout(portal):
    client, db, user, team = portal
    assert client.post(CREATE, json=payload("own", "other")).status_code == 400
    cid = client.post(CREATE, json=payload("own", "team")).json()["campaign_id"]
    path = "/patching/campaigns/" + cid
    assert client.post(path + "/pause").status_code == 200
    team.labels = {"team": "red"}
    db.commit()
    assert client.get(path).status_code == client.get(path + "/rollout").status_code == 404
    for action in ("pause", "resume", "approve-next"):
        assert client.post(path + "/" + action).status_code == 404
    user.role = "admin"
    db.commit()
    rollout = client.get(path + "/rollout").json()["rollout"]
    assert rollout["paused"] and rollout["approved_through_ring"] == 0


@pytest.mark.parametrize("change", ["scope", "role", "disabled", "none"])
def test_approval_rechecks_requester_and_preserves_wave_limits(portal, monkeypatch, change):
    from app.models import PatchCampaign
    from app.routers import patching

    client, db, user, team = portal
    monkeypatch.setattr(patching, "is_approval_required", lambda action: True)
    request_id = client.post(CREATE, json=payload("own", "team")).json()["request_id"]
    if change == "scope":
        team.labels = {}
    elif change == "role":
        user.role = "readonly"
    elif change == "disabled":
        user.is_active = False
    db.commit()
    approval = client.post(f"/approvals/admin/{request_id}/approve")
    if change != "none":
        assert approval.status_code == 403
        assert db.query(PatchCampaign).count() == 0
        return
    assert approval.json()["status"] == "executed"
    cid = approval.json()["execution_ref"]
    rollout = client.get(f"/patching/campaigns/{cid}/rollout").json()["rollout"]
    assert rollout["progressive"] and rollout["approved_through_ring"] == 0
    assert rollout["auto_pause_enabled"] and rollout["failure_threshold_percent"] == 25
