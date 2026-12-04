from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool


@pytest.fixture
def backlog(monkeypatch):
    from app.config import settings
    from app.db import Base, get_db
    from app.deps import require_ui_user
    from app.models import AppUser
    from app.routers.dashboard import router

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    app = FastAPI()
    app.include_router(router)

    def database():
        with Session(engine) as db:
            yield db

    def current_user():
        return AppUser(username="alice", role="operator")

    app.dependency_overrides = {get_db: database, require_ui_user: current_user}
    monkeypatch.setattr(settings, "job_queued_warn_after_seconds", 1800)
    monkeypatch.setattr(settings, "job_run_stale_after_seconds", 1800)
    monkeypatch.setattr(settings, "agent_online_grace_seconds", 30)
    with TestClient(app) as client, Session(engine) as db:
        yield client, db
    engine.dispose()


def test_backlog_prioritizes_visible_maintenance_and_caps_the_list(backlog):
    from app.models import Host, Job, JobRun

    client, db = backlog
    now = datetime.now(timezone.utc).replace(microsecond=0)
    earlier = now - timedelta(hours=2)

    def host(name, *, online=True, checked_at=now, reboot=False, owner="alice"):
        db.add(Host(
            agent_id=name, hostname=name, last_seen=now if online else earlier,
            labels={"owner": owner}, package_updates_checked_at=checked_at,
            reboot_required=reboot, reboot_required_since=earlier if reboot else None,
        ))

    def job(name, *, agent=None, job_type="pkg-upgrade", status="queued", created_at=earlier, error=None):
        job_row = Job(job_key=name, job_type=job_type, created_at=created_at, payload={}, selector={})
        db.add(job_row)
        db.flush()
        db.add(JobRun(
            job_id=job_row.id, agent_id=agent or name, status=status, error=error,
            started_at=created_at if status == "running" else None,
            finished_at=created_at if status in ("failed", "success") else None,
        ))

    for name in ("stalled", "failed", "resolved", "routine", "cancelled", "new-job", "old-resolved"):
        host(name)
    host("offline", online=False)
    host("private", online=False, owner="bob")
    host("restart", reboot=True)
    host("never-checked", checked_at=None)
    host("stale-check", checked_at=now - timedelta(days=2))
    job("offline")
    job("stalled", status="running")
    job("failed", status="failed")
    job("private", created_at=earlier - timedelta(minutes=1))
    job("routine", job_type="query-services", status="running")
    job("cancelled", status="failed", error="Cancelled by operator")
    job("new-job", created_at=now)
    job("prior-failure", agent="resolved", status="failed")
    job("later-success", agent="resolved", status="success", created_at=now)
    job("old-queued", agent="old-resolved", created_at=now - timedelta(days=3))
    job("old-success", agent="old-resolved", status="success", created_at=now - timedelta(days=2))
    db.commit()

    response = client.get("/dashboard/maintenance-backlog")
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 6
    assert [(item["kind"], item["host"]["agent_id"]) for item in data["items"]] == [
        ("offline_job", "offline"), ("stalled_job", "stalled"), ("failed_job", "failed"),
        ("reboot_required", "restart"), ("update_check_due", "never-checked"),
    ]
    assert data["items"][0]["job_id"] == "offline"
    assert data["items"][3]["since"] == earlier.isoformat()


def test_empty_inventory_makes_the_host_current_and_tracks_the_reboot_transition(backlog):
    from app.models import Host
    from app.routers.agent import agent_inventory_package_updates
    from app.schemas import PackageUpdatesInventory

    client, db = backlog
    now = datetime.now(timezone.utc).replace(microsecond=0)
    db.add(Host(agent_id="node", hostname="node", labels={"owner": "alice"}))
    db.commit()

    def report(checked_at, reboot_required):
        payload = PackageUpdatesInventory(
            agent_id="node", checked_at_unix=int(checked_at.timestamp()), reboot_required=reboot_required,
        )
        agent_inventory_package_updates(payload, Request({"type": "http"}), db)

    assert client.get("/dashboard/maintenance-backlog").json()["items"][0]["kind"] == "update_check_due"
    first_observed = now - timedelta(minutes=2)
    report(first_observed, True)
    report(now - timedelta(minutes=1), True)
    report(now - timedelta(minutes=3), False)
    items = client.get("/dashboard/maintenance-backlog").json()["items"]
    assert [item["kind"] for item in items] == ["reboot_required"]
    assert items[0]["since"] == first_observed.isoformat()
    report(now, False)
    assert client.get("/dashboard/maintenance-backlog").json()["items"] == []


def test_next_maintenance_window_for_an_overnight_schedule(monkeypatch):
    from app.config import settings
    from app.services.maintenance import next_maintenance_window_start

    monkeypatch.setattr(settings, "maintenance_window_enabled", True)
    monkeypatch.setattr(settings, "maintenance_window_timezone", "Europe/Tallinn")
    monkeypatch.setattr(settings, "maintenance_window_start_hhmm", "23:00")
    monkeypatch.setattr(settings, "maintenance_window_end_hhmm", "03:00")

    closed = datetime(2026, 11, 22, 14, tzinfo=timezone.utc)
    assert next_maintenance_window_start(closed).isoformat() == "2026-11-22T23:00:00+02:00"
    opened = datetime(2026, 11, 23, 0, tzinfo=timezone.utc)
    assert next_maintenance_window_start(opened) is None


@pytest.mark.parametrize("os_id", ["ubuntu", "rhel"])
def test_explicit_reboot_checks_distinguish_unknown_and_ignore_delayed_reports(backlog, os_id):
    from app.models import Host
    from app.routers.agent import agent_inventory_package_updates
    from app.schemas import PackageUpdatesInventory, RebootCheck
    from app.services.hosts import reboot_state

    client, db = backlog
    now = datetime.now(timezone.utc)
    host = Host(agent_id=os_id, hostname=os_id, os_id=os_id, labels={"owner": "alice"})
    db.add(host)
    db.commit()
    assert reboot_state(host) == "unknown"

    def report(stamp, required, *, legacy=False):
        payload = PackageUpdatesInventory(
            agent_id=os_id, checked_at_unix=int(stamp.timestamp()),
            reboot_required=required if legacy else None,
            reboot_check=None if legacy else RebootCheck(checked_at=stamp, reboot_required=required),
        )
        agent_inventory_package_updates(payload, Request({"type": "http"}), db)

    report(now - timedelta(minutes=4), True)
    assert reboot_state(host) == "required"
    item = client.get("/dashboard/maintenance-backlog").json()["items"][0]
    assert item["kind"] == "reboot_required" and item["host"]["reboot_checked_at"]
    report(now - timedelta(minutes=5), False)
    report(now - timedelta(minutes=3), False, legacy=True)
    assert reboot_state(host) == "required"
    report(now - timedelta(minutes=2), None)
    assert reboot_state(host) == "unknown" and host.reboot_checked_at
    assert client.get("/dashboard/maintenance-backlog").json()["items"][0]["kind"] == "reboot_required"
    report(now, False)
    assert reboot_state(host) == "not_required"
    assert client.get("/dashboard/maintenance-backlog").json()["items"] == []
