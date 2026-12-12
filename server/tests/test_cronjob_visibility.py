import importlib
import asyncio
import sys
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from starlette.requests import Request


def _reload_app_modules():
    for name in list(sys.modules.keys()):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)


@pytest.mark.parametrize(("kind", "expected"), [
    ("daily", "2026-10-26T01:30:00+00:00"),
    ("weekly", "2026-11-01T01:30:00+00:00"),
    ("monthly", "2026-11-25T01:30:00+00:00"),
])
def test_first_recurring_run_stays_in_the_future_during_clock_change(monkeypatch, kind, expected):
    from app.models import AppUser, Base, CronJob, Host
    from app.routers import cronjobs

    class RepeatedHour(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 10, 25, 1, 10, tzinfo=timezone.utc).astimezone(tz)

    monkeypatch.setattr(cronjobs, "datetime", RepeatedHour)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as db:
            user = AppUser(username="scheduler", role="admin", password_hash="fixture")
            db.add_all([user, Host(agent_id="node", hostname="node")])
            db.commit()
            request = Request({"type": "http", "headers": []})
            payload = cronjobs.CronJobCreate(
                action="inventory-now", agent_ids=["node"], schedule_kind=kind,
                timezone="Europe/Tallinn", time_hhmm="03:30", weekday=6, day_of_month=25,
            )
            result = cronjobs.create_cronjob(payload, request, db, user)
            cron = db.get(CronJob, UUID(result["id"]))
            assert cron.run_at.replace(tzinfo=timezone.utc).isoformat() == expected
    finally:
        engine.dispose()


def test_admin_sees_all_cronjobs_and_regular_user_sees_only_own(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    _reload_app_modules()

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from fastapi.testclient import TestClient

    run_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    with TestClient(app) as admin_client:
        r = admin_client.post(
            "/agent/register",
            json={
                "agent_id": "srv-admin",
                "hostname": "srv-admin",
                "os_id": "ubuntu",
                "os_version": "24.04",
                "kernel": "test",
                "labels": {"owner": "admin"},
            },
        )
        assert r.status_code == 200, r.text

        r = admin_client.post(
            "/agent/register",
            json={
                "agent_id": "srv-op1",
                "hostname": "srv-op1",
                "os_id": "ubuntu",
                "os_version": "24.04",
                "kernel": "test",
                "labels": {"owner": "op1"},
            },
        )
        assert r.status_code == 200, r.text

        login_admin = admin_client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin-password-123"},
        )
        assert login_admin.status_code == 200, login_admin.text
        csrf_admin = admin_client.cookies.get("fleet_csrf")
        admin_headers = {"X-CSRF-Token": csrf_admin} if csrf_admin else {}

        reg = admin_client.post(
            "/auth/register",
            json={"username": "op1", "password": "pw-12345678"},
            headers=admin_headers,
        )
        assert reg.status_code == 200, reg.text

        cron_admin = admin_client.post(
            "/cronjobs",
            json={
                "name": "admin inventory",
                "run_at": run_at,
                "action": "inventory-now",
                "agent_ids": ["srv-admin"],
                "schedule_kind": "once",
                "timezone": "UTC",
            },
            headers=admin_headers,
        )
        assert cron_admin.status_code == 200, cron_admin.text
        admin_cron_id = cron_admin.json()["id"]

        with TestClient(app) as user_client:
            login_user = user_client.post(
                "/auth/login",
                json={"username": "op1", "password": "pw-12345678"},
            )
            assert login_user.status_code == 200, login_user.text
            csrf_user = user_client.cookies.get("fleet_csrf")
            user_headers = {"X-CSRF-Token": csrf_user} if csrf_user else {}

            cron_user = user_client.post(
                "/cronjobs",
                json={
                    "name": "user inventory",
                    "run_at": run_at,
                    "action": "inventory-now",
                    "agent_ids": ["srv-op1"],
                    "schedule_kind": "once",
                    "timezone": "UTC",
                },
                headers=user_headers,
            )
            assert cron_user.status_code == 200, cron_user.text
            user_cron_id = cron_user.json()["id"]

            user_list = user_client.get("/cronjobs")
            assert user_list.status_code == 200, user_list.text
            user_items = user_list.json().get("items") or []
            assert {it["id"] for it in user_items} == {user_cron_id}
            assert all(it.get("owner_username") == "op1" for it in user_items)

        relogin_admin = admin_client.post(
            "/auth/login",
            json={"username": "admin", "password": "admin-password-123"},
        )
        assert relogin_admin.status_code == 200, relogin_admin.text
        csrf_admin = admin_client.cookies.get("fleet_csrf")
        admin_headers = {"X-CSRF-Token": csrf_admin} if csrf_admin else {}

        admin_list = admin_client.get("/cronjobs")
        assert admin_list.status_code == 200, admin_list.text
        admin_items = admin_list.json().get("items") or []
        assert {it["id"] for it in admin_items} == {admin_cron_id, user_cron_id}
        owners = {it["id"]: it.get("owner_username") for it in admin_items}
        assert owners[admin_cron_id] == "admin"
        assert owners[user_cron_id] == "op1"
        admin_item = next(it for it in admin_items if it["id"] == admin_cron_id)
        assert admin_item["schedule"] == {"kind": "once", "timezone": "UTC", "time_hhmm": None, "weekday": None, "day_of_month": None}
        assert admin_item["created_at"]

        audit = admin_client.get(f"/cronjobs/{admin_cron_id}/audit")
        assert audit.status_code == 200, audit.text
        create_event = audit.json()["items"][0]
        assert create_event["action"] == "cronjob.create"
        assert create_event["actor_username"] == "admin"
        assert create_event["meta"]["timezone"] == "UTC"
        assert create_event["meta"]["target_count"] == 1

        canceled = admin_client.post(f"/cronjobs/{admin_cron_id}/cancel", headers=admin_headers)
        assert canceled.status_code == 200, canceled.text
        audit_after_cancel = admin_client.get(f"/cronjobs/{admin_cron_id}/audit")
        assert [event["action"] for event in audit_after_cancel.json()["items"][:2]] == [
            "cronjob.cancel",
            "cronjob.create",
        ]


def test_security_campaign_cronjob_dispatch_creates_patch_campaign(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    _reload_app_modules()

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from fastapi.testclient import TestClient

    with TestClient(app):
        db_mod = importlib.import_module("app.db")
        models = importlib.import_module("app.models")
        cronjobs = importlib.import_module("app.services.cronjobs")

        with db_mod.SessionLocal() as db:
            user = models.AppUser(username="cron-admin", password_hash="x", role="admin")
            db.add(user)
            db.flush()
            db.add(models.Host(agent_id="srv-sec", hostname="srv-sec", labels={}))
            db.add(
                models.CronJob(
                    user_id=user.id,
                    name="security now",
                    run_at=datetime.now(timezone.utc) - timedelta(minutes=1),
                    action="security-campaign",
                    payload={},
                    selector={"agent_ids": ["srv-sec"]},
                    status="scheduled",
                )
            )
            db.commit()

        asyncio.run(cronjobs._run_tick())

        with db_mod.SessionLocal() as db:
            campaign = db.query(models.PatchCampaign).one()
            assert campaign.selector == {"labels": None, "agent_ids": ["srv-sec"]}
            assert campaign.created_by == "cron"
            cron = db.query(models.CronJob).filter_by(name="security now").one()
            assert cron.status == "done"
            run = db.query(models.CronJobRun).one()
            assert run.status == "success"
            assert run.job_key == f"patch-campaign:{campaign.campaign_key}"


def test_recurring_cronjob_missed_window_is_skipped_not_caught_up(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    _reload_app_modules()

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from fastapi.testclient import TestClient

    with TestClient(app):
        db_mod = importlib.import_module("app.db")
        models = importlib.import_module("app.models")
        cronjobs = importlib.import_module("app.services.cronjobs")

        missed_run_at = datetime.now(timezone.utc).replace(hour=3, minute=0, second=0, microsecond=0)
        if missed_run_at > datetime.now(timezone.utc) - timedelta(minutes=30):
            missed_run_at -= timedelta(days=1)

        with db_mod.SessionLocal() as db:
            user = models.AppUser(username="cron-admin", password_hash="x", role="admin")
            db.add(user)
            db.flush()
            db.add(models.Host(agent_id="srv-sec", hostname="srv-sec", labels={}))
            db.add(
                models.CronJob(
                    user_id=user.id,
                    name="missed security daily",
                    run_at=missed_run_at,
                    action="security-campaign",
                    payload={
                        "schedule": {
                            "kind": "daily",
                            "timezone": "UTC",
                            "time_hhmm": "03:00",
                        },
                    },
                    selector={"agent_ids": ["srv-sec"]},
                    status="scheduled",
                )
            )
            db.commit()

        asyncio.run(cronjobs._run_tick())

        with db_mod.SessionLocal() as db:
            assert db.query(models.PatchCampaign).count() == 0
            cron = db.query(models.CronJob).filter_by(name="missed security daily").one()
            assert cron.status == "scheduled"
            next_run_at = cron.run_at
            if next_run_at.tzinfo is None:
                next_run_at = next_run_at.replace(tzinfo=timezone.utc)
            assert next_run_at > datetime.now(timezone.utc)
            assert next_run_at.hour == 3
            assert next_run_at.minute == 0
            run = db.query(models.CronJobRun).one()
            assert run.status == "skipped"
            assert "missed scheduled time" in run.error
