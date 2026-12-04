import importlib


def test_jobs_preflight_and_dry_run_no_job_creation(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    monkeypatch.setenv("AGENT_ONLINE_GRACE_SECONDS", "3600")

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post(
            "/agent/register",
            json={
                "agent_id": "srv-online",
                "hostname": "srv-online",
                "os_id": "ubuntu",
                "os_version": "22.04",
                "kernel": "test",
                "labels": {"env": "test"},
            },
        )
        assert r.status_code == 200, r.text

        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text
        csrf = client.cookies.get("fleet_csrf")
        headers = {"X-CSRF-Token": csrf} if csrf else {}

        p = client.post("/jobs/preflight", json={"agent_ids": ["srv-online", "srv-unknown"]}, headers=headers)
        assert p.status_code == 200, p.text
        pre = p.json()
        assert "srv-online" in pre["targeted_hosts"]
        assert "srv-unknown" in pre["offline_or_unreachable"]

        before = client.get("/jobs", params={"type": "dist-upgrade", "limit": 200}, headers=headers)
        assert before.status_code == 200, before.text
        before_count = int(before.json().get("total", 0))

        r = client.post("/jobs/dist-upgrade", json={"agent_ids": ["srv-online"], "dry_run": True}, headers=headers)
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["dry_run"] is True
        assert data["type"] == "dist-upgrade"
        assert data["predicted_actions"][0]["agent_id"] == "srv-online"

        after = client.get("/jobs", params={"type": "dist-upgrade", "limit": 200}, headers=headers)
        assert after.status_code == 200, after.text
        after_count = int(after.json().get("total", 0))
        assert after_count == before_count, f"dry-run created dist-upgrade jobs (before={before_count}, after={after_count})"


def test_pkg_upgrade_dry_run_returns_predicted_packages(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    monkeypatch.setenv("AGENT_ONLINE_GRACE_SECONDS", "3600")

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post(
            "/agent/register",
            json={
                "agent_id": "srv-001",
                "hostname": "srv-001",
                "os_id": "ubuntu",
                "os_version": "22.04",
                "kernel": "test",
                "labels": {"env": "test"},
            },
        )
        assert r.status_code == 200, r.text

        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text
        csrf = client.cookies.get("fleet_csrf")
        headers = {"X-CSRF-Token": csrf} if csrf else {}

        before = client.get("/jobs", params={"type": "pkg-upgrade", "limit": 200}, headers=headers)
        assert before.status_code == 200, before.text
        before_count = int(before.json().get("total", 0))

        r = client.post(
            "/jobs/pkg-upgrade",
            json={"agent_ids": ["srv-001"], "packages": ["bash"], "dry_run": True},
            headers=headers,
        )
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["dry_run"] is True
        assert data["predicted_actions"][0]["packages"] == ["bash"]

        after = client.get("/jobs", params={"type": "pkg-upgrade", "limit": 200}, headers=headers)
        assert after.status_code == 200, after.text
        after_count = int(after.json().get("total", 0))
        assert after_count == before_count

        for agent_id, os_id, version in (("srv-rhel", "rhel", "9.9"), ("srv-debian", "debian", "13")):
            registered = client.post("/agent/register", json={
                "agent_id": agent_id, "hostname": agent_id, "os_id": os_id, "os_version": version,
                "kernel": "test", "labels": {"env": "test"},
            })
            assert registered.status_code == 200, registered.text

        plan = {"srv-001": ["libssl3"], "srv-rhel": ["openssl-libs.x86_64"]}
        body = {"agent_ids": ["srv-001", "srv-rhel", "srv-debian"], "cve": "cve-2026-1234", "packages_by_agent": plan}
        dry_run = client.post("/jobs/pkg-upgrade", json={**body, "dry_run": True}, headers=headers)
        assert dry_run.status_code == 200, dry_run.text
        assert dry_run.json()["type"] == "cve-upgrade"
        assert {action["agent_id"]: action["packages"] for action in dry_run.json()["predicted_actions"]} == plan

        missing_plan = client.post("/jobs/pkg-upgrade", json={**body, "packages_by_agent": {}}, headers=headers)
        assert missing_plan.status_code == 400
        created = client.post("/jobs/pkg-upgrade", json=body, headers=headers)
        assert created.status_code == 200, created.text
        job = client.get(f"/jobs/{created.json()['job_id']}", headers=headers).json()
        assert job["type"] == "cve-upgrade"
        assert job["payload"]["cve"] == "CVE-2026-1234"
        assert job["payload"]["packages_by_agent"] == plan
        assert {run["agent_id"] for run in job["runs"]} == set(plan)

        from sqlalchemy import select
        from app.db import SessionLocal
        from app.models import Job
        from app.services.jobs import build_agent_job_payload

        with SessionLocal() as db:
            queued = db.scalar(select(Job).where(Job.job_key == created.json()["job_id"]))
            polled = build_agent_job_payload(queued, "srv-rhel")
        assert polled["type"] == "cve-upgrade"
        assert polled["cve"] == "CVE-2026-1234"
        assert polled["packages"] == ["openssl-libs.x86_64"]
