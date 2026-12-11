import asyncio
import importlib
import json
import sys
from datetime import datetime, timedelta, timezone
from io import BytesIO
from uuid import UUID
from zipfile import ZipFile

from fastapi.testclient import TestClient
from sqlalchemy import select


def test_cve_schedule_dispatches_targeted_work_and_surfaces_reboot_and_history(monkeypatch):
    for key, value in {
        "DATABASE_URL": "sqlite+pysqlite:///:memory:",
        "BOOTSTRAP_USERNAME": "admin",
        "BOOTSTRAP_PASSWORD": "admin-password-123",
        "MFA_REQUIRE_FOR_PRIVILEGED": "false",
        "ALLOW_INSECURE_NO_AGENT_TOKEN": "true",
        "DB_AUTO_CREATE_TABLES": "true",
        "DB_REQUIRE_MIGRATIONS_UP_TO_DATE": "false",
        "UI_COOKIE_SECURE": "false",
    }.items():
        monkeypatch.setenv(key, value)
    for name in list(sys.modules):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)
    app = importlib.import_module("app.app_factory").create_app()

    from app.db import SessionLocal
    from app.models import AppUser, CronJob, CronJobRun, Host, Job, JobRun
    from app.services.cronjobs import _dispatch_one

    cve = "CVE-2026-66046"
    node_ids = ["qa-apt", "qa-rpm", "qa-offline"]
    now = datetime.now(timezone.utc)
    with TestClient(app) as client:
        login = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert login.status_code == 200, login.text
        csrf = {"X-CSRF-Token": client.cookies.get("fleet_csrf", "")}
        with SessionLocal() as db:
            for aid, distro in zip(node_ids, ("ubuntu", "rhel", "debian")):
                db.add(Host(agent_id=aid, hostname=aid, os_id=distro))
            db.commit()

        payload = {
            "action": "cve-auto-patch", "cve": "invalid", "agent_ids": node_ids,
            "schedule_kind": "daily", "timezone": "Europe/Tallinn", "time_hhmm": "03:30",
        }
        assert client.post("/cronjobs", headers=csrf, json=payload).status_code == 400
        payload["cve"] = cve.lower()
        response = client.post("/cronjobs", headers=csrf, json=payload)
        assert response.status_code == 200, response.text
        cron_key = UUID(response.json()["id"])
        assert client.get("/cronjobs").json()["items"][0]["cve"] == cve

        with SessionLocal() as db:
            cron = db.get(CronJob, cron_key)
            cron.run_at = now - timedelta(seconds=10)
            db.commit()
            asyncio.run(_dispatch_one(db, cron))
            assert cron.status == "scheduled"
            assert cron.run_at.replace(tzinfo=timezone.utc) > now
            scheduled_run = db.scalar(select(CronJobRun).where(CronJobRun.cron_job_id == cron_key))
            job_key = scheduled_run.job_key
            assert db.scalar(select(Job).where(Job.job_key == job_key)).created_by == "admin"

        for aid in node_ids[:2]:
            response = client.get("/agent/next-job", params={"agent_id": aid, "wait_s": 0})
            assert response.status_code == 200, response.text
            job = response.json()["job"]
            assert job["type"] == "cve-auto-patch"
            assert job["cve"] == cve
            assert job["run_before_unix"] > now.timestamp()
            applied = aid == "qa-apt"
            result = {
                "outcome": "applied" if applied else "awaiting_fix",
                "packages": ["libexpat1:amd64"] if applied else [],
                "manager": "dpkg" if applied else "rpm",
            }
            if applied:
                result.update(
                    installed_at=now.isoformat(),
                    reboot_check={"reboot_required": True, "checked_at": now.isoformat()},
                    manual_services=["docker.service"],
                )
            event = {
                "agent_id": aid, "job_id": job_key, "job_nonce": job["job_nonce"],
                "status": "failed" if applied else "success", "stdout": json.dumps(result),
            }
            if applied:
                event.update(error="manual service restart required: docker.service", stderr="Complete!\n")
            response = client.post("/agent/job-event", json=event)
            assert response.status_code == 200, response.text

        notice = client.get("/dashboard/notifications", params={"limit": 1}).json()["items"][0]
        assert notice["kind"] == "manual_reboot_required"
        assert notice["title"] == "1 host requires a manual reboot"
        assert notice["detail"] == "qa-apt"
        assert client.get("/dashboard/notifications", params={"limit": 1}).json()["items"][0]["id"] == notice["id"]
        runs = client.get(f"/cronjobs/{cron_key}/runs").json()["items"]
        assert runs[0]["targets"] == {"applied_with_warnings": 1, "awaiting_fix": 1, "queued": 1, "reboot_required": 1}
        expected_stderr = ("CVE fix installed with warnings: manual service restart required: docker.service"
                           "\n\nPackage manager output:\nComplete!\n")
        stderr = client.get(f"/jobs/{job_key}/runs/qa-apt/stderr.txt")
        assert stderr.status_code == 200 and stderr.text == expected_stderr
        archive = client.get(f"/jobs/{job_key}/logs.zip")
        assert archive.status_code == 200
        with ZipFile(BytesIO(archive.content)) as logs:
            assert logs.read("qa-apt/stderr.txt").decode() == expected_stderr
        history = client.get("/reports/cve-patch-history", params={"cve": cve}).json()["items"]
        assert [record["agent_id"] for record in history] == ["qa-apt"]
        assert history[0]["outcome"] == "applied"
        assert datetime.fromisoformat(history[0]["installed_at"]) == now
        assert history[0]["initiated_by"] == "Cronjob · admin"

        response = client.post(f"/cronjobs/{cron_key}/cancel", headers=csrf)
        assert response.status_code == 200, response.text
        with SessionLocal() as db:
            original_job = db.scalar(select(Job).where(Job.job_key == job_key))
            offline = db.scalar(select(JobRun).where(JobRun.job_id == original_job.id, JobRun.agent_id == "qa-offline"))
            assert offline.status == "failed"
            assert offline.error.startswith("Cancelled")
            assert db.scalars(select(Job).where(Job.job_type == "reboot")).all() == []
            user = db.scalar(select(AppUser).where(AppUser.username == "admin"))
            user.role = "operator"
            db.commit()

        response = client.post("/cronjobs", headers=csrf, json=payload)
        assert response.status_code == 403, response.text
        assert not client.get("/cronjobs").json()["can_schedule_cve_patch"]
        assert all(item["kind"] != "manual_reboot_required" for item in client.get("/dashboard/notifications").json()["items"])
