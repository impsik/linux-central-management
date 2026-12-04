import json
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

def test_autoremove_requires_a_fresh_confirmed_preview_and_queues_only_once(monkeypatch):
    from app.db import Base, get_db
    from app.deps import require_ui_user
    from app.models import AppUser, Host, Job, JobRun
    from app.routers import hosts, jobs
    from app.services.jobs import recover_stale_job_runs_for_agent

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    portal = FastAPI()
    portal.include_router(hosts.router)
    portal.include_router(jobs.router)
    dispatched = []

    async def dispatch(*, agent_ids, job_payload_builder):
        dispatched.extend(job_payload_builder(agent_id) for agent_id in agent_ids)

    monkeypatch.setattr(hosts, "push_job_to_agents", dispatch)
    with Session(engine) as db, TestClient(portal) as client:
        now = datetime.now(timezone.utc)
        for name, role in (("maintainer", "admin"), ("other", "admin"), ("viewer", "readonly")):
            db.add(AppUser(username=name, role=role, password_hash="unused"))
        db.add_all([Host(agent_id=name, hostname=name, last_seen=now) for name in ("slave", "other-host")])
        db.commit()
        actors = {account.username: account for account in db.scalars(select(AppUser))}
        user = actors["maintainer"]
        portal.dependency_overrides[get_db] = lambda: db
        portal.dependency_overrides[require_ui_user] = lambda: user
        endpoint = "/hosts/slave/packages/autoremove"
        preview_id = client.post(endpoint + "/preview").json()["job_id"]
        confirm = {"preview_job_id": preview_id, "confirmed": True}
        assert client.post(endpoint + "/apply", json=confirm).status_code == 409
        assert client.post(endpoint + "/apply", json={**confirm, "confirmed": False}).status_code == 400
        assert client.post("/hosts/other-host/packages/autoremove/apply", json=confirm).status_code == 404
        user = actors["other"]
        assert client.post(endpoint + "/apply", json=confirm).status_code == 404
        user = actors["viewer"]
        assert client.post(endpoint + "/preview").status_code == 403
        user = actors["maintainer"]

        run = db.scalar(select(JobRun).join(Job).where(Job.job_key == preview_id))
        native_plan = "The following packages will be REMOVED:\n   sample (1.0)"
        fingerprint = sha256(("apt\n" + native_plan).encode()).hexdigest()
        run.status, run.finished_at = "success", now - timedelta(minutes=11)
        run.stdout = json.dumps({"manager": "apt", "count": 1, "plan": native_plan, "fingerprint": fingerprint})
        db.commit()
        assert client.post(endpoint + "/apply", json=confirm).status_code == 409
        run.finished_at = now
        db.commit()

        response = client.get(f"/jobs/{preview_id}").json()
        assert response["result"]["plan"] == native_plan
        response = client.post(endpoint + "/apply", json=confirm)
        assert response.status_code == 200, response.text
        job_id = response.json()["job_id"]
        assert client.post(endpoint + "/apply", json=confirm).json()["job_id"] == job_id
        assert [request["type"] for request in dispatched] == ["pkg-autoremove-preview", "pkg-autoremove"]
        assert dispatched[1]["plan_fingerprint"] == fingerprint
        assert dispatched[1]["confirm_before_unix"] == int((now + timedelta(minutes=10)).timestamp())

        run = db.scalar(select(JobRun).join(Job).where(Job.job_key == job_id))
        run.status, run.started_at = "running", now - timedelta(hours=2)
        db.commit()
        assert recover_stale_job_runs_for_agent(db, "slave", now=now) == {"requeued": 0, "failed": 1}
        db.commit()
        assert client.get(f"/jobs/{job_id}").json()["runs"][0]["can_retry"] is False
        assert client.post(f"/jobs/{job_id}/requeue").status_code == 403
