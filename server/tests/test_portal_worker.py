from datetime import datetime, timezone, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def store(monkeypatch):
    from app.db import Base
    from app.services import portal_worker as worker

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    session = sessionmaker(engine)
    monkeypatch.setattr(worker, "SessionLocal", session)
    yield worker, session
    engine.dispose()


def test_daily_schedule_and_dst(store):
    worker, _ = store
    utc = timezone.utc
    day = datetime(2026, 12, 15, tzinfo=utc)
    assert worker.next_run(worker.Schedule(), day, 43200) == day + timedelta(hours=12)
    daily = worker.Schedule(mode="daily")
    assert worker.next_run(daily, day, 43200) == day + timedelta(days=1)
    daily = worker.Schedule(mode="daily", at="03:30")
    # Spring skips 03:30 in Tallinn, autumn repeats it. Never run twice.
    assert worker.next_run(daily, datetime(2026, 3, 29, tzinfo=utc), 300) == datetime(2026, 3, 29, 1, 30, tzinfo=utc)
    assert worker.next_run(daily, datetime(2026, 10, 25, 0, 30, tzinfo=utc), 300) == datetime(2026, 10, 26, 1, 30, tzinfo=utc)
    for invalid in [{"zone": "/tmp"}, {"at": "24:00"}, {"scope": "other"}]:
        with pytest.raises(ValidationError):
            worker.Schedule(**invalid)


def test_managed_releases_and_interruptions(store):
    worker, session = store
    with session.begin() as db:
        assert worker.inventory(db, "inventory") == ([], False)
        for i, (os, version) in enumerate([("ubuntu", "24.04"), ("ubuntu", "24.04"),
                                          ("rhel", "9.9"), ("debian", "sid"), ("debian", "12")]):
            db.add(worker.Host(agent_id=str(i), hostname="host-"+str(i), os_id=os, os_version=version))
    activity = {}
    assert worker._tick(activity, None, 0, 43200, True) == ["noble", "bookworm", "sid"]
    assert worker._tick(activity, None, 0, 43200, False) is None
    assert worker._tick({}, None, 300, 43200, True) == ["noble", "bookworm", "sid"]
    assert worker._tick({}, {"processed": 10}, 300, 43200, False) is None
    with session() as db:
        assert db.get(worker.PortalWorker, 1).last_result == {"processed": 10}
        assert worker.inventory(db, "all")[0] == worker.SUPPORTED_RELEASES


def test_performance_admin_and_manual_requests(store, monkeypatch):
    from app.config import settings
    from app.db import get_db
    from app.deps import require_admin_user
    from app.models import AppUser, Job, JobRun
    from app.routers.dashboard import router

    worker, session = store
    def database():
        with session() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = database
    monkeypatch.setattr(settings, "cve_sync_enabled", True)
    with TestClient(app) as client:
        path = "/dashboard/performance"
        assert client.get(path).status_code == 401
        assert client.post(path + "/sync").status_code == 401
        assert client.put(path + "/schedule", json={}).status_code == 401
        app.dependency_overrides[require_admin_user] = lambda: AppUser(username="test", role="admin")
        assert client.post(path + "/sync").status_code == 409
        worker._tick({}, None, 300, 43200, True)
        assert client.put(path + "/schedule", json={"at": "12:70"}).status_code == 422
        result = client.put(path + "/schedule", json={"mode": "daily", "at": "02:30"})
        assert result.status_code == 200 and result.json()["next"]
        assert client.post(path + "/sync").status_code == 200
        assert client.post(path + "/sync").status_code == 409
        state = client.get(path).json()
        assert state["online"] and state["requested"] and state["schedule"]["at"] == "02:30"
        assert worker._tick({}, None, 300, 43200, False) == []
        assert client.get(path).json()["last"]["empty"]

        with session.begin() as db:
            job = Job(job_key="inventory", job_type="inventory-now", payload={}, selector={})
            db.add(job)
            db.flush()
            db.add(worker.Host(agent_id="current", hostname="current"))
            db.add_all([
                JobRun(job_id=job.id, agent_id="removed", status="running"),
                JobRun(job_id=job.id, agent_id="current", status="queued"),
            ])
        assert client.get(path).json()["jobs"] == [
            {"type": "inventory-now", "status": "queued", "count": 1}
        ]
