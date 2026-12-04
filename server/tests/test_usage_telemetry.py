import asyncio
import json
from uuid import UUID

import httpx
from pydantic import SecretStr
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def test_usage_snapshot_counts_only_registered_vms(monkeypatch):
    from app.models import Host, PortalTelemetry
    from app.services import telemetry

    engine = create_engine("sqlite://")
    try:
        Host.__table__.create(engine)
        PortalTelemetry.__table__.create(engine)
        sessions = sessionmaker(bind=engine)
        monkeypatch.setattr(telemetry, "SessionLocal", sessions)
        # A UUID with an all-numeric hex string must stay text in SQLite.
        vm_id = UUID("10000000-0000-0000-0000-000000000001")
        with sessions.begin() as db:
            db.add(Host(id=vm_id, agent_id="vm-a", hostname="vm-a", virtual_machine=True))
            db.add_all([Host(agent_id=name, hostname=name, virtual_machine=vm) for name, vm in [
                ("vm-b", True), ("physical", False), ("old-agent", None),
            ]])
        with sessions() as db:
            assert db.get(Host, vm_id).id == vm_id

        snapshot = telemetry.usage_snapshot()
        assert set(snapshot) == {"portal_id", "vm_count"}
        assert UUID(snapshot["portal_id"]).version == 4
        assert snapshot["vm_count"] == 2
        assert telemetry.usage_snapshot() == snapshot
    finally:
        engine.dispose()


def test_usage_reporting_sends_only_the_snapshot(monkeypatch):
    from app.services import telemetry

    snapshot = {"portal_id": "7287adc9-957f-4be6-9960-a26649413886", "vm_count": 4}
    target = "https://telemetry.example.net/linux-guardian/telemetry/v1"
    monkeypatch.setattr(telemetry.settings, "fleet_telemetry_url", target)
    monkeypatch.setattr(telemetry.settings, "fleet_telemetry_token", SecretStr("test-receiver-token"))
    monkeypatch.setattr(telemetry, "usage_snapshot", lambda: snapshot)

    async def verify():
        stop = asyncio.Event()
        requests = []

        def receiver(request):
            requests.append(request)
            stop.set()
            return httpx.Response(204)

        client = httpx.AsyncClient
        monkeypatch.setattr(telemetry.httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(receiver), **kw))
        await asyncio.wait_for(telemetry.telemetry_loop(stop), timeout=5)
        request, = requests
        assert request.method == "POST"
        assert str(request.url) == target
        assert json.loads(request.content) == snapshot
        assert request.headers["Authorization"] == "Bearer test-receiver-token"

    asyncio.run(verify())


def test_usage_reporting_rejects_cleartext_or_embedded_secrets():
    from app.services.telemetry import _valid_receiver

    assert _valid_receiver("https://telemetry.example.net/report")
    assert not _valid_receiver("http://telemetry.example.net/report")
    assert not _valid_receiver("https://user:password@telemetry.example.net/report")
    assert not _valid_receiver("https://telemetry.example.net/report?key=value")
