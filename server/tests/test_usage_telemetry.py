import asyncio
from concurrent.futures import ThreadPoolExecutor
from http.server import HTTPServer
import importlib.util
import json
from pathlib import Path
from threading import Thread
from uuid import UUID

import httpx
from pydantic import SecretStr
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def test_usage_snapshot_counts_only_registered_vms_and_claims_one_daily_slot(monkeypatch, tmp_path):
    from app.models import Host, PortalTelemetry
    from app.services import telemetry

    engine = create_engine(f"sqlite:///{tmp_path / 'telemetry.db'}")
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

        interval = telemetry.REPORT_INTERVAL_SECONDS
        now = 1_798_000_000
        with ThreadPoolExecutor(4) as workers:
            results = list(workers.map(telemetry.claim_usage_report, [now] * 4))
        snapshot, = (payload for payload, delay in results if payload is not None and delay == interval)
        assert set(snapshot) == {"portal_id", "vm_count"}
        assert UUID(snapshot["portal_id"]).version == 4
        assert snapshot["vm_count"] == 2
        assert telemetry.claim_usage_report(now + interval - 1) == (None, 1)
        assert telemetry.claim_usage_report(now + interval) == (snapshot, interval)
    finally:
        engine.dispose()


def test_usage_reporting_sends_only_the_snapshot(monkeypatch):
    from app.services import telemetry
    from app.config import DEFAULT_TELEMETRY_URL, Settings

    snapshot = {"portal_id": "7287adc9-957f-4be6-9960-a26649413886", "vm_count": 4}
    monkeypatch.delenv("FLEET_TELEMETRY_ENABLED")
    assert Settings().fleet_telemetry_enabled is True
    monkeypatch.setenv("FLEET_TELEMETRY_ENABLED", "false")
    assert Settings().fleet_telemetry_enabled is False
    monkeypatch.setattr(telemetry.settings, "fleet_telemetry_token", SecretStr("private-receiver-token"))
    monkeypatch.setattr(telemetry, "claim_usage_report", lambda now: (snapshot, 86400))

    async def verify(target, configured_url, expected_auth):
        stop = asyncio.Event()
        requests = []

        def receiver(request):
            requests.append(request)
            stop.set()
            return httpx.Response(204)

        monkeypatch.setattr(telemetry.settings, "fleet_telemetry_url", configured_url)
        with monkeypatch.context() as patch:
            client = httpx.AsyncClient
            patch.setattr(telemetry.httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(receiver), **kw))
            await asyncio.wait_for(telemetry.telemetry_loop(stop), timeout=5)
        request, = requests
        assert request.method == "POST"
        assert str(request.url) == target
        assert json.loads(request.content) == snapshot
        assert request.headers.get("Authorization") == expected_auth
        assert request.headers["User-Agent"] == "Linux-Guardian-Telemetry"

    asyncio.run(verify(DEFAULT_TELEMETRY_URL, "", None))
    private = "https://telemetry.example.net/linux-guardian/telemetry/v1"
    asyncio.run(verify(private, private, "Bearer private-receiver-token"))


def test_usage_reporting_rejects_cleartext_or_embedded_secrets():
    from app.services.telemetry import _valid_receiver

    assert _valid_receiver("https://telemetry.example.net/report")
    assert not _valid_receiver("http://telemetry.example.net/report")
    assert not _valid_receiver("https://user:password@telemetry.example.net/report")
    assert not _valid_receiver("https://telemetry.example.net/report?key=value")


def test_public_receiver_validates_payload_and_keeps_only_latest_counts(tmp_path):
    module_path = Path(__file__).resolve().parents[2] / "deploy/telemetry/receiver.py"
    spec = importlib.util.spec_from_file_location("usage_receiver", module_path)
    receiver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(receiver)
    database = tmp_path / "usage.sqlite3"
    store = receiver.UsageStore(database)
    portal_id = "7287adc9-957f-4be6-9960-a26649413886"
    report = {"portal_id": portal_id, "vm_count": 4}

    with HTTPServer(("127.0.0.1", 0), receiver.UsageRequest) as server:
        server.store = store
        server.authorization = None
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            path = "/linux-guardian/telemetry/v1"
            with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}", trust_env=False) as client:
                assert client.post(path, json=report).status_code == 204
                assert client.post(path, json=report | {"vm_count": 7}).status_code == 204
                assert client.post(path, json=report | {"hostname": "test"}).status_code == 400
                assert client.post(path, json=report | {"vm_count": True}).status_code == 400
                assert client.post(path, json=report | {"extra": "a" * 256}).status_code == 413
                assert client.post("/report", json=report).status_code == 404
                server.authorization = b"Bearer test"
                assert client.post(path, json=report).status_code == 401
                assert client.post(path, json=report | {"vm_count": 7},
                                   headers={"Authorization": "Bearer test"}).status_code == 204
        finally:
            server.shutdown()
            worker.join()

    result = store.report()
    assert result == {"portal_count": 1, "vm_count": 7, "portals": [report | {"vm_count": 7}]}
    summary, portal = receiver.format_report(result).splitlines()
    assert summary == "Portaale: 1 | VM-e: 7"
    assert portal == f"Portaal {UUID(portal_id).int % 100_000:05d}: 7"
