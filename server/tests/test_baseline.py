from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
import json
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


@pytest.fixture
def fleet():
    from app.models import Base, Host, AppUser
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    with Session(engine) as db:
        admin = AppUser(username="operator1", role="admin", password_hash="unused")
        host = Host(agent_id="vm", hostname="one", labels={"owner":"reader"}, last_seen=now, agent_version="2.0.0")
        db.add_all([admin, host, Host(agent_id="other", hostname="two", agent_version="1.6.0", last_seen=now)])
        db.commit()
        yield db, now, host, admin
    engine.dispose()


def sample(db, host, now, status):
    from app.services.baseline import save_sample, CHECKS
    run = SimpleNamespace(id=uuid.uuid4(), stdout=json.dumps(dict.fromkeys(CHECKS, status)))
    save_sample(db, host, run, now)
    db.commit()


def test_visibility_and_trend(fleet):
    from app.services import baseline
    db, now, host, admin = fleet
    sample(db, host, now-timedelta(days=1), "pass")
    sample(db, host, now, "fail")
    reader = SimpleNamespace(username="reader", role="readonly", id=uuid.uuid4())
    data = baseline.overview(db, reader, now)
    assert len(data["rows"]) == 1 and len(data["trend"]) == 2
    assert data["rows"][0]["changed"]["firewall"] == "pass"
    assert data["schedule"] is None
    assert baseline.overview(db, reader, now+timedelta(days=2))["rows"][0]["stale"]
    assert len(baseline.overview(db, admin, now)["rows"]) == 2


def test_reject_malformed_sample(fleet):
    from app.services import baseline
    db, now, host, _ = fleet
    for data in ['[]', '{"unexpected":"pass"}', '{', '{"x":' + '['*1500]:
        run = SimpleNamespace(stdout=data)
        baseline.save_sample(db, host, run, now)
        assert run.status == "failed" and run.stdout is None


def test_monitor_does_not_duplicate_work(fleet):
    from app.models import BaselineSchedule
    from app.services import baseline
    db, now, host, admin = fleet
    db.add(BaselineSchedule(id=1, hours=6, next_at=now))
    db.commit()
    assert baseline.tick(db, now)[1] == ["vm"]
    assert baseline.tick(db, now)[1] == []
    assert baseline.queue(db, now, actor=admin)[1] == []
    assert baseline.schedule_info(db)["targets"] == 1


def test_exceptions_expire_and_do_not_inflate_score(fleet):
    from app.services import baseline
    from app.routers.baseline import edit_exception, ExceptionEdit
    db, now, host, admin = fleet
    sample(db, host, now, "fail")
    args = ExceptionEdit(agent="vm", control="audit", reason="Lab exception", days=1)
    edit_exception(args, None, db, admin)
    with pytest.raises(HTTPException):
        edit_exception(args, None, db, admin)
    row = baseline.overview(db, admin, now)["rows"][0]
    assert row["passed"] == 0 and row["exceptions"]["audit"]["actor"] == admin.username
    assert not baseline.overview(db, admin, now+timedelta(hours=25))["rows"][0]["exceptions"]
    assert not baseline.notifications(db, now, {"other"})
    assert "Audit daemon" not in baseline.notifications(db, now, {"vm"})[0]["detail"]
    assert edit_exception(args.model_copy(update={"days":0}), None, db, admin)["until"] is None
    assert "Audit daemon" in baseline.notifications(db, now, {"vm"})[0]["detail"]


def test_signed_evidence_and_redaction(fleet, monkeypatch, tmp_path):
    import runpy
    from pathlib import Path
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.exceptions import InvalidSignature
    from app.models import AuditEvent
    from app.services import evidence
    db, now, host, admin = fleet
    db.add(AuditEvent(action="example", actor_username="actor", meta={"secret":"must-not-export"}, created_at=now))
    db.commit()
    start, end = now-timedelta(seconds=5), now+timedelta(seconds=5)
    payload = evidence.events(db, start, end)
    assert b"must-not-export" not in payload and b"actor" in payload
    monkeypatch.setenv("FLEET_ENROLLMENT_CERT_DIR", str(tmp_path))
    with pytest.raises(HTTPException):
        evidence.bundle(db, admin, start, end, now, payload)
    key = Ed25519PrivateKey.generate()
    (tmp_path/"evidence-signing.key").write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    archive = tmp_path/"report.zip"
    archive.write_bytes(evidence.bundle(db, admin, start, end, now, payload))
    verify = runpy.run_path(str(Path(__file__).resolve().parents[2]/"scripts"/"verify-evidence.py"))["verify"]
    pub = tmp_path/"key"
    pub.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    assert verify(archive, pub)["events"] == 1
    pub.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(InvalidSignature):
        verify(archive, pub)


def test_failed_job_invalidates_check_and_blocks_exception(fleet):
    from app.models import JobRun
    from app.services import baseline
    from app.routers.baseline import edit_exception, ExceptionEdit
    db, now, host, admin = fleet
    sample(db, host, now-timedelta(seconds=5), "fail")
    baseline.queue(db, now, actor=admin)
    db.flush()
    run = db.query(JobRun).one()
    run.finished_at, run.status = now, "failed"
    db.commit()
    assert baseline.overview(db, admin, now)["rows"][0]["failed"]
    assert "scan failed" in baseline.notifications(db, now, {"vm"})[0]["title"]
    with pytest.raises(HTTPException) as error:
        edit_exception(ExceptionEdit(agent="vm", control="audit", reason="Outdated", days=1), None, db, admin)
    assert error.value.status_code == 409
