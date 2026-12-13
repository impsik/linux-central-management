from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import json

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session


@pytest.fixture
def case(monkeypatch):
    from app.models import Base, CVEPatchPolicy, AppUser, Host
    from app.routers import cve_watch as api
    from app.services import cve_watch as worker
    from app.config import settings

    monkeypatch.setattr(settings, "cve_patch_policy_scan_seconds", 300)
    monkeypatch.setattr(settings, "maintenance_window_enabled", False)
    monkeypatch.setattr(worker, "evidence", lambda *args: {"release": "noble", "sources": {"linux": "6.8.0-156.156"}})
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = datetime(2026, 12, 13, 14, tzinfo=timezone.utc)
    with Session(engine) as db:
        admin = AppUser(username="test-admin", role="admin", password_hash="fixture")
        host = Host(hostname="test", agent_id="a", os_id="ubuntu", os_version="24.04", agent_version="2.8.0", last_seen=now)
        policy = CVEPatchPolicy(id=1, mode="disabled")
        db.add_all([admin, host, policy])
        db.commit()
        yield SimpleNamespace(db=db, admin=admin, host=host, policy=policy, now=now, api=api, worker=worker)
    engine.dispose()


def create(c, mode="immediate"):
    from app.models import CVEWatch
    request = c.api.WatchRequest(cve="CVE-2026-143466", agent_ids=["a"], mode=mode)
    c.api.add_watch(request, None, c.db, c.admin)
    return c.db.scalar(select(CVEWatch))


def step(c, w, seconds=6):
    from app.models import Job, JobRun
    c.now += timedelta(seconds=seconds)
    c.host.last_seen = c.now
    c.worker.advance(c.db, w, c.now)
    c.db.commit()
    return c.db.execute(select(Job, JobRun).join(JobRun, Job.id == JobRun.job_id).where(
        Job.job_key == w.states["a"].get("job"))).first()


def probe(c, w, state):
    job, run = step(c, w)
    assert job.job_type == "cve-watch-check"
    job.created_at = c.now
    run.status = "success"
    run.stdout = json.dumps({"state": state, "detail": "<vendor>", "kernel": "test"})
    c.db.commit()
    return step(c, w)


@pytest.mark.parametrize("mode,state", [("notify", "available"), ("window", "scheduled"),
                                         ("immediate", "awaiting_repository"), ("immediate", "awaiting_vendor")])
def test_watch_not_installing(case, mode, state):
    c = case
    w = create(c, mode)
    assert probe(c, w, "available" if state == "scheduled" else state) is None
    assert w.states["a"]["state"] == state
    assert b"<vendor>" not in c.api.report(w.id, "html", c.db, c.admin).body
    assert c.api.report(w.id, "pdf", c.db, c.admin).body.startswith(b"%PDF")


def test_install_and_recheck_after_boot(case):
    from app.services.jobs import build_agent_job_payload
    from app.services.cve_maintenance import _reboot_cutoff
    c = case
    w = create(c)
    job, run = probe(c, w, "available")
    assert job.job_type == "cve-auto-patch"
    assert c.worker.claim_allowed(c.db, job, "a", c.now)
    assert build_agent_job_payload(job, "a")["watch"]["release"] == "noble"
    assert _reboot_cutoff(job, c.policy, c.now) is None
    assert _reboot_cutoff(job, c.policy, datetime(2026, 12, 14, 0, 30, tzinfo=timezone.utc))
    run.status = "success"
    run.result = {"outcome": "applied", "health_ok": True, "maintenance_reboot": {"status": "pending"}}
    c.db.commit()
    step(c, w)
    assert w.states["a"]["state"] == "reboot_required"
    run.result = {**run.result, "maintenance_reboot": {"status": "verified"}}
    c.db.commit()
    step(c, w, 31)
    assert w.states["a"]["state"] == "verifying"
    assert probe(c, w, "resolved") is None
    assert w.states["a"]["state"] == "resolved"


def test_pause_revokes_pending_install(case):
    c = case
    w = create(c)
    job, run = probe(c, w, "available")
    c.api.manage(w.id, "pause", None, c.db, c.admin)
    assert not c.worker.claim_allowed(c.db, job, "a", c.now)
    assert run.status == "failed"


def test_exclusion_and_offline(case):
    c = case
    w = create(c)
    c.policy.excluded_cves = [w.cve]
    assert step(c, w) is None
    assert w.states["a"]["state"] == "excluded"
    c.policy.excluded_cves = []
    c.host.last_seen = None
    c.worker.advance(c.db, w, c.now + timedelta(hours=1))
    assert w.states["a"]["state"] == "offline"


def test_vendor_transition():
    from app.services.watch_feeds import ubuntu_sources
    data = {"status": "needed", "release_codename": "noble"}
    record = {"id": "CVE-2026-143466", "packages": [{"name": "linux", "statuses": [data]}]}
    assert ubuntu_sources(record, record["id"], "noble") == {"linux": "pending"}
    data.update(status="released", description="6.8.0-156.156")
    assert ubuntu_sources(record, record["id"], "noble") == {"linux": "6.8.0-156.156"}
    assert not ubuntu_sources(record, record["id"], "jammy")


def test_release_specific_notice():
    from app.services.watch_feeds import release_notices
    cve = "CVE-2026-143466"
    packages = [{"is_source": True, "name": "linux", "version": "6.8.0-156.156"}]
    notice = {"id": "USN-1111-1", "cves_ids": [cve], "release_packages": {"noble": packages}}
    sources = {"linux": "pending"}
    assert not release_notices({"notices": [notice]}, cve, "jammy", sources)
    assert not release_notices({"notices": [notice]}, "CVE-2026-1111", "noble", sources)
    assert sources["linux"] == "pending"
    assert release_notices({"notices": [notice]}, cve, "noble", sources) == ["USN-1111-1"]
    assert sources["linux"] == "6.8.0-156.156"


def test_failed_vendor_fetch_retries(case, monkeypatch):
    def fail(*args):
        raise OSError("unavailable")
    monkeypatch.setattr(case.worker, "evidence", fail)
    w = create(case)
    assert not step(case, w)
    assert w.states["a"]["state"] == "failed"
    monkeypatch.setattr(case.worker, "evidence", lambda *args: {"release": "noble", "sources": {}})
    assert not step(case, w, 299)
    assert step(case, w, 1)[0].job_type == "cve-watch-check"


def test_disabled_owner_cannot_patch(case):
    w = create(case)
    job, run = probe(case, w, "available")
    case.admin.is_active = False
    assert not case.worker.claim_allowed(case.db, job, "a", case.now)


def test_notification_channels_send_counts_only(monkeypatch):
    from app.services import watch_alerts as alerts
    from pydantic import SecretStr
    from unittest.mock import MagicMock
    monkeypatch.setattr(alerts.settings, "policy_digest_recipient", "ops@example.org")
    monkeypatch.setattr(alerts.settings, "policy_digest_teams", True)
    monkeypatch.setattr(alerts.settings, "teams_webhook_url", "https://example.org/teams")
    monkeypatch.setattr(alerts.settings, "policy_digest_slack", SecretStr("https://example.org/slack"))
    smtp, slack, teams = MagicMock(), MagicMock(), MagicMock()
    monkeypatch.setattr(alerts.smtplib, "SMTP", smtp)
    monkeypatch.setattr(alerts.httpx, "post", slack)
    monkeypatch.setattr(alerts, "post_teams_message", teams)
    alerts.deliver(["email", "slack", "teams"], "CVE-2026-143466", {"available": 3})
    assert "3 available" in slack.call_args.kwargs["json"]["text"]
    assert "3 available" in teams.call_args.args[-1][0]
    assert "3 available" in smtp.return_value.__enter__.return_value.send_message.call_args.args[0].get_content()


def test_watch_dispatches_single_verified_reboot_only_in_window(case):
    from app.services.cve_maintenance import queue_cve_maintenance_reboots
    from app.services.jobs import CVE_MAINTENANCE_REBOOT
    c = case
    w = create(c)
    job, run = probe(c, w, "available")
    run.status = "success"
    run.finished_at = c.now
    run.result = {"outcome": "applied", "health_ok": True, "maintenance_reboot": {"status": "pending"},
                  "reboot_boot_id": "f695f465-4a2d-400d-8fe3-dbc33ac67263"}
    c.db.commit()
    assert not queue_cve_maintenance_reboots(c.db, c.now + timedelta(seconds=40))
    start = datetime(2026, 12, 14, 0, 30, tzinfo=timezone.utc)
    c.host.last_seen = start
    c.db.commit()
    batch = queue_cve_maintenance_reboots(c.db, start)
    assert len(batch) == 1
    reboot = batch[0][1].job
    assert reboot.job_type == CVE_MAINTENANCE_REBOOT
    assert reboot.payload["source_patch_jobs"] == [job.job_key]
    assert c.worker.claim_allowed(c.db, reboot, "a", start)
    assert not c.worker.claim_allowed(c.db, reboot, "a", start + timedelta(hours=2))
    assert not queue_cve_maintenance_reboots(c.db, start)


def test_watchlist_panel_is_rendered_in_automation():
    from app.routers import ui

    html = ui._render_template_with_nonce("index.html", SimpleNamespace(state=SimpleNamespace(csp_nonce="test")))
    assert "__CVE_WATCHLIST_PANEL__" not in html
    assert html.count('id="watch-card"') == 1
    assert html.index('id="cronjobs-tab"') < html.index('id="watch-form"') < html.index('id="cronjobs-table"')
