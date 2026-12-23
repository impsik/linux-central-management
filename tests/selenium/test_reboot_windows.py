"""Brave uses only disposable portal data here. Never restart a workstation or VM."""
from datetime import datetime, timedelta, timezone

import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select

from conftest import Portal, brave, sign_in
from isolated_portal import isolated_portal


DB_SETUP = """
import os
os.environ['DATABASE_URL'] = 'sqlite+pysqlite:////tmp/selenium-performance.sqlite3'
from datetime import datetime, timedelta, timezone
from app.db import SessionLocal
from app.models import CVEPatchPolicy, CVEWatch, Host, Job, JobRun, AppUser
from sqlalchemy import select
now = datetime.now(timezone.utc)
"""

SEED = DB_SETUP + """
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.last_seen, host.reboot_required = now, True
    host.labels = {'team': 'Test servers'}
    db.add(CVEPatchPolicy(id=1, mode='dry-run', timezone='UTC',
                          night_time=(now + timedelta(hours=4)).strftime('%H:%M')))
    watch = CVEWatch(cve='CVE-2026-80000', config={'cve':'CVE-2026-80000','mode':'immediate','minutes':5,'agent_ids':['fixture'],
                     'channels':[]}, states={'fixture':{'state':'reboot_required'}}, owner_id=db.scalar(select(AppUser.id)), next_at=now)
    db.add(watch)
    db.flush()
    job = Job(job_key='isolated-patch', job_type='cve-auto-patch', selector={'agent_ids':['fixture']},
              payload={'watch_id':str(watch.id),'reboot_if_needed':True,'cve':watch.cve,'critical_hosts':['fixture']})
    db.add(job)
    db.flush()
    db.add(JobRun(job_id=job.id,agent_id='fixture',status='success',finished_at=now-timedelta(minutes=2),
                  result={'outcome':'applied','packages':['kernel-core'],'maintenance_reboot':{'status':'pending'},
                          'reboot_boot_id':'11111111-2222-3333-4444-555555555555'}))
"""


@pytest.fixture
def reboot_page(lab_server):
    with isolated_portal(lab_server, "performance_portal.py") as (url, execute):
        execute("python", "-c", SEED)
        password, secret = execute("cat", "/tmp/selenium-login").splitlines()
        with brave() as (browser, downloads):
            page = Portal(browser, url, "127.0.0.1", downloads)
            sign_in(page, "performance-test", password, "local", totp_secret=secret)
            page.text("rb-dashboard", "fixture")
            page.nav("nav-cronjobs", "cronjobs-tab")
            page.text("rb-list", "kernel-core")
            yield page, execute


def test_critical_reboot_requires_separate_explicit_confirmation(reboot_page):
    page, _ = reboot_page
    page.visible("rb-settings").find_element(By.TAG_NAME, "summary").click()
    Select(page.visible("rb-mode")).select_by_value("custom")
    Select(page.visible("rb-team")).select_by_visible_text("Test servers")
    page.click("rb-add")
    assert not page.visible("rb-critical").is_selected()
    page.click("rb-critical")
    page.click("rb-save")
    page.text("rb-message", "IMMEDIATELY")
    page.text("rb-message", "fixture")
    assert not page.visible("rb-confirm").is_enabled()
    page.click("rb-cancel")
    assert page.get("/scheduled-reboots")["body"]["revision"] == 0
    page.click("rb-save")
    page.click("rb-ack")
    page.click("rb-confirm")
    page.text("rb-summary", "Immediate restart after future critical updates ON")
    state = page.get("/scheduled-reboots")["body"]
    assert state["config"]["hosts"] == ["fixture"]
    assert state["items"][0]["reason"] == "Reboot window"  # No retroactive consent.
    page.click("rb-critical")
    page.click("rb-save")
    page.text("rb-summary", "Immediate restart after future critical updates OFF")


def test_postpone_reschedule_and_cancel_immediate_reboot(reboot_page):
    page, _ = reboot_page

    def choose(action):
        page.visible("rb-list").find_element(By.CSS_SELECTOR, f'[data-action="{action}"]').click()

    def item():
        return page.get("/scheduled-reboots")["body"]["items"][0]

    original = item()
    choose("now")
    assert not page.visible("rb-confirm").is_enabled()
    page.click("rb-cancel")
    assert item() == original
    choose("postpone")
    page.click("rb-confirm")
    page.text("rb-list", "Postponed")
    assert item()["start"] > original["end"]
    choose("at")
    future = (datetime.now(timezone.utc) + timedelta(days=2)).replace(second=0, microsecond=0)
    page.browser.execute_script("""
        const d = new Date(arguments[1]);
        arguments[0].value = new Date(d - d.getTimezoneOffset()*60000).toISOString().slice(0,16);
    """, page.visible("rb-at"), future.isoformat())
    page.click("rb-confirm")
    page.text("rb-list", "Rescheduled")
    assert datetime.fromisoformat(item()["start"].replace("Z","+00:00")) == future
    choose("reset")
    page.click("rb-confirm")
    page.text("rb-list", "Patch window")
    assert item()["start"] == original["start"]


def test_reboot_dispatch_window_and_verified_service_history(reboot_page):
    """Advance the disposable scheduler clock. Feed the resulting job a test agent event."""
    page, execute = reboot_page
    page.visible("rb-settings").find_element(By.TAG_NAME, "summary").click()
    Select(page.visible("rb-mode")).select_by_value("custom")
    page.click("rb-add")
    page.enter("rb-services", "sshd.service")
    due = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(second=0, microsecond=0)
    for field, stamp in (("rb-start", due), ("rb-end", due + timedelta(minutes=15))):
        page.browser.execute_script("arguments[0].value=arguments[1]", page.visible(field), stamp.strftime("%H:%M"))
    page.click("rb-save")
    page.text("rb-feedback", "Reboot settings saved")
    state = page.get("/scheduled-reboots")["body"]
    assert datetime.fromisoformat(state["items"][0]["start"].replace("Z", "+00:00")) == due
    execute("python", "-c", DB_SETUP + """
import sys
from app.services.cve_maintenance import queue_cve_maintenance_reboots, reboot_claim_allowed
due = datetime.fromisoformat(sys.argv[1])
with SessionLocal() as db:
    host = db.scalar(select(Host))
    host.last_seen = due - timedelta(seconds=1)
    db.commit()
    assert not queue_cve_maintenance_reboots(db, due - timedelta(seconds=1))
    [(aid, reboot)] = queue_cve_maintenance_reboots(db, due)
    assert reboot_claim_allowed(db, reboot.job, aid, due)
    assert reboot.job.payload["verify_services"] == ["sshd.service"]
""", due.isoformat())
    page.text("rb-list", "Waiting for reboot confirmation", timeout=30)
    execute("python", "-c", DB_SETUP + """
import json
from starlette.requests import Request
from app.routers.agent import agent_job_event
from app.schemas import JobEvent
with SessionLocal() as db:
    job = db.scalar(select(Job).where(Job.job_type == 'cve-maintenance-reboot'))
    run = db.scalar(select(JobRun).where(JobRun.job_id == job.id))
    run.status = 'running'
    run.started_at = now
    request = Request({'type':'http','headers':[]})
    request.state.agent_auth_kind = 'per_agent'
    request.state.agent_auth_agent_id = run.agent_id
    event = JobEvent(agent_id=run.agent_id, job_id=job.job_key, job_nonce=run.job_nonce,
                     status="success", exit_code=0, stdout=json.dumps({
                         "boot_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                         "reboot_check":{"reboot_required":False,"checked_at":now.isoformat()}}))
    assert agent_job_event(event, request, db) == {"ok":True}
""")
    page.text("rb-list", "No pending automatic reboots", timeout=30)
    page.visible("rb-results").find_element(By.TAG_NAME, "summary").click()
    page.text("rb-history", "Services active: sshd.service")
    assert not page.get("/scheduled-reboots")["body"]["items"]


def test_watch_removal_preserves_scheduled_reboot_and_shows_unscheduled_need(reboot_page):
    """Exercise the actual watch API in the isolated portal, without dispatching a reboot."""
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support import expected_conditions as EC

    page, execute = reboot_page
    before = page.get("/scheduled-reboots")["body"]["items"]
    assert len(before) == 1 and before[0]["start"]
    page.text("watch-rows", "CVE-2026-80000")
    page.browser.find_element(By.CSS_SELECTOR, '#watch-rows [data-action="pause"]').send_keys(Keys.ENTER)
    page.text("watch-rows", "Paused")
    page.browser.find_element(By.CSS_SELECTOR, '#watch-rows [data-action="delete"]').send_keys(Keys.ENTER)
    alert = page.wait(EC.alert_is_present())
    assert "stay scheduled" in alert.text
    alert.accept()
    page.text("watch-rows", "No CVEs watched")
    page.browser.refresh()
    page.nav("nav-cronjobs", "cronjobs-tab")
    page.text("rb-list", "CVE-2026-80000")
    assert page.get("/scheduled-reboots")["body"]["items"] == before
    # Simulate the canceled historical record left by an older portal.
    execute("python", "-c", DB_SETUP + """
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.reboot_required_since = now - timedelta(minutes=5)
    run = db.scalar(select(JobRun).join(Job).where(Job.job_key=='isolated-patch'))
    run.result = {**run.result, 'maintenance_reboot': {'status':'canceled'}}
""")
    _reload(page)
    page.text("rb-list", "Reboot required · No automatic reboot scheduled")
    page.text("rb-list", "CVE-2026-80000")
    assert [b.text for b in page.visible("rb-list").find_elements(By.TAG_NAME, "button")] == ["Reboot now…", "Schedule reboot…"]
    assert not page.get("/scheduled-reboots")["body"]["items"]


def _reload(page):
    page.browser.execute_script("arguments[0].scrollIntoView({block:'center'})", page.visible("rb-reload"))
    page.click("rb-reload")


def _unscheduled_pair(page, execute):
    execute("python", "-c", DB_SETUP + """
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.last_seen, host.reboot_required_since = now, now - timedelta(minutes=5)
    db.add(Host(agent_id='fixture2', hostname='fixture2', last_seen=now, reboot_required=True,
                reboot_required_since=now - timedelta(minutes=5)))
    run = db.scalar(select(JobRun).join(Job).where(Job.job_key=='isolated-patch'))
    run.result = {**run.result, 'maintenance_reboot': {'status':'canceled'}}
""")
    _reload(page)
    page.text("rb-count", "2 unscheduled")
    page.click("rb-all")
    page.text("rb-selected", "2 selected")


PROBE = DB_SETUP + """
import json
from app.services.cve_maintenance import queue_cve_maintenance_reboots, reboot_claim_allowed
from app.services.jobs import claim_queued_job_for_agent
from starlette.requests import Request
from app.routers.agent import agent_job_event
from app.schemas import JobEvent
with SessionLocal() as db:
    assert not queue_cve_maintenance_reboots(db, now)
    for aid in ('fixture','fixture2'):
        key = db.scalar(select(Job.job_key).join(JobRun).where(JobRun.agent_id == aid,
                        Job.job_type == "check-reboot", Job.payload["manual_reboot_owner"].as_string().is_not(None)))
        assert key
        wire = claim_queued_job_for_agent(db, aid, key)
        assert wire["type"] == "check-reboot" and wire["run_before_unix"] == 0
        request = Request({'type':'http','headers':[]})
        request.state.agent_auth_kind, request.state.agent_auth_agent_id = 'per_agent', aid
        event = JobEvent(agent_id=aid, job_id=wire['job_id'], job_nonce=wire['job_nonce'],
                         status='success', exit_code=0, stdout=json.dumps({
                             'boot_id':'11111111-2222-3333-4444-555555555555',
                             'reboot_required':True, 'checked_at':now.isoformat()}))
        assert agent_job_event(event, request, db) == {'ok':True}
"""


def test_bulk_immediate_reboot_requires_confirmation_and_fresh_probe(reboot_page):
    page, execute = reboot_page
    _unscheduled_pair(page, execute)
    page.click("rb-now")
    page.text("rb-message", "fixture2")
    assert not page.visible("rb-confirm").is_enabled()
    page.click("rb-cancel")
    assert not page.get("/scheduled-reboots")["body"]["items"]
    page.click("rb-now")
    page.click("rb-ack")
    page.click("rb-confirm")
    page.text("rb-count", "2 pending")
    page.text("rb-list", "Checking reboot requirement")
    execute("python", "-c", PROBE + """
    jobs = queue_cve_maintenance_reboots(db, now)
    assert {aid for aid, _ in jobs} == {'fixture','fixture2'}
    assert all(reboot_claim_allowed(db, j.job, aid, now) for aid, j in jobs)
    assert not queue_cve_maintenance_reboots(db, now)
""")
    _reload(page)
    page.text("rb-list", "Waiting for reboot confirmation")
    assert not page.visible("rb-list").find_elements(By.TAG_NAME, "button")


def test_bulk_next_window_and_cancel_one_time_reboot(reboot_page):
    page, execute = reboot_page
    _unscheduled_pair(page, execute)
    state = page.get("/scheduled-reboots")["body"]
    page.click("rb-schedule")
    assert Select(page.visible("rb-when")).first_selected_option.get_attribute("value") == "window"
    page.text("rb-window", "UTC")
    page.click("rb-confirm")
    page.text("rb-count", "2 pending")
    page.text("rb-list", "Next maintenance window")
    items = page.get("/scheduled-reboots")["body"]["items"]
    assert len(items) == 2 and all(i["start"] == state["next_window"]["start"] for i in items)
    page.visible("rb-list").find_element(By.CSS_SELECTOR, '[data-action="cancel"]').click()
    page.click("rb-confirm")
    page.text("rb-count", "1 unscheduled")
    page.text("rb-list", "CVE-2026-80000")
    execute("python", "-c", PROBE + """
    import sys
    due = datetime.fromisoformat(sys.argv[1].replace('Z','+00:00'))
    for host in db.scalars(select(Host)):
        host.last_seen = due - timedelta(seconds=1)
    db.commit()
    assert not queue_cve_maintenance_reboots(db, due - timedelta(seconds=1))
    [(aid, reboot)] = queue_cve_maintenance_reboots(db, due)
    assert aid == 'fixture2' and reboot_claim_allowed(db, reboot.job, aid, due)
""", state["next_window"]["start"])
    _reload(page)
    page.text("rb-list", "Waiting for reboot confirmation")


def test_automatic_permission_only_expedites_future_critical_fixes(reboot_page):
    page, execute = reboot_page
    page.visible("rb-settings").find_element(By.TAG_NAME, "summary").click()
    Select(page.visible("rb-mode")).select_by_value("custom")
    page.click("rb-add")
    page.click("rb-critical")
    page.click("rb-save")
    page.text("rb-title", "future critical updates")
    page.text("rb-message", "does not reboot any host now")
    page.click("rb-ack")
    page.click("rb-confirm")
    page.text("rb-summary", "future critical updates ON")
    assert page.get("/scheduled-reboots")["body"]["items"][0]["reason"] == "Reboot window"
    execute("python", "-c", DB_SETUP + """
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.last_seen = now
    run = db.scalar(select(JobRun).join(Job).where(Job.job_key=='isolated-patch'))
    run.finished_at = now
""")
    _reload(page)
    page.text("rb-list", "Critical · immediate")
    execute("python", "-c", DB_SETUP + """
from app.services.cve_maintenance import queue_cve_maintenance_reboots, reboot_claim_allowed
with SessionLocal() as db:
    due = now + timedelta(seconds=32)
    db.scalar(select(Host)).last_seen = due
    db.commit()
    [(aid, reboot)] = queue_cve_maintenance_reboots(db, due)
    assert aid == 'fixture' and reboot_claim_allowed(db, reboot.job, aid, due)
""")
    _reload(page)
    page.text("rb-list", "Waiting for reboot confirmation")
