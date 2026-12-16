"""Brave uses only disposable portal data here. Never restart a workstation or VM."""
from datetime import datetime, timedelta, timezone

import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select

from conftest import Portal, brave, sign_in
from isolated_portal import isolated_portal


SEED = """
import os
os.environ['DATABASE_URL'] = 'sqlite+pysqlite:////tmp/selenium-performance.sqlite3'
from datetime import datetime, timedelta, timezone
from app.db import SessionLocal
from app.models import CVEPatchPolicy, CVEWatch, Host, Job, JobRun, AppUser
from sqlalchemy import select
now = datetime.now(timezone.utc)
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.last_seen, host.reboot_required = now, True
    host.labels = {'team': 'Test servers'}
    db.add(CVEPatchPolicy(id=1, mode='dry-run', timezone='UTC',
                          night_time=(now + timedelta(hours=4)).strftime('%H:%M')))
    watch = CVEWatch(cve='CVE-2026-80000', config={'mode':'immediate','minutes':5,'agent_ids':['fixture'],
                     'channels':[]}, owner_id=db.scalar(select(AppUser.id)), next_at=now)
    db.add(watch)
    db.flush()
    job = Job(job_key='isolated-patch', job_type='cve-auto-patch', selector={},
              payload={'watch_id':str(watch.id),'cve':watch.cve,'critical_hosts':['fixture']})
    db.add(job)
    db.flush()
    db.add(JobRun(job_id=job.id,agent_id='fixture',status='success',finished_at=now-timedelta(minutes=2),
                  result={'outcome':'applied','packages':['kernel-core'],'maintenance_reboot':{'status':'pending'},
                          'reboot_boot_id':'11111111-2222-3333-4444-555555555555'}))
"""


@pytest.fixture
def reboot_page(portal_ssh):
    with isolated_portal(portal_ssh, "performance_portal.py") as (url, execute):
        execute("python", "-c", SEED)
        password, secret = execute("cat", "/tmp/selenium-login").splitlines()
        with brave() as (browser, downloads):
            page = Portal(browser, url, "127.0.0.1", downloads)
            sign_in(page, "performance-test", password, "local", totp_secret=secret)
            page.text("rb-dashboard", "fixture")
            page.nav("nav-cronjobs", "cronjobs-tab")
            page.text("rb-list", "kernel-core")
            yield page


def test_critical_reboot_requires_separate_explicit_confirmation(reboot_page):
    page = reboot_page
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
    page.text("rb-summary", "Immediate critical reboots ON")
    state = page.get("/scheduled-reboots")["body"]
    assert state["config"]["hosts"] == ["fixture"]
    assert state["items"][0]["reason"] == "Reboot window"  # No retroactive consent.
    page.click("rb-critical")
    page.click("rb-save")
    page.text("rb-summary", "Immediate critical reboots OFF")


def test_postpone_reschedule_and_cancel_immediate_reboot(reboot_page):
    page = reboot_page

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
