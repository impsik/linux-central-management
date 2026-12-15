"""Read the deployed dashboard. Only change schedules in a disposable copy."""

from datetime import datetime, timedelta
import re
from zoneinfo import ZoneInfo

import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select

from conftest import Portal, brave, sign_in
from isolated_portal import isolated_portal


def _state(page):
    response = page.get("/dashboard/performance")
    assert response["status"] == 200
    return response["body"]


def _open(page):
    page.click("perf-open")
    page.text("perf-feeds", "Feeds")
    assert page.element("perf-open").get_attribute("aria-expanded") == "true"


def _refresh(page):
    stamp = page.visible("perf-time").text
    page.wait(lambda _: page.element("perf-time").text != stamp, timeout=15,
              message="Performance panel did not refresh automatically")


def test_portal_performance_live_readings_and_refresh(open_role_portal):
    with open_role_portal("admin") as page:
        _open(page)
        _refresh(page)  # The first CPU sample may have no previous reading.
        data = _state(page)
        assert data["online"] and data["enabled"] and data["external"]
        limit = data["activity"]["usage"]["limit"]
        assert limit > 0
        page.text("perf-stats", f"Limit {limit:g} cores")
        cards = page.browser.find_elements(By.CSS_SELECTOR, "#perf-stats .perf-metric")
        assert len(cards) == 2
        for card, label in zip(cards, ("Portal CPU", "CVE worker CPU")):
            assert label in card.text
            assert re.search(r"Memory [1-9]\d*(?:\.\d+)? MiB", card.text)
            cpu = card.find_element(By.TAG_NAME, "strong").text
            assert re.fullmatch(r"\d+(?:\.\d+)?%", cpu)
            assert card.find_element(By.TAG_NAME, "progress").get_property("value") == float(cpu[:-1])
        assert page.visible("perf-jobs").text
        page.click("perf-open")
        assert not page.element("perf-panel").is_displayed()
        assert page.element("perf-open").get_attribute("aria-expanded") == "false"


@pytest.fixture
def schedule_page(portal_ssh):
    with isolated_portal(portal_ssh, "performance_portal.py") as (url, execute):
        password, secret = execute("cat", "/tmp/selenium-login").splitlines()
        with brave() as (browser, downloads):
            page = Portal(browser, url, "127.0.0.1", downloads)
            sign_in(page, "performance-test", password, "local", totp_secret=secret)
            _open(page)
            page.text("perf-state", "Idle")
            assert _state(page)["releases"] == ["noble"]
            yield page


def _daily(page, at, zone):
    Select(page.visible("perf-mode")).select_by_value("daily")
    page.enter("perf-zone", zone)
    # Native time controls use different key sequences in 12h and 24h locales.
    page.browser.execute_script("""
        arguments[0].value = arguments[1];
        arguments[0].dispatchEvent(new Event('input', {bubbles: true}));
    """, page.visible("perf-at"), at)
    assert not page.element("perf-sync").is_enabled()


def _next(page, state):
    local = page.browser.execute_script("return new Date(arguments[0]).toLocaleString()", state["next"])
    page.text("perf-next", local)
    return datetime.fromisoformat(state["next"].replace("Z", "+00:00"))


def _assert_sync(page, timeout):
    page.text("perf-state", "Syncing noble", timeout=timeout)
    page.text("perf-jobs", "CVE metadata · running")
    assert not page.element("perf-sync").is_enabled()
    started = datetime.fromisoformat(_state(page)["activity"]["started"])
    page.text("perf-state", "Idle", timeout=30)
    page.text("perf-last", "17 CVE records")
    page.text("perf-jobs", "No active jobs")
    assert page.element("perf-sync").is_enabled()
    state = _state(page)
    assert state["last"]["completed"] == ["noble"] and not state["last"]["failed"]
    return started, state


def test_cve_sync_daily_schedule_persists_and_runs(schedule_page):
    page = schedule_page
    # Use a non-hour offset and allow time for a dashboard poll and page reload.
    zone = "Asia/Kathmandu"
    due = (datetime.now(ZoneInfo(zone)) + timedelta(seconds=90)).replace(second=0, microsecond=0)
    at = due.strftime("%H:%M")
    _daily(page, at, zone)
    _refresh(page)
    assert page.element("perf-at").get_property("value") == at
    page.click("perf-save")
    page.text("perf-feedback", "Schedule saved.")
    assert _next(page, _state(page)) == due

    page.browser.refresh()
    _open(page)
    expected = {"mode": "daily", "scope": "inventory", "zone": zone, "at": at}
    assert _state(page)["schedule"] == expected
    for key, value in expected.items():
        assert page.visible("perf-" + key).get_property("value") == value
    started, state = _assert_sync(page, timeout=115)
    assert due <= started < due + timedelta(seconds=25)
    assert _next(page, state) == due + timedelta(days=1)


def test_cve_sync_rejects_invalid_zone_and_runs_on_demand(schedule_page):
    page = schedule_page
    before = _state(page)
    _daily(page, "02:19", "Invalid/Zone")
    page.click("perf-save")
    page.text("perf-feedback", "Check the start time and IANA time zone")
    rejected = _state(page)
    assert rejected["schedule"] == before["schedule"] and rejected["next"] == before["next"]
    page.enter("perf-zone", "Europe/Tallinn")
    Select(page.element("perf-mode")).select_by_value("interval")
    assert not page.element("perf-at").is_displayed()
    assert not page.element("perf-zone").is_displayed()
    page.click("perf-save")
    page.text("perf-feedback", "Schedule saved.")
    page.click("perf-sync")
    page.text("perf-feedback", "Sync requested.")
    _, state = _assert_sync(page, timeout=25)
    assert state["schedule"]["mode"] == "interval"
    finished = datetime.fromisoformat(state["last"]["finished"])
    assert (_next(page, state) - finished).total_seconds() == pytest.approx(state["interval"], abs=5)
