"""Watch and inventory integration in a disposable portal. No package jobs on real hosts."""
import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select

from conftest import Portal, brave, sign_in
from isolated_portal import isolated_portal

CVE = "CVE-2026-151070"
SEED = """
import os
os.environ['DATABASE_URL'] = 'sqlite+pysqlite:////tmp/selenium-performance.sqlite3'
from datetime import datetime, timezone
from app.db import SessionLocal
from app.models import CVEWatch, Host, HostPackage, HostPackageUpdate, AppUser
from sqlalchemy import select
now = datetime.now(timezone.utc)
with SessionLocal.begin() as db:
    host = db.scalar(select(Host))
    host.last_seen, host.ip_address = now, '192.0.2.42'
    for suffix, name, state in [
        ('151070', 'php8.3-readline', 'awaiting_vendor'),
        ('999901', 'pending', 'awaiting_vendor'),
        ('999902', 'ready', 'available'),
        ('999903', 'later', 'scheduled'),
        ('999904', 'restart', 'reboot_required'),
        ('999905', 'held', 'awaiting_repository'),
    ]:
        source = 'php8.3' if suffix == '151070' else name
        db.add(HostPackage(host_id=host.id, name=name, source_name=source, source_version='1',
                           version='1', manager='dpkg', arch='amd64', collected_at=now))
        if name in ('pending', 'ready', 'later'):
            db.add(HostPackageUpdate(host_id=host.id, name=name, installed_version='1',
                                     candidate_version='2', update_available=True))
        data = dict(state=state, packages=[name+'=2' if name in ('ready','later') else name],
                    sources={source:'pending' if state == 'awaiting_vendor' else '2'},
                    assessment_sources=[source] if suffix == '151070' else [], critical=name=='ready')
        db.add(CVEWatch(cve='CVE-2026-'+suffix, config=dict(mode='notify', minutes=15, agent_ids=['fixture']),
                        states={'fixture':data}, owner_id=db.scalar(select(AppUser.id)), next_at=now))
"""


@pytest.fixture
def visibility_page(lab_server):
    with isolated_portal(lab_server, "performance_portal.py") as (url, execute):
        execute("python", "-c", SEED)
        password, secret = execute("cat", "/tmp/selenium-login").splitlines()
        with brave() as (browser, downloads):
            page = Portal(browser, url, "192.0.2.42", downloads)
            sign_in(page, "performance-test", password, "local", totp_secret=secret)
            page.text("watch-dashboard", "Awaiting assessment")
            yield page


def test_cve_visibility_across_views(visibility_page):
    page = visibility_page
    page.visible("watch-dashboard").find_element(By.TAG_NAME, "summary").click()
    page.text("watch-dashboard", CVE + " · Awaiting assessment")
    page.nav("nav-cronjobs", "cronjobs-tab")
    page.text("watch-rows", "Awaiting assessment")
    page.text("watch-rows", "exposure not confirmed")
    page.nav("nav-hosts", "hosts-table-tab")
    page.click("vuln-toggle-btn")
    page.enter("vuln-cve", CVE)
    page.click("vuln-apply")
    page.text("hosts-table-body", "php8.3-readline")
    page.text("hosts-table-body", "Awaiting assessment")
    page.text("vuln-status", "Reported affected: 0")
    page.browser.find_element(By.CSS_SELECTOR, "#hosts-table-body .host-col-name > b").click()
    page.click("host-action-packages")
    page.text("packages-list", "php8.3-readline")
    page.browser.execute_script("""
        const original = window.fetch.bind(window);
        window.fetch = (input, options) => String(input).endsWith('/php8.3-readline/info')
          ? Promise.resolve(Response.json({name:'php8.3-readline'})) : original(input, options);
    """)
    page.browser.find_element(By.CSS_SELECTOR, '.package-card[data-pkg="php8.3-readline"] .package-name').click()
    for label in (CVE, "Awaiting assessment", "Source package: php8.3", "Exposure not confirmed", "Monitoring active"):
        page.text("package-info-content", label)


def test_cve_visibility_bulk_and_filters(visibility_page):
    page = visibility_page
    page.host()
    page.click("host-action-packages")
    page.text("packages-list", "php8.3-readline")
    page.click("packages-cves-only")
    page.text("packages-list", CVE)
    page.click("select-visible-packages")
    boxes = page.visible("packages-list").find_elements(By.CSS_SELECTOR, ".package-checkbox")
    assert len(boxes) == 6
    assert {cb.get_attribute("data-pkg") for cb in boxes if cb.is_selected()} == {"ready", "later"}
    assert all(cb.is_enabled() == cb.is_selected() for cb in boxes)
    assert page.visible("pkg-upgrade-selected").is_enabled()
    for status, name in (("awaiting_assessment", "php8.3-readline"), ("awaiting_vendor", "pending"),
                         ("awaiting_repository", "held"), ("reboot_required", "restart"),
                         ("scheduled", "later"), ("available", "ready")):
        Select(page.visible("packages-cve-severity")).select_by_value(status)
        page.wait(lambda b: b.execute_script("""
            const cards = document.querySelectorAll('#packages-list .package-card');
            return cards.length === 1 && cards[0].dataset.pkg === arguments[0];
        """, name), message=status)
        assert not page.visible("pkg-upgrade-selected").is_enabled()
        assert page.visible("select-visible-packages").is_enabled() == (name in {"ready", "later"})


def test_cve_watch_columns_align(visibility_page):
    """Different evidence lengths must not move either timestamp column."""
    page = visibility_page
    page.nav("nav-cronjobs", "cronjobs-tab")
    page.text("watch-rows", "php8.3-readline")
    for width in (1880, 1280, 920, 320):
        page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": 900, "deviceScaleFactor": 1, "mobile": False,
        })
        layout = page.browser.execute_script("""
            const panel = document.querySelector('#watch-rows');
            return {
              fits: panel.scrollWidth <= panel.clientWidth + 1,
              tables: Array.from(panel.querySelectorAll('table'), table => ({
                positions: Array.from(table.rows, row =>
                  Array.from(row.cells, cell => Math.round(cell.getBoundingClientRect().left))),
                clipped: Array.from(table.querySelectorAll('th,td')).some(c => c.scrollWidth > c.clientWidth + 1)
              }))
            };
        """)
        tables = layout["tables"]
        assert layout["fits"] and len(tables) >= 2, (width, layout)
        expected = tables[0]["positions"][0]
        assert len(expected) == 4 and len(set(expected)) == 4
        for table in tables:
            assert not table["clipped"] and len(table["positions"]) >= 2, (width, table)
            assert all(row == expected for row in table["positions"]), (width, expected, table)
