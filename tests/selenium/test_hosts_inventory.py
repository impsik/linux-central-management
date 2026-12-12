import hashlib
import hmac
import json
import os
import secrets
import ssl
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import pytest
from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import Select


@pytest.fixture(scope="module")
def inventory_hosts(portal_fixtures):
    prefix, _, fixture = portal_fixtures
    fixture("inventory")
    return prefix + "-inventory-"


def open_inventory(page, prefix):
    page.nav("nav-hosts", "hosts-table-tab")
    page.enter("host-search", prefix)
    page.text("hosts-visible-counter", "1-10 of 12 matching")
    page.text("hosts-table-body", prefix + "00")


def choose(page, control, value):
    Select(page.visible(control)).select_by_value(value)


def table_row(page, agent_id):
    checkbox = page.browser.find_element(By.CSS_SELECTOR, f'#hosts-table-body [data-agent-id="{agent_id}"]')
    return checkbox.find_element(By.XPATH, "ancestor::tr")


def test_dashboard_links_open_matching_package_updates(open_role_portal, inventory_hosts):
    agent_id = inventory_hosts + "04"
    with open_role_portal("operator") as page:
        def open_updates(kind, label):
            page.nav("nav-overview", "server-info-placeholder")
            choose(page, "overview-attention-page-size", "all")
            link = (
                By.CSS_SELECTOR, f'#overview-attention a[data-agent-id="{agent_id}"][data-kind="{kind}"]'
            )
            def click_update_link(driver):
                try:
                    action = ec.element_to_be_clickable(link)(driver)
                    if not action:
                        return False
                    assert action.text == label
                    assert "1 security update / 2 regular updates" in action.find_element(By.XPATH, "..").text
                    action.click()
                    return True
                except StaleElementReferenceException:
                    # The dashboard can refresh the table between finding the link and clicking it.
                    return False

            page.wait(click_update_link)
            page.visible("packages-tab")

        def expect_packages(count, names):
            page.text("packages-meta", f"Showing {count} of {count}")
            cards = page.browser.find_elements(By.CSS_SELECTOR, "#packages-list .package-card")
            assert [card.get_attribute("data-pkg") for card in cards] == names

        open_updates("security_updates", "1 security update")
        assert page.element("packages-update-filter").get_property("value") == "security"
        expect_packages(1, ["qa-security"])
        page.enter("packages-search", "qa-security")
        expect_packages(1, ["qa-security"])

        open_updates("updates", "2 regular updates")
        assert page.element("packages-update-filter").get_property("value") == "regular"
        assert page.element("packages-search").get_property("value") == ""
        expect_packages(2, ["qa-regular-a", "qa-regular-b"])

        choose(page, "packages-update-filter", "all")
        expect_packages(3, ["qa-regular-a", "qa-regular-b", "qa-security"])
        choose(page, "packages-update-filter", "")
        expect_packages(4, ["qa-current", "qa-regular-a", "qa-regular-b", "qa-security"])


def test_interactive_package_actions_use_selected_hosts_manager(open_role_portal, inventory_hosts):
    with open_role_portal("admin") as page:
        page.browser.execute_script("""
            window.packageCommands = [];
            window.backgroundPackageActions = [];
            window.connectTerminalSession = ({agentId, setWs}) => setWs({
                readyState: 1,
                close() {},
                send(command) { window.packageCommands.push({agentId, command}); }
            });
            const fetchFromPortal = window.fetch.bind(window);
            window.fetch = (url, options) => {
                if (options?.method === 'POST' && String(url).endsWith('/packages/action')) {
                    window.backgroundPackageActions.push(url);
                    return Promise.reject(new Error('Unexpected noninteractive package action'));
                }
                return fetchFromPortal(url, options);
            };
        """)

        def open_packages(suffix, package_name):
            agent_id = inventory_hosts + suffix
            page.nav("nav-hosts", "hosts-table-tab")
            page.enter("host-search", agent_id)
            page.text("hosts-table-body", agent_id)
            table_row(page, agent_id).find_element(By.CSS_SELECTOR, ".host-col-name").click()
            page.click("host-action-packages")
            page.text("packages-list", package_name)
            if not page.element("pkg-interactive-terminal").is_selected():
                page.click("pkg-interactive-terminal")
            checkbox = (By.CSS_SELECTOR, f'#packages-list .package-checkbox[data-pkg="{package_name}"]')
            page.wait(ec.element_to_be_clickable(checkbox)).click()

        open_packages("04", "qa-security")
        page.click("pkg-upgrade-selected")
        page.visible("terminal-run-pending-cmd")

        open_packages("05", "qa-debian-pkg")
        page.click("host-action-terminal")
        assert not page.element("terminal-run-pending-cmd").is_displayed()
        page.click("host-action-packages")
        page.click("pkg-reinstall-selected")
        page.click("terminal-run-pending-cmd")

        open_packages("04", "qa-security")
        page.click("pkg-upgrade-selected")
        page.click("terminal-run-pending-cmd")
        ubuntu, rhel = page.browser.execute_script("return window.packageCommands")
        assert ubuntu == {"agentId": inventory_hosts + "05",
                          "command": "sudo apt-get install --reinstall -- 'qa-debian-pkg'\r"}
        assert rhel["agentId"] == inventory_hosts + "04"
        assert "dnf dnf5 yum" in rhel["command"] and 'upgrade -- "$@"' in rhel["command"]
        assert "'qa-security'" in rhel["command"] and "apt-get" not in rhel["command"]
        assert page.browser.execute_script("return window.backgroundPackageActions") == []


def test_dashboard_urgent_cves_open_matching_packages(open_role_portal, portal_fixtures):
    prefix, _, fixture = portal_fixtures
    cve_prefix = f"CVE-2099-{int(prefix.removeprefix('gqa-'), 16):015d}"
    with open_role_portal("operator") as page:
        fixture("urgent-packages")
        # Load the dashboard after seeding, so its initial request sees the new host.
        page.load()
        page.visible("server-info-placeholder")
        row = f'#overview-urgent-updates tr:has(.urgent-host[data-agent-id="{prefix}-urgent"])'
        host_link = row + " .urgent-host"
        cve_link = row + " .urgent-cves"
        link = page.wait(ec.element_to_be_clickable((By.CSS_SELECTOR, cve_link)), message=cve_link)
        assert link.text == "2 high CVEs"
        link.click()

        page.visible("packages-tab")
        assert page.element("packages-update-filter").get_property("value") == ""
        assert page.element("packages-cves-only").is_selected()
        assert page.visible("packages-cve-severity").get_property("value") == "urgent"
        page.text("packages-meta", "Showing 2 of 2")
        for index in (1, 2):
            page.text("packages-list", cve_prefix + str(index))
        cards = page.element("packages-list").find_elements(By.CSS_SELECTOR, ".package-card")
        assert {card.get_attribute("data-pkg") for card in cards} == {f"{prefix}-high", f"{prefix}-high-runtime"}

        choose(page, "packages-cve-severity", "")
        page.text("packages-meta", "Showing 3 of 3")
        page.text("packages-list", cve_prefix + "3")

        page.click("packages-cves-only")
        page.text("packages-meta", "Showing 4 of 4")
        assert not page.element("packages-cve-severity").is_displayed()
        page.click("packages-cves-only")
        page.text("packages-meta", "Showing 3 of 3")
        page.text("packages-list", cve_prefix + "1")

        page.nav("nav-overview", "server-info-placeholder")
        page.wait(ec.element_to_be_clickable((By.CSS_SELECTOR, host_link))).click()
        page.text("packages-meta", "Showing 2 of 2")
        assert page.element("packages-cves-only").is_selected()


@pytest.mark.parametrize("distro,cve,source,packages,advisories,verify_remediation", [
    ("rhel", "CVE-2023-4860", "dnf-updateinfo",
     ["webkit2gtk3-jsc.x86_64"], ["RHSA-2026:98455"], False),
    ("debian", "CVE-2026-120243", "debian-security-tracker",
     ["ffmpeg (candidate:7:9.1-3, Debian sid, fixed:7:9.1-3)",
      "ffplay (candidate:7:9.1-3, Debian sid, fixed:7:9.1-3)"], [], False),
    ("ubuntu", "CVE-2026-44047", "fleet-server-db",
     ["a2boot (candidate:4.2.3~ds-2.1ubuntu0.1, fixed:4.2.3~ds-2.1ubuntu0.1)"], [], False),
    ("debian", "CVE-2026-120244", "debian-security-tracker",
     ["ffmpeg:amd64 (candidate:7:9.1-3, Debian sid, fixed:7:9.1-3)",
      "ffplay:amd64 (candidate:7:9.1-3, Debian sid, fixed:7:9.1-3)"], [], True),
], ids=["rhel-webkit", "debian-sid-ffmpeg", "ubuntu-26.04-a2boot", "debian-sid-review-fix"])
def test_cve_search_checks_host_without_saved_result(open_role_portal, portal_fixtures, distro, cve, source,
                                                    packages, advisories, verify_remediation):
    prefix, _, fixture = portal_fixtures
    agent_id = f"{prefix}-{distro}-{cve.lower()}"
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    context = ssl.create_default_context(cafile=os.environ.get("GUARDIAN_UI_CA"))

    with open_role_portal("operator") as page:
        fixture("cve-search", distro=distro, cve=cve, token_hash=token_hash)

        def agent_request(method, path, result=None):
            body = json.dumps(result).encode() if result is not None else b""
            timestamp = str(int(time.time()))
            message = "\n".join((method, path, timestamp, hashlib.sha256(body).hexdigest()))
            signature = hmac.new(token_hash.encode(), message.encode(), "sha256").hexdigest()
            request = Request(page.url + path, method=method, data=body if method == "POST" else None, headers={
                "Content-Type": "application/json",
                "X-Fleet-Agent-ID": agent_id,
                "X-Fleet-Agent-Token": token,
                "X-Fleet-Agent-Timestamp": timestamp,
                "X-Fleet-Agent-Signature": signature,
            })
            with urlopen(request, context=context, timeout=20) as response:
                return json.load(response)

        search = "/search/cve?" + urlencode({"cve": cve, "affected": "false"})
        assert page.get(search) == {"status": 200, "body": []}
        agent_query = urlencode({"agent_id": agent_id})
        agent_request("POST", "/agent/heartbeat?" + agent_query)
        page.nav("nav-hosts", "hosts-table-tab")
        page.enter("host-search", agent_id)
        page.text("hosts-table-body", agent_id)
        page.click("vuln-toggle-btn")
        page.enter("vuln-cve", cve)
        page.click("vuln-apply")
        page.text("vuln-status", f"Checking {cve} on 1 online host")
        status = page.element("vuln-status")
        assert "is-busy" in status.get_attribute("class")
        assert "update automatically" in status.find_element(By.CLASS_NAME, "activity-detail").text
        assert page.browser.execute_script("""
            const panel = getComputedStyle(arguments[0]);
            const spinner = getComputedStyle(arguments[0], '::before');
            return parseFloat(panel.borderInlineStartWidth) >= 4 && parseFloat(spinner.width) > 0;
        """, status)

        def complete_job(job, output=""):
            agent_request("POST", "/agent/job-event", {
                "agent_id": agent_id, "job_id": job["job_id"], "job_nonce": job["job_nonce"],
                "status": "success", "exit_code": 0, "stdout": output,
            })

        def claim_job(job_type):
            # Metrics and CVE policy metadata refreshes share the test agent queue.
            background_results = {
                "query-metrics": "",
                "query-pkg-updates": json.dumps({"updates": []}),
                "query-rpm-cves": json.dumps([
                    {"cve": cve, "packages": packages, "severity": "important"},
                    {"cve": "CVE-2024-7966", "packages": packages, "severity": "important"},
                    {"cve": "CVE-2024-8193", "packages": ["webkit2gtk3-jsc.i686"], "severity": "important"},
                ]),
            }
            for _ in range(10):
                job = agent_request("GET", "/agent/next-job?" + agent_query)["job"]
                assert job is not None, f"The test agent queue emptied before {job_type}"
                if job["type"] == job_type:
                    return job
                assert job["type"] in background_results, job["type"]
                complete_job(job, background_results[job["type"]])
            pytest.fail(f"The test agent did not receive the {job_type} job")

        job = claim_job("cve-check")
        assert job["cve"] == cve
        available_fix = json.dumps({
            "cve": cve, "affected": True, "status": "patch_available",
            "summary": "The repository candidate contains the fix",
            "source": source, "packages": packages, "advisories": advisories,
        })
        complete_job(job, available_fix)
        page.text("vuln-status", "Fix available on 1/1 hosts")
        assert "is-busy" not in status.get_attribute("class")
        assert not status.find_elements(By.CLASS_NAME, "activity-detail")
        page.text("hosts-table-body", agent_id)
        for package in packages:
            page.text("cve-packages-list", package.partition(" (")[0])
            page.text("hosts-table-body", package.partition(" (")[0])

        result = page.get(f"/jobs/{job['job_id']}")
        assert result["status"] == 200
        [run] = result["body"]["runs"]
        assert run["agent_id"] == agent_id and run["status"] == "success"
        assert json.loads(run["stdout"])["packages"] == packages

        page.click("vuln-apply")
        page.text("vuln-status", "Reported affected: 1 · Recorded results: 1")
        page.text("hosts-table-body", agent_id)
        page.text("upgrade-selected", "Check for a fix")
        body = page.element("hosts-table-body")
        assert [node.text for node in body.find_elements(By.CSS_SELECTOR, ".host-cve-packages summary code")] == [
            package.partition(" (")[0] for package in packages
        ]
        if distro == "rhel":
            actions = body.find_element(By.CSS_SELECTOR, ".host-actions-toggle")
            menu = body.find_element(By.CSS_SELECTOR, ".host-actions-menu")
            page.browser.set_window_size(1280, 850)
            page.browser.execute_script("arguments[0].scrollIntoView({block:'end', inline:'end'})", actions)
            actions.click()
            assert actions.get_attribute("aria-expanded") == "true" and menu.is_displayed()
            # A clipped menu still passes is_displayed(). Hit-test all three buttons
            # without triggering a reboot, upgrade or removal.
            assert page.browser.execute_script("""
                const [trigger, panel] = arguments;
                const m = panel.getBoundingClientRect(), t = trigger.getBoundingClientRect();
                const buttons = panel.querySelectorAll('button');
                return m.bottom <= t.top && m.top >= 0 && m.left >= 0 &&
                  m.right <= document.documentElement.clientWidth && buttons.length === 3 &&
                  [...buttons].every(button => {
                    const r = button.getBoundingClientRect();
                    return button.contains(document.elementFromPoint(r.x + r.width/2, r.y + r.height/2));
                  });
            """, actions, menu)
            body.find_element(By.CSS_SELECTOR, ".host-cve-packages summary").click()
            page.text("hosts-table-body", "Related CVEs (1)")
            assert actions.get_attribute("aria-expanded") == "false" and not menu.is_displayed()
            actions.click()
            assert menu.is_displayed()
            page.click("settings-btn")
            assert not menu.is_displayed() and page.element("settings-dropdown").is_displayed()
            actions.click()
            assert menu.is_displayed() and not page.element("settings-dropdown").is_displayed()
            actions.send_keys(Keys.ESCAPE)
            assert not menu.is_displayed() and page.browser.switch_to.active_element == actions
            assert [node.text for node in body.find_elements(By.CSS_SELECTOR, ".host-cve-packages li")] == [
                "CVE-2024-7966"
            ]
            page.text("hosts-selection-status", "0 selected")
            page.text("upgrade-selected", "Check for a fix")

        if verify_remediation:
            page.click("upgrade-selected")
            page.text("vuln-status", f"Checking {cve} on 1 online host")
            recheck = claim_job("cve-check")
            assert recheck["cve"] == cve
            complete_job(recheck, available_fix)
            page.text("upgrade-selected", "Review CVE fix")
            page.text("hosts-selection-status", "0 selected")

            page.click("upgrade-selected")
            page.text("hosts-target-title", f"Review fix for {cve}")
            entries = page.element("hosts-target-list").find_elements(By.TAG_NAME, "li")
            assert [entry.get_attribute("data-agent-id") for entry in entries] == [agent_id]
            page.element("hosts-target-dialog").find_element(By.CSS_SELECTOR, 'button[value="cancel"]').click()
            page.wait(ec.element_to_be_clickable((By.ID, "upgrade-selected")))

            page.click("upgrade-selected")
            page.click("hosts-target-confirm")
            confirmation = page.wait(ec.alert_is_present())
            assert "Targeted: 1" in confirmation.text
            confirmation.accept()
            page.text("hosts-package-progress", f"Applying fix for {cve}")
            page.text("hosts-package-progress", "0 / 1 host finished")
            progress = page.element("hosts-package-progress")
            bar = progress.find_element(By.TAG_NAME, "progress")
            assert bar.get_property("max") == 1
            assert bar.get_property("value") == 0
            upgrade = claim_job("cve-upgrade")
            assert upgrade["cve"] == cve
            assert upgrade["packages"] == [package.partition(" (")[0] for package in packages]
            complete_job(upgrade)

            page.text("vuln-status", f"Checking {cve} on 1 online host")
            complete_job(claim_job("inventory-now"))
            complete_job(claim_job("cve-check"), json.dumps({
                "cve": cve, "affected": False, "status": "no_update", "packages": [],
            }))
            page.text("vuln-status", "No installed match on 1")
            page.text("hosts-package-progress", "1 / 1 host finished · 1 succeeded")
            assert progress.get_dom_attribute("data-outcome") == "success"
            assert bar.get_property("value") == 1
            page.text("upgrade-verification", "See the latest CVE results above.")
            assert not page.element("upgrade-selected").is_enabled()


def test_hosts_combines_filters_and_restores_saved_view(open_role_portal, inventory_hosts):
    prefix = inventory_hosts
    with open_role_portal("operator") as page:
        open_inventory(page, prefix)
        choose(page, "host-distribution", "rhel")
        choose(page, "host-status", "online")
        page.text("hosts-table-body", "No hosts match current filters")
        assert not page.element("hosts-select-matching").is_enabled()
        page.browser.find_element(By.CSS_SELECTOR, '[data-host-filter-chip="host-status"]').click()
        page.text("hosts-visible-counter", "1-6 of 6 matching")
        assert page.element("host-search").get_property("value") == prefix
        assert page.element("host-distribution").get_property("value") == "rhel"

        choose(page, "host-status", "offline")
        missing = table_row(page, prefix + "00")
        assert missing.find_element(By.CSS_SELECTOR, '[data-state="not_checked"]').text == "Not checked"
        assert [cell.text for cell in missing.find_elements(By.CSS_SELECTOR, ".host-col-count")] == ["—", "—"]
        stale = table_row(page, prefix + "02").find_element(By.CSS_SELECTOR, '[data-state="stale"]')
        assert "Stale" in stale.text and stale.find_element(By.TAG_NAME, "time").get_attribute("datetime")
        assert "Current" in table_row(page, prefix + "04").find_element(By.CSS_SELECTOR, '[data-state="fresh"]').text

        choose(page, "host-attention", "check")
        page.text("hosts-visible-counter", "1-2 of 2 matching")
        choose(page, "host-attention", "security")
        page.text("hosts-visible-counter", "1-1 of 1 matching")
        page.click("labels-toggle-btn")
        choose(page, "label-team", "QA Platform")
        page.click("labels-toggle-btn")
        page.text("hosts-filter-chips", "Team: QA Platform")

        choose(page, "hosts-sort", "security_updates")
        choose(page, "hosts-order", "desc")
        page.text("hosts-table-body", prefix + "04")
        page.click("hosts-views-toggle")
        page.enter("saved-view-name", "RHEL maintenance")
        page.click("saved-view-save")
        page.text("saved-view-status", 'Saved view "RHEL maintenance"')

        page.click("hosts-clear-filters")
        assert not page.element("hosts-active-filters").is_displayed()
        choose(page, "hosts-sort", "hostname")
        choose(page, "hosts-order", "asc")
        Select(page.element("saved-view-select")).select_by_visible_text("RHEL maintenance")
        page.text("saved-view-status", 'Applied view "RHEL maintenance"')
        page.text("hosts-visible-counter", "1-1 of 1 matching")
        page.text("hosts-table-body", prefix + "04")
        for control, value in (
            ("host-search", prefix), ("host-distribution", "rhel"), ("host-status", "offline"),
            ("host-attention", "security"), ("label-team", "QA Platform"),
            ("hosts-sort", "security_updates"), ("hosts-order", "desc"),
        ):
            assert page.element(control).get_property("value") == value

        page.browser.refresh()
        page.nav("nav-hosts", "hosts-table-tab")
        page.text("hosts-filter-chips", "Team: QA Platform")
        page.text("hosts-table-body", prefix + "04")
        assert page.element("hosts-order").get_property("value") == "desc"

        page.click("vuln-toggle-btn")
        page.enter("vuln-cve", "CVE-2026-66046")
        page.click("vuln-apply")
        page.text("vuln-status", "Reported affected: 1")
        page.text("hosts-filter-chips", "CVE: CVE-2026-66046 (last recorded)")
        assert page.element("vuln-check-live").is_enabled()
        page.click("vuln-check-live")
        page.text("vuln-status", "No online hosts match the current filters")
        requests = page.browser.execute_script(
            "return performance.getEntriesByType('resource').map(entry => new URL(entry.name).pathname)"
        )
        assert "/search/cve" in requests and "/jobs/cve-check" not in requests
        page.browser.find_element(By.CSS_SELECTOR, '[data-host-filter-chip="vulnerability"]').click()
        assert page.element("host-distribution").get_property("value") == "rhel"

        page.click("hosts-views-toggle")
        Select(page.element("saved-view-select")).select_by_value("")
        Select(page.element("saved-view-select")).select_by_visible_text("RHEL maintenance")
        page.click("saved-view-delete")
        page.text("saved-view-status", 'Deleted view "RHEL maintenance"')


def test_hosts_bulk_targets_include_other_pages_and_hidden_hosts(open_role_portal, inventory_hosts):
    prefix = inventory_hosts
    with open_role_portal("operator") as page:
        open_inventory(page, prefix)
        assert not page.element("hosts-maintenance-review").is_enabled()
        page.click("hosts-select-page")
        page.text("hosts-selection-status", "10 selected")
        page.click("hosts-page-next")
        page.text("hosts-page-label", "Page 2 / 2")
        assert not table_row(page, prefix + "10").find_element(By.CSS_SELECTOR, ".hosts-row-select").is_selected()
        page.click("hosts-select-matching")
        page.text("hosts-selection-status", "12 selected")
        assert table_row(page, prefix + "10").find_element(By.CSS_SELECTOR, ".hosts-row-select").is_selected()

        choose(page, "host-distribution", "rhel")
        page.text("hosts-selection-status", "12 selected · 6 hidden by filters")
        page.text("hosts-visible-counter", "1-6 of 6 matching")
        targets = {prefix + f"{i:02}" for i in range(12)}
        page.browser.execute_script("""
            const original = window.fetch.bind(window);
            window.inventoryTestRequests = [];
            window.fetch = async (url, options) => {
                const relevant = options?.method === 'POST' && ['/jobs/inventory-now',
                    '/patching/campaigns/security-updates'].includes(String(url));
                if (relevant) {
                    const entry = { url, ids: JSON.parse(options.body).agent_ids };
                    window.inventoryTestRequests.push(entry);
                    const response = await original(url, options);
                    entry.result = await response.clone().json();
                    return response;
                }
                return original(url, options);
            };
        """)

        choose(page, "cron-from-filter-action", "security-campaign")
        page.click("hosts-maintenance-review")
        page.visible("hosts-target-dialog")
        page.text("hosts-target-summary", "12 target hosts · 6 hidden by filters")
        entries = page.element("hosts-target-list").find_elements(By.TAG_NAME, "li")
        assert {entry.get_attribute("data-agent-id") for entry in entries} == targets
        assert sum("Hidden by filters" in entry.get_attribute("textContent") for entry in entries) == 6
        page.element("hosts-target-dialog").find_element(By.CSS_SELECTOR, 'button[value="cancel"]').click()
        assert page.browser.execute_script("return window.inventoryTestRequests") == []

        choose(page, "cron-from-filter-action", "inventory-now")
        choose(page, "hosts-maintenance-timing", "schedule")
        choose(page, "cron-from-filter-schedule", "daily-0600")
        page.click("hosts-maintenance-review")
        page.text("hosts-target-title", "Schedule · Collect inventory")
        page.click("hosts-target-confirm")
        page.visible("cronjobs-tab")
        assert page.element("cron-action").get_property("value") == "inventory-now"
        assert page.element("cron-schedule-kind").get_property("value") == "daily"
        assert page.element("cron-time").get_property("value") == "06:00"
        checked = page.browser.find_elements(By.CSS_SELECTOR, "#cron-hosts-list input:checked")
        assert {checkbox.get_property("value") for checkbox in checked} == targets
        assert page.browser.execute_script("return window.inventoryTestRequests") == []

        page.nav("nav-hosts", "hosts-table-tab")
        page.text("hosts-selection-status", "12 selected · 6 hidden by filters")
        choose(page, "hosts-maintenance-timing", "now")
        assert not page.element("hosts-maintenance-schedule").is_displayed()
        page.click("hosts-maintenance-review")
        page.visible("hosts-target-dialog")
        page.click("hosts-target-confirm")
        requests = page.wait(lambda driver: driver.execute_script(
            "return window.inventoryTestRequests[0]?.result ? window.inventoryTestRequests : null"
        ))
        assert len(requests) == 1 and requests[0]["url"] == "/jobs/inventory-now"
        assert set(requests[0]["ids"]) == targets
        job = page.get("/jobs/" + requests[0]["result"]["job_id"])["body"]
        assert set(job["selector"]["agent_ids"]) == targets
        assert {run["agent_id"] for run in job["runs"]} == targets

        page.click("hosts-clear-selection")
        page.text("hosts-selection-status", "0 selected")
        assert not page.element("hosts-maintenance-review").is_enabled()
        assert page.element("host-distribution").get_property("value") == "rhel"


def test_hosts_action_tabs_and_owner_scope(open_role_portal, portal_fixtures, inventory_hosts):
    prefix = inventory_hosts
    owner = portal_fixtures[0] + "-readonly"
    with open_role_portal("admin") as page:
        open_inventory(page, prefix)
        choose(page, "host-distribution", "rhel")
        table_row(page, prefix + "00").find_element(By.CSS_SELECTOR, ".hosts-row-select").click()
        choose(page, "hosts-maintenance-timing", "schedule")
        for width in (680, 520):
            page.browser.set_window_size(width, 900)
            for tab in ("hosts-tab-maintenance", "hosts-tab-ansible", "hosts-tab-administration"):
                page.click(tab)
                assert page.browser.execute_script("""
                    const panel = document.querySelector('.hosts-workflows');
                    const selection = document.querySelector('.hosts-selection-bar');
                    const table = document.querySelector('.hosts-table-wrap');
                    const bounds = panel.getBoundingClientRect();
                    const controls = document.getElementById('hosts-sticky-controls');
                    return selection.nextElementSibling === panel && controls.contains(panel)
                        && controls.nextElementSibling.contains(table)
                        && selection.getBoundingClientRect().bottom <= bounds.top
                        && bounds.bottom <= table.getBoundingClientRect().top
                        && panel.scrollWidth <= panel.clientWidth + 1
                        && bounds.left >= 0 && bounds.right <= window.innerWidth + 1;
                """), f"{tab} at {width}px"
        page.browser.set_window_size(1520, 1000)
        page.click("hosts-tab-maintenance")
        page.element("hosts-tab-maintenance").send_keys(Keys.ARROW_RIGHT)
        assert page.browser.switch_to.active_element.get_attribute("id") == "hosts-tab-ansible"
        page.visible("hosts-workflow-ansible")
        assert not page.element("hosts-workflow-maintenance").is_displayed()
        page.wait(lambda driver: len(Select(page.element("ansible-playbook")).options) > 1)
        playbook = Select(page.element("ansible-playbook")).options[1].get_property("value")
        choose(page, "ansible-playbook", playbook)
        page.click("ansible-refresh")
        page.wait(lambda driver: page.element("ansible-open").is_enabled())
        assert page.element("ansible-playbook").get_property("value") == playbook
        page.click("ansible-open")
        page.text("ansible-modal-meta", "Targets: 1")
        page.click("ansible-modal-close")

        page.click("hosts-tab-administration")
        assert not page.element("hosts-workflow-ansible").is_displayed()

        page.click("hosts-bulk-owner")
        page.enter("hosts-owner-name", owner)
        choose(page, "hosts-owner-scope", "page")
        page.element("hosts-owner-form").find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()
        page.text("hosts-target-summary", "6 target hosts")
        page.element("hosts-target-dialog").find_element(By.CSS_SELECTOR, 'button[value="cancel"]').click()

        page.click("hosts-bulk-owner")
        page.enter("hosts-owner-name", owner)
        choose(page, "hosts-owner-scope", "selected")
        page.element("hosts-owner-form").find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()
        page.text("hosts-target-summary", "1 target host")
        page.text("hosts-target-list", prefix + "00")
        page.click("hosts-target-confirm")
        page.text("hosts-table-body", owner)
        assert table_row(page, prefix + "00").find_element(By.CSS_SELECTOR, ".host-col-owner").text == owner
        assert table_row(page, prefix + "02").find_element(By.CSS_SELECTOR, ".host-col-owner").text != owner


def test_hosts_actions_stay_visible_while_scrolling(open_role_portal, inventory_hosts):
    prefix = inventory_hosts
    with open_role_portal("operator") as page:
        open_inventory(page, prefix)
        choose(page, "hosts-page-size", "all")
        page.text("hosts-visible-counter", "1-12 of 12 matching")

        for width in (1520, 680, 520):
            page.browser.set_window_size(width, 760)
            page.browser.execute_script("window.scrollTo(0, 0)")
            start = page.element("hosts-sticky-controls").rect["y"]
            last_row = table_row(page, prefix + "11")
            page.browser.execute_script(
                "arguments[0].scrollIntoView({block: 'center', inline: 'nearest'})", last_row
            )
            scroll_position = page.browser.execute_script("return window.scrollY")
            assert scroll_position > start, (width, scroll_position, start)

            assert page.browser.execute_script("""
                const bounds = document.getElementById('hosts-sticky-controls').getBoundingClientRect();
                const header = document.querySelector('.header').getBoundingClientRect();
                const review = document.getElementById('hosts-maintenance-review').getBoundingClientRect();
                const selection = document.getElementById('hosts-selection-status').getBoundingClientRect();
                return Math.abs(bounds.top - header.bottom) <= 2
                    && selection.top >= bounds.top
                    && review.bottom <= bounds.bottom && bounds.bottom < window.innerHeight
                    && document.elementFromPoint(review.left + review.width / 2, review.top + review.height / 2)
                        ?.closest('#hosts-maintenance-review') != null;
            """), f"Sticky controls at {width}px"

            last_row.find_element(By.CSS_SELECTOR, ".hosts-row-select").click()
            page.text("hosts-selection-status", "1 selected")
            page.click("hosts-maintenance-review")
            page.visible("hosts-target-dialog")
            page.text("hosts-target-list", prefix + "11")
            assert page.browser.execute_script("return window.scrollY") >= scroll_position - 1
            page.element("hosts-target-dialog").find_element(By.CSS_SELECTOR, 'button[value="cancel"]').click()
            page.click("hosts-clear-selection")
            page.text("hosts-selection-status", "0 selected")
