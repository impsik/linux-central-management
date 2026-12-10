import json
import os

import pytest

from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec


def test_cve_policy_is_admin_only_and_exports_report(open_role_portal):
    with open_role_portal("admin") as page:
        page.click("nav-cronjobs")
        page.visible("cve-policy-card")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        config = page.get("/cve-patch-policy")
        assert config["status"] == 200
        assert page.element("cve-policy-mode").get_attribute("value") == config["body"]["config"]["mode"]
        assert page.element("cve-policy-zone").get_attribute("value") == config["body"]["config"]["timezone"]
        report = page.get("/cve-patch-policy/report")
        assert report["status"] == 200
        assert report["body"]["policy"] == config["body"]["config"]
        page.browser.find_element(By.LINK_TEXT, "Download JSON report").click()
        downloaded = page.downloads / "cve-patch-report.json"
        page.wait(lambda driver: downloaded.is_file(), message="The CVE policy report was not downloaded")
        assert json.loads(downloaded.read_text())["policy"] == config["body"]["config"]

    with open_role_portal("operator") as page:
        assert page.get("/cve-patch-policy")["status"] == 403
        assert page.get("/cve-patch-policy/report")["status"] == 403
        assert not page.element("cve-policy-card").is_displayed()
        assert not page.element("cve-cron-preview").is_displayed()


def test_cve_policy_host_choices_are_clear_and_exclusive(open_role_portal):
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support.ui import Select

    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        rows = page.wait(ec.visibility_of_any_elements_located((By.CSS_SELECTOR, "#cve-policy-hosts .cve-policy-host-row")))
        assert len(rows) >= 2
        config = page.get("/cve-patch-policy")["body"]["config"]

        # Capture the proposed settings in Brave. Applying a draft in this test
        # must never change the shared test portal or start a patch.
        page.browser.execute_script("""
            const fetchOriginal = window.fetch;
            window.fetch = function(input, options) {
                if (input === '/cve-patch-policy' && options?.method === 'PUT') {
                    window.cvePolicyTestDraft = JSON.parse(options.body);
                    return Promise.resolve(Response.json({}));
                }
                return fetchOriginal.call(window, input, options);
            };
        """)
        mode = Select(page.element("cve-policy-mode"))
        mode.select_by_value("apply")
        if config["mode"] == "dry-run":
            assert "Dry run is still active" in page.visible("cve-policy-active-mode").text

        slave, other = rows[:2]
        allow = slave.find_element(By.NAME, "apply_agent_ids")
        exclude = slave.find_element(By.NAME, "excluded_agent_ids")
        other_allow = other.find_element(By.NAME, "apply_agent_ids")
        if not allow.is_selected():
            allow.click()
        if not other_allow.is_selected():
            other_allow.send_keys(Keys.SPACE)
        assert allow.is_selected() and other_allow.is_selected()
        exclude.click()
        assert exclude.is_selected() and not allow.is_selected()
        assert other_allow.is_selected()

        for width in (320, 1280):
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 800, "deviceScaleFactor": 1, "mobile": False,
            })
            assert page.browser.execute_script("""
                const list = document.getElementById('cve-policy-hosts');
                const bounds = list.getBoundingClientRect();
                return Array.from(list.querySelectorAll('label')).every(label => {
                    const rect = label.getBoundingClientRect();
                    return rect.left >= bounds.left && rect.right <= bounds.right;
                });
            """), f"Host choices must fit inside the list at {width}px"
        page.browser.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})

        page.browser.find_element(By.CSS_SELECTOR, "#cve-policy-form button[type=submit]").click()
        draft = page.wait(lambda driver: driver.execute_script("return window.cvePolicyTestDraft"))
        excluded_id = exclude.get_attribute("value")
        assert excluded_id in draft["excluded_agent_ids"]
        assert excluded_id not in draft["apply_agent_ids"]
        assert other_allow.get_attribute("value") in draft["apply_agent_ids"]
        assert page.get("/cve-patch-policy")["body"]["config"] == config


def test_cve_policy_dry_run_previews_real_host(open_role_portal):
    hostname = os.environ.get("GUARDIAN_UI_CVE_PREVIEW_HOST")
    if not hostname:
        pytest.skip("Set GUARDIAN_UI_CVE_PREVIEW_HOST to a test host with known available fixes.")

    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.visible("cve-cron-preview")
        baseline = page.get("/cve-patch-policy")["body"]
        assert baseline["config"]["mode"] == "dry-run"
        target = next(host for host in baseline["hosts"] if host["hostname"] == hostname)
        cron_ids = {row["id"] for row in page.get("/cronjobs")["body"]["items"]}

        page.click("cve-policy-scan")
        page.text("cve-policy-feedback", "Scan report updated.", timeout=40)
        report = page.get("/cve-patch-policy")["body"]["report"]
        assert report["mode"] == "dry-run"
        assert report["generated_at"] != baseline["report"].get("generated_at")
        plans = [row for row in report["findings"] if row["agent_id"] == target["agent_id"] and row["run_at"]]
        immediately = next(row for row in plans if row["decision"] == "immediate")
        nightly = next(row for row in plans if row["decision"] == "scheduled")

        page.enter("cve-cron-preview-search", hostname)
        page.text("cve-cron-preview-rows", hostname)
        page.text("cve-cron-preview-summary", baseline["config"]["timezone"])
        for plan, timing in ((immediately, "Immediately on confirmation"), (nightly, "Scheduled window")):
            page.enter("cve-cron-preview-search", plan["cve"])
            cve_literal = json.dumps(plan["cve"])
            xpath = f'//*[@id="cve-cron-preview-rows"]//tr[td/code[normalize-space()={cve_literal}]]'
            rows = page.wait(ec.visibility_of_any_elements_located((By.XPATH, xpath)))
            row = next(item for item in rows if hostname == item.find_elements(By.TAG_NAME, "td")[1].text.splitlines()[0])
            assert timing in row.text
            assert row.find_element(By.TAG_NAME, "time").get_dom_attribute("datetime") == plan["run_at"]

        assert {row["id"] for row in page.get("/cronjobs")["body"]["items"]} == cron_ids
