import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec

from conftest import Portal, brave, sign_in
from isolated_portal import isolated_portal


@contextmanager
def policy_page(lab_server, scenario):
    seed = Path(__file__).with_name("policy_scenario.py").read_text()
    with isolated_portal(lab_server, "performance_portal.py") as (url, execute):
        execute("python", "-c", seed, scenario)
        password, secret = execute("cat", "/tmp/selenium-login").splitlines()
        with brave() as (browser, downloads):
            page = Portal(browser, url, "192.0.2.41", downloads)
            sign_in(page, "performance-test", password, "local", totp_secret=secret)
            yield page, lambda: execute("python", "-c", seed, "scan")


def test_cve_policy_is_admin_only_and_exports_report(open_role_portal):
    with open_role_portal("admin") as page:
        page.click("nav-cronjobs")
        page.visible("cve-policy-card")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        config = page.get("/cve-patch-policy")
        assert config["status"] == 200
        assert page.element("cve-policy-mode").get_attribute("value") == config["body"]["config"]["mode"]
        assert page.element("cve-policy-zone").get_attribute("value") == config["body"]["config"]["timezone"]
        next_nightly = config["body"]["next_nightly_run_at"]
        if next_nightly:
            hint = page.visible("cve-policy-next-nightly")
            assert hint.find_element(By.TAG_NAME, "time").get_dom_attribute("datetime") == next_nightly
            assert datetime.fromisoformat(next_nightly) > datetime.now(timezone.utc)
            assert config["body"]["config"]["timezone"] in hint.text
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
            const baseline = arguments[0];
            window.fetch = function(input, options) {
                if (input === '/cve-patch-policy' && options?.method === 'PUT') {
                    window.cvePolicyTestDraft = JSON.parse(options.body);
                    return Promise.resolve(Response.json(baseline));
                }
                return fetchOriginal.call(window, input, options);
            };
        """, page.get("/cve-patch-policy")["body"])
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


def test_cve_policy_dry_run_previews_rpm_host(lab_server):
    hostname = "rpm-preview"
    with policy_page(lab_server, "preview") as (page, scan):
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.visible("cve-cron-preview")
        baseline = page.get("/cve-patch-policy")["body"]
        assert baseline["config"]["mode"] == "dry-run"
        target = next(host for host in baseline["hosts"] if host["hostname"] == hostname)
        cron_ids = {row["id"] for row in page.get("/cronjobs")["body"]["items"]}

        page.click("cve-policy-scan")
        page.wait(lambda _: page.get("/cve-patch-policy")["body"]["next_scan_at"] is None)
        scan()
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
        for plan, timing in ((immediately, "Would install immediately"), (nightly, "Would install nightly")):
            page.enter("cve-cron-preview-search", plan["cve"])
            cve_literal = json.dumps(plan["cve"])
            xpath = f'//*[@id="cve-cron-preview-rows"]//tr[td/code[normalize-space()={cve_literal}]]'
            rows = page.wait(ec.visibility_of_any_elements_located((By.XPATH, xpath)))
            row = next(item for item in rows if hostname == item.find_elements(By.TAG_NAME, "td")[1].text.splitlines()[0])
            assert timing in row.text
            assert row.find_element(By.TAG_NAME, "time").get_dom_attribute("datetime") == plan["run_at"]

        assert {row["id"] for row in page.get("/cronjobs")["body"]["items"]} == cron_ids


def open_target_host(page, target):
    page.nav("nav-hosts", "hosts-table-tab")
    agent_id = target["agent_id"]
    page.enter("host-search", agent_id)
    row = (By.XPATH, f'//tbody[@id="hosts-table-body"]//td[contains(@class,"host-col-name")][.//*[normalize-space()={json.dumps(agent_id)}]]')
    page.wait(ec.element_to_be_clickable(row)).click()
    page.text("host-overview-ip", target["ip_address"])


def test_cve_policy_save_refreshes_cron_and_host_progress(open_role_portal):
    from selenium.webdriver.support.ui import Select

    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        baseline = page.get("/cve-patch-policy")["body"]
        target = next(host for host in baseline["hosts"] if host["hostname"].endswith("-rpm"))
        agent_id = target["agent_id"]

        # Replay asynchronous results for the real host in Brave so the test
        # can exercise every state without changing the saved fleet policy.
        page.browser.execute_script("""
            const [baseline, host] = arguments;
            const original = window.fetch.bind(window);
            const cve = 'CVE-2026-99995';
            const cronId = 'cve-progress-test';
            const jobKey = 'cve-progress-test-job';
            const mock = window.cveProgressTest = { phase: 'idle', statuses: { queued: 1 } };
            const response = body => Promise.resolve(Response.json(body));
            window.fetch = (input, options) => {
                if (input === '/cve-patch-policy' && options?.method === 'PUT') {
                    const draft = JSON.parse(options.body);
                    mock.config = { ...draft, revision: draft.revision + 1 };
                    mock.phase = 'waiting';
                    return response({ ...baseline, config: mock.config, scanner_enabled: true, next_scan_at: null, report: {} });
                }
                if (input === '/cve-patch-policy' && mock.config) {
                    const report = { mode: 'apply' };
                    if (mock.phase !== 'waiting') {
                        report.generated_at = '2026-12-11T19:00:00Z';
                        report.hosts = [{ ...host, state: mock.phase === 'discovery' ? 'awaiting_repository_scan' : 'ready' }];
                        report.counts = mock.phase === 'discovery' ? {} : { immediate: 1 };
                    }
                    return response({ ...baseline, config: mock.config, scanner_enabled: true, report,
                                      next_scan_at: new Date(Date.now() + 300000).toISOString() });
                }
                if (input === '/cronjobs' && mock.config) {
                    const item = {
                        id: cronId, name: cve, action: 'cve-auto-patch', cve, status: 'done',
                        selector: { agent_ids: [host.agent_id] }, target_status_counts: mock.statuses,
                        latest_run: { job_key: jobKey },
                    };
                    return response({ can_schedule_cve_patch: true, items: mock.phase === 'planned' ? [item] : [] });
                }
                if (input === '/hosts/' + encodeURIComponent(host.agent_id) + '/cve-patch-progress' && mock.config) {
                    const counts = { queued: 0, running: 0, success: 0, failed: 0, ...mock.statuses };
                    return response({
                        counts,
                        current: counts.running ? { cve, job_id: jobKey, status: 'running' } : null,
                        last_finished: counts.success ? { cve, job_id: jobKey, status: 'success' } : null,
                    });
                }
                return original(input, options);
            };
        """, baseline, target)

        Select(page.element("cve-policy-mode")).select_by_value("apply")
        checkbox = page.browser.find_element(By.CSS_SELECTOR, f'#cve-policy-hosts [name="apply_agent_ids"][value="{agent_id}"]')
        if not checkbox.is_selected():
            checkbox.click()
        page.enter("cve-policy-excluded-cves", "CVE-2026-99996")
        page.browser.find_element(By.CSS_SELECTOR, "#cve-policy-form button[type=submit]").click()
        page.text("cve-policy-feedback", "Waiting for the first policy scan")
        notice = page.visible("cve-policy-feedback")
        assert notice.get_dom_attribute("data-state") == "busy"
        assert not page.element("cve-policy-scan").is_enabled()
        assert page.browser.execute_script("return window.cveProgressTest.config.excluded_cves") == ["CVE-2026-99996"]
        for width in (320, 1280):
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 800, "deviceScaleFactor": 1, "mobile": False,
            })
            assert page.browser.execute_script("""
                const el = arguments[0], style = getComputedStyle(el, '::before');
                const rect = el.getBoundingClientRect();
                return parseFloat(style.width) > 0 && el.scrollWidth <= el.clientWidth &&
                       rect.left >= 0 && rect.right <= window.innerWidth;
            """, notice), f"Scan notice must fit at {width}px"
        page.browser.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})
        page.browser.execute_script("window.cveProgressTest.phase = 'discovery'")
        page.text("cve-policy-feedback", "Waiting for host scan results")
        assert target["hostname"] in notice.text and notice.get_dom_attribute("data-state") == "busy"
        page.browser.execute_script("window.cveProgressTest.phase = 'planned'")
        page.text("cve-policy-report", "1 immediate")
        assert notice.get_dom_attribute("data-state") == "success"
        assert "is-busy" not in notice.get_dom_attribute("class")
        assert page.element("cve-policy-scan").is_enabled()
        page.text("cronjobs-table", "CVE-2026-99995")
        page.text("cronjobs-table", "Queued · 0/1 hosts finished")

        page.browser.execute_script("window.cveProgressTest.statuses = { running: 1 }")
        page.text("cronjobs-table", "Running · 0/1 hosts finished")
        cron_bar = page.browser.find_element(By.CSS_SELECTOR, '#cronjobs-table tr[data-cron-id="cve-progress-test"] progress')
        assert cron_bar.is_displayed()
        assert cron_bar.get_property("value") == 0

        open_target_host(page, target)
        panel = page.visible("host-cve-patch-progress")
        page.text("host-cve-patch-progress", "CVE-2026-99995")
        page.text("host-cve-patch-progress", "1 running")
        assert panel.get_dom_attribute("data-outcome") == "active"
        assert panel.find_element(By.CSS_SELECTOR, ".job-progress-logs").get_dom_attribute("href") == "/jobs/cve-progress-test-job/logs.zip"
        page.browser.execute_script("window.cveProgressTest.statuses = { success: 1 }")
        page.text("host-cve-patch-progress", "1/1 jobs finished")
        assert panel.get_dom_attribute("data-outcome") == "success"
        assert panel.find_element(By.TAG_NAME, "progress").get_property("value") == 1


def test_cve_progress_shows_rpm_host_jobs(lab_server):
    hostname = "rpm-preview"
    with policy_page(lab_server, "warning") as (page, _):
        config = page.get("/cve-patch-policy")["body"]
        target = next(host for host in config["hosts"] if host["hostname"] == hostname)
        open_target_host(page, target)
        agent_id = target["agent_id"]
        response = page.get(f"/hosts/{agent_id}/cve-patch-progress")
        assert response["status"] == 200
        assert sum(response["body"]["counts"].values()) > 0
        panel = page.visible("host-cve-patch-progress")
        assert panel.find_element(By.TAG_NAME, "progress").is_displayed()
        assert panel.find_element(By.CSS_SELECTOR, ".job-progress-title").text.startswith("CVE patching")
        page.nav("nav-cronjobs", "cronjobs-tab")
        crons = [
            item for item in page.get("/cronjobs")["body"]["items"]
            if agent_id in item["selector"]["agent_ids"] and item["target_status_counts"]
        ]
        assert crons
        page.enter("cron-filter-search", crons[0]["name"])
        locator = (By.CSS_SELECTOR, f'#cronjobs-table tr[data-cron-id="{crons[0]["id"]}"] progress')
        page.wait(ec.visibility_of_element_located(locator))


def test_cve_progress_shows_install_with_warnings(lab_server):
    job_id = "warning-job"
    with policy_page(lab_server, "warning") as (page, _):
        job = page.get(f"/jobs/{job_id}")["body"]
        agent_id = job["runs"][0]["agent_id"]
        target = next(host for host in page.get("/cve-patch-policy")["body"]["hosts"] if host["agent_id"] == agent_id)
        open_target_host(page, target)
        panel = page.visible("host-cve-patch-progress")
        page.text("host-cve-patch-progress", "installed with warnings")
        page.text("host-cve-patch-progress", job["runs"][0]["error"])
        assert panel.get_dom_attribute("data-outcome") == "warning"
        meter = panel.find_element(By.TAG_NAME, "progress")
        assert meter.get_property("value") == meter.get_property("max")

        page.nav("nav-cronjobs", "cronjobs-tab")
        cron_id = job["payload"]["cronjob_id"]
        page.enter("cron-filter-search", job["payload"]["cve"])
        locator = (By.CSS_SELECTOR, f'#cronjobs-table tr[data-cron-id="{cron_id}"] .cron-target-progress')
        row = page.wait(ec.visibility_of_element_located(locator))
        assert "Installed with warnings" in row.text
        assert row.get_dom_attribute("data-outcome") == "warning"
        assert not any("failed" in line for line in row.text.splitlines())

        stderr = page.browser.execute_async_script("""
            const [path, done] = arguments;
            fetch(path).then(async response => done({ status: response.status, text: await response.text() }))
              .catch(error => done({ error: String(error) }));
        """, f"/jobs/{job_id}/runs/{agent_id}/stderr.txt")
        assert stderr["status"] == 200
        assert stderr["text"].startswith(f'CVE fix installed with warnings: {job["runs"][0]["error"]}\n')
        assert "Package manager output" in stderr["text"] and "Complete!" in stderr["text"]


def test_cve_policy_and_cronjob_lists_filter_and_page_schedules(lab_server):
    from selenium.webdriver.support.ui import Select

    hostname = "rpm-preview"
    with policy_page(lab_server, "scheduled") as (page, _):
        page.nav("nav-cronjobs", "cronjobs-tab")
        report = page.get("/cve-patch-policy")["body"]
        assert report["config"]["mode"] == "apply"
        target = next(host for host in report["hosts"] if host["hostname"] == hostname)
        schedules = [row for row in report["report"]["findings"]
                     if row["agent_id"] == target["agent_id"] and row["decision"] == "scheduled"]
        assert len(schedules) > 10
        page.visible("cve-policy-decisions")
        page.enter("cve-policy-decision-search", hostname)
        page.text("cve-policy-decision-summary", "1–10 of")
        page.click("cve-policy-decision-next")
        page.text("cve-policy-decision-summary", "11–")
        rows = page.browser.find_elements(By.CSS_SELECTOR, "#cve-policy-decision-rows tr[data-decision]")
        assert len(rows) <= 10
        for row in rows:
            time = row.find_element(By.TAG_NAME, "time").get_dom_attribute("datetime")
            assert datetime.fromisoformat(time) > datetime.now(timezone.utc)
            assert "Already planned" not in row.text

        cve = schedules[0]["cve"]
        page.enter("cve-policy-decision-search", cve)
        page.text("cve-policy-decision-summary", "1–1 of 1")
        page.text("cve-policy-decision-rows", cve)
        Select(page.element("cve-policy-decision-filter")).select_by_value("history")
        page.text("cve-policy-decision-summary", "0 matching findings")

        Select(page.element("cron-filter-status")).select_by_value("scheduled")
        page.enter("cron-filter-search", hostname)
        # Several CVEs can now share one scheduled transaction. Check the
        # actual job IDs, even when the findings span more pages than the jobs.
        expected = {str(row["cron_id"]) for row in schedules}
        visible = set()
        while True:
            jobs = page.browser.find_elements(By.CSS_SELECTOR, "#cronjobs-table tr[data-cron-id]")
            assert 0 < len(jobs) <= 15
            ids = {job.get_attribute("data-cron-id") for job in jobs}
            assert not (visible & ids)
            visible.update(ids)
            if not page.element("cron-list-next").is_enabled():
                break
            page.click("cron-list-next")
        assert expected <= visible
        grouped = next((r for r in schedules if len(r.get("grouped_cves", [])) > 1), None)
        member = grouped["grouped_cves"][-1] if grouped else cve
        page.enter("cron-filter-search", member)
        if grouped:
            from selenium.webdriver.common.keys import Keys
            selector = f'#cronjobs-table tr[data-cron-id="{grouped["cron_id"]}"] .patch-members summary'
            page.wait(ec.element_to_be_clickable((By.CSS_SELECTOR, selector))).send_keys(Keys.ENTER)
        page.text("cronjobs-table", member)
        assert len(page.browser.find_elements(By.CSS_SELECTOR, "#cronjobs-table tr[data-cron-id]")) <= 15

        for width in (320, 1280):
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 800, "deviceScaleFactor": 1, "mobile": False,
            })
            assert page.browser.execute_script("""
                return Array.from(document.querySelectorAll('#cronjobs-tab .automation-list-controls label')).every(label => {
                  const panel = label.closest('.admin-card');
                  if (!panel) return true;
                  const bounds = panel.getBoundingClientRect();
                  const rect = label.getBoundingClientRect();
                  return rect.left >= bounds.left - 1 && rect.right <= bounds.right + 1;
                });
            """), f"Search controls overflowed their cards at {width}px"


def test_pause_and_bulk_review_policy_schedules(open_role_portal):
    """Only simulate writes. Never cancel real pending patches during UI tests."""
    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        baseline = page.get("/cve-patch-policy")["body"]
        page.browser.execute_script("""
            const data = arguments[0], original = window.fetch, target = data.hosts[0].agent_id;
            data.config = {...data.config, mode: 'apply', revision: data.config.revision + 1,
                apply_agent_ids: [target], excluded_agent_ids: []};
            data.report = {mode: 'apply', generated_at: new Date().toISOString(), pending_cronjobs: 17,
                absent_cronjobs: 16, findings: [], counts: {scheduled: 1}};
            const mock = window.scheduleTest = {writes: [], paused: false};
            let items = Array.from({length: 18}, (_, i) => ({
                id: 'test-' + i, status: i === 17 ? 'done' : 'scheduled',
                action: 'cve-auto-patch', name: 'sample-' + i, selector: {agent_ids: [target]},
                run_at: new Date(Date.now()+3600000).toISOString(),
                policy_evidence: i < 16 ? 'absent' : i === 16 ? 'matched' : null,
                latest_run: i === 17 ? {status:'success'} : null
            }));
            window.fetch = async function(input, options) {
                if (input === '/cronjobs/cancel-selected') {
                    const body = JSON.parse(options.body);
                    mock.writes.push(body);
                    items = items.filter(item => !body.ids.includes(item.id));
                    data.report.pending_cronjobs = 1;
                    data.report.absent_cronjobs = 0;
                    return Response.json({canceled: body.ids.length});
                }
                if (input === '/cronjobs') return Response.json({items, can_schedule_cve_patch: true});
                if (input === '/cve-patch-policy') {
                    if (options?.method === 'PUT') {
                        const draft = JSON.parse(options.body);
                        mock.writes.push(draft);
                        data.config = {...draft, revision: draft.revision + 1, mode: 'disabled'};
                        data.report = {pending_cronjobs: 0};
                        data.next_scan_at = data.next_nightly_run_at = null;
                        data.canceled_cronjobs = 1;
                        items = items.filter(it => it.latest_run);
                    }
                    return Response.json(data);
                }
                return original.call(this, input, options);
            };
        """, baseline)
        page.click("cve-policy-refresh")
        page.text("cve-policy-pending", "17 scheduled")
        page.click("cron-refresh")
        page.text("cron-list-summary", "1–15 of 18")
        page.browser.execute_script("arguments[0].scrollIntoView({block: 'center'})", page.element("cron-review-absent"))
        page.click("cron-review-absent")
        page.text("cron-list-summary", "1–15 of 16")
        assert not page.browser.find_elements(By.CSS_SELECTOR, "#cronjobs-table [data-history-id]")
        page.browser.find_element(By.CSS_SELECTOR, "#cronjobs-table [data-cron-select]").click()
        page.text("cron-cancel-selected", "(1)")
        page.click("cron-select-matching")
        page.text("cron-cancel-selected", "(16)")
        page.click("cron-list-next")
        assert page.browser.find_element(By.CSS_SELECTOR, "#cronjobs-table [data-cron-select]").is_selected()
        page.click("cron-cancel-selected")
        page.wait(ec.alert_is_present()).dismiss()
        assert not page.browser.execute_script("return window.scheduleTest.writes.length")
        page.click("cron-cancel-selected")
        page.wait(ec.alert_is_present()).accept()
        page.text("cron-list-summary", "0 matching")
        page.text("cve-policy-pending", "1 scheduled")
        assert page.browser.execute_script("return window.scheduleTest.writes[0]") == {
            "ids": [f"test-{i}" for i in range(16)], "absent_only": True}
        allow = page.browser.find_element(By.CSS_SELECTOR, '#cve-policy-hosts [name="apply_agent_ids"]:checked')
        page.browser.execute_script("arguments[0].scrollIntoView({block: 'center'})", allow)
        allow.click()
        page.text("cve-policy-host-count", "cancel 1 scheduled policy job")
        allow.click()
        page.text("cve-policy-host-count", "1 approved")
        allow.click()
        save = page.browser.find_element(By.CSS_SELECTOR, "#cve-policy-form button[type=submit]")
        assert save.text == "Save and pause policy"
        save.click()
        page.text("cve-policy-headline", "paused")
        page.text("cve-policy-pending", "0 scheduled")
        assert page.element("cve-policy-mode").get_attribute("value") == "disabled"
        assert not page.element("cve-policy-scan").is_enabled()
        assert page.browser.execute_script("return window.scheduleTest.writes[1].apply_agent_ids") == []
        from selenium.webdriver.support.ui import Select
        Select(page.element("cron-filter-status")).select_by_value("all")
        page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, '#cronjobs-table [data-history-id="test-17"]')))
        assert not page.browser.find_elements(By.CSS_SELECTOR, "#cronjobs-table [data-cron-select]")


def test_policy_cleanup_log_filters_verified_targets(open_role_portal):
    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        page.browser.execute_script("""
            const data = arguments[0], original = window.fetch;
            data.config.revision++;
            data.report.recent_cleanup = [true, false].map((canceled, i) => ({
                at: new Date().toISOString(), scheduled_at: new Date(Date.now()+3600000).toISOString(),
                cve: 'CVE-2026-9849' + i, canceled, hosts: ['verified-' + i],
            }));
            window.fetch = function(input, options) {
                if (input === '/cve-patch-policy' && (options?.method || 'GET') === 'GET') {
                    return Promise.resolve(Response.json(data));
                }
                return original.call(this, input, options);
            };
        """, page.get("/cve-patch-policy")["body"])
        page.click("cve-policy-refresh")
        page.text("cve-policy-cleanup", "2 recent changes")
        from selenium.webdriver.common.keys import Keys
        page.browser.find_element(By.CSS_SELECTOR, "#cve-policy-cleanup summary").send_keys(Keys.ENTER)
        page.text("cve-policy-cleanup", "Schedule canceled")
        page.text("cve-policy-cleanup", "Other hosts kept")
        assert page.browser.execute_script("""
            const cells = [...document.querySelectorAll('#cve-policy-cleanup tbody tr:first-child td')];
            return cells.length === 5 && cells.every(cell => parseFloat(getComputedStyle(cell).paddingLeft) > 0);
        """)
        page.enter("cve-policy-cleanup-filter", "verified-1")
        page.text("cve-policy-cleanup-count", "1 of 2")
        assert "Schedule canceled" not in page.element("cve-policy-cleanup").text
        page.enter("cve-policy-cleanup-filter", "CVE-2026-98490")
        page.text("cve-policy-cleanup", "Schedule canceled")
        assert "Other hosts kept" not in page.element("cve-policy-cleanup").text
