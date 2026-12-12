"""Exercise the actual Automation form without changing the shared portal policy."""
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import Select


def test_last_approval_pause_resume_and_automatic_rescan(open_role_portal):
    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        baseline = page.get("/cve-patch-policy")["body"]
        page.browser.execute_script("""
            const data = arguments[0], original = window.fetch;
            const host = {agent_id: 'resume-fixture', hostname: 'resume-host'};
            const cve = 'CVE-2026-99991';
            const due = new Date(Date.now() + 86400000).toISOString();
            const test = window.resumeTest = {writes: [], ready: true};
            data.hosts = [host];
            data.scanner_enabled = true;
            data.config = {...data.config, mode: 'apply', revision: data.config.revision + 1,
                apply_agent_ids: [host.agent_id], excluded_agent_ids: [], excluded_cves: []};
            window.fetch = async function(input, options) {
                const path = new URL(input.url || input, location.href).pathname;
                if (path === '/cve-patch-policy') {
                    if (options?.method === 'PUT') {
                        const draft = JSON.parse(options.body);
                        test.writes.push(draft);
                        const mode = draft.mode === 'apply' && !draft.apply_agent_ids.length ? 'disabled' : draft.mode;
                        data.config = {...draft, mode, revision: draft.revision + 1};
                        data.canceled_cronjobs = mode === 'disabled' ? 1 : 0;
                        test.ready = false;
                    }
                    const active = data.config.mode === 'apply' && test.ready;
                    data.next_scan_at = data.next_nightly_run_at = active ? due : null;
                    data.report = active ? {mode: 'apply', generated_at: new Date().toISOString(),
                        counts: {scheduled: 1}, pending_cronjobs: 1, total: 1,
                        findings: [{cve, agent_id: host.agent_id, decision: 'scheduled', run_at: due,
                            packages: ['libtest.x86_64']}]} : {pending_cronjobs: 0};
                    return Response.json(data);
                }
                if (path === '/cronjobs') {
                    const active = data.config.mode === 'apply' && test.ready;
                    const item = {id: 'schedule-' + data.config.revision, name: cve, cve, run_at: due,
                        selector: {agent_ids: [host.agent_id]}, action: 'cve-auto-patch', status: 'scheduled'};
                    return Response.json({can_schedule_cve_patch: true, items: active ? [item] : []});
                }
                return original.call(this, input, options);
            };
        """, baseline)
        page.click("cron-refresh")
        page.text("cve-policy-decision-rows", "libtest.x86_64")
        page.text("cronjobs-table", "CVE-2026-99991")
        mode = Select(page.element("cve-policy-mode"))
        save = page.browser.find_element(By.CSS_SELECTOR, "#cve-policy-form button[type=submit]")

        def toggle():
            box = page.browser.find_element(By.CSS_SELECTOR, '[name="apply_agent_ids"][value="resume-fixture"]')
            box.send_keys(Keys.SPACE)

        toggle()
        assert save.text == "Save and pause policy"
        save.send_keys(Keys.ENTER)
        page.text("cve-policy-headline", "paused")
        page.text("cron-list-summary", "0 matching")
        assert not page.element("cve-policy-decisions").is_displayed()
        assert not page.element("cve-policy-scan").is_enabled()

        toggle()
        assert mode.first_selected_option.get_attribute("value") == "apply"
        assert save.text == "Save and resume patching"
        assert page.browser.execute_script("return window.resumeTest.writes.length") == 1
        save.send_keys(Keys.ENTER)
        page.text("cve-policy-headline", "Waiting for the first policy scan")
        draft = page.browser.execute_script("return window.resumeTest.writes[1]")
        assert draft["mode"] == "apply" and draft["apply_agent_ids"] == ["resume-fixture"]
        page.browser.execute_script("window.resumeTest.ready = true")
        # No Reload or Scan now. Both views must return via the regular poll.
        page.text("cve-policy-decision-rows", "libtest.x86_64")
        page.text("cronjobs-table", "CVE-2026-99991")
        page.text("cve-policy-pending", "1 scheduled")
        assert page.element("cve-policy-scan").is_enabled()

        # Deliberately disabling a policy can retain an approval. Opening it
        # must not silently activate it. Resume must work without re-ticking.
        mode.select_by_value("disabled")
        save.send_keys(Keys.ENTER)
        page.text("cve-policy-headline", "paused")
        page.text("cve-policy-resume", "Resume patching (1 host)")
        assert page.browser.execute_script("return window.resumeTest.writes[2].mode") == "disabled"
        page.element("cve-policy-resume").send_keys(Keys.ENTER)
        page.text("cve-policy-headline", "Waiting for the first policy scan")
        assert page.browser.execute_script("return window.resumeTest.writes[3].mode") == "apply"
        mode.select_by_value("dry-run")
        toggle()
        toggle()
        assert mode.first_selected_option.get_attribute("value") == "dry-run"
