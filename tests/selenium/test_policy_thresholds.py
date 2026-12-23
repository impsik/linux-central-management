"""Exercise the browser against a fixed scan without changing any live schedules."""
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import Select


def test_policy_thresholds_preview_and_filters(open_role_portal):
    with open_role_portal("admin") as page:
        browser = page.browser
        baseline = page.get("/cve-patch-policy")["body"]
        browser.execute_script("""
            const data = arguments[0], original = window.fetch;
            const host = {agent_id: 'threshold-fixture', hostname: 'threshold-host'};
            const due = new Date(Date.now() + 86400000).toISOString();
            data.hosts = [host];
            data.scanner_enabled = true;
            data.next_scan_at = due;
            // The editor preserves drafts at the same revision. An initial live
            // response may already have populated Apply mode before navigation.
            data.config = {...data.config, revision: data.config.revision + 1, mode: 'dry-run', immediate_score: 9,
                options: {}, apply_agent_ids: [], excluded_agent_ids: [], excluded_cves: []};
            const findings = [[9,'immediate'],[8.9,'nightly'],[4,'weekly'],[3.7,'below_minimum'],
              [null,'review'],[7,'report']].map(([severity,action],i) => {
                const dueAction = ['immediate','nightly','weekly'].includes(action);
                return {cve:'CVE-2026-8000'+i, agent_id:host.agent_id, severity, action,
                  decision: dueAction && action!=='immediate' ? 'scheduled' : action,
                  run_at:dueAction ? due : null, packages:['fixture-'+i]};
              });
            data.report = {};
            window.fetch = async function(input, options) {
              if (new URL(input.url || input,location.href).pathname !== '/cve-patch-policy') {
                return original.call(this,input,options);
              }
              if (options?.method === 'PUT') {
                const body = window.policyDraft = JSON.parse(options.body);
                data.config = {...body,revision:body.revision+1};
                data.report = {mode:'dry-run',generated_at:new Date().toISOString(),findings,total:findings.length,
                  counts:{scheduled:2,immediate:1,below_minimum:1,report:1,review:1},pending_cronjobs:0};
              }
              return Response.json(data);
            };
        """, baseline)
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.visible("policy-preset")
        page.element("cve-policy-refresh").send_keys(Keys.ENTER)
        page.text("cve-policy-hosts", "threshold-host")
        assert Select(page.element("cve-policy-mode")).first_selected_option.get_attribute("value") == "dry-run"
        page.enter("cve-policy-minimum", "4")
        page.click("policy-preset")
        assert not page.element("cve-policy-threshold").is_enabled()
        find = lambda selector: browser.find_element(By.CSS_SELECTOR, selector)
        assert [x.text for x in browser.find_elements(By.CSS_SELECTOR, ".policy-band strong")] == [
            "Critical · 9.0–10.0", "High · 7.0–8.9", "Medium · 4.0–6.9", "Low · 0.0–3.9"]
        find('#cve-policy-form button[type=submit]').send_keys(Keys.ENTER)
        page.text("cve-policy-decision-hint", "Dry run")
        draft = browser.execute_script("return window.policyDraft")
        assert draft["mode"] == "dry-run" and draft["immediate_score"] == 9
        assert draft["options"]["minimum_score"] == 4
        profile = draft["options"]["profiles"][0]
        assert not profile["agents"] and profile["unknown"] == "review"
        assert [(b["minimum"], b["action"]) for b in profile["bands"]] == [
            (9, "immediate"), (7, "nightly"), (4, "weekly"), (0, "report")]
        for key, label in [
            ("nightly", "Would install nightly"), ("immediate", "Would install immediately"),
            ("weekly", "Would install weekly"), ("report", "Report only"),
            ("review", "Manual review"), ("below_minimum", "Below minimum threshold"),
        ]:
            tile = find(f'#cve-policy-decision-totals [data-plan="{key}"]')
            assert tile.find_element(By.TAG_NAME, "strong").text == "1"
            tile.send_keys(Keys.ENTER)
            assert label in page.element("cve-policy-decision-rows").text
            assert len(browser.find_elements(By.CSS_SELECTOR, "#cve-policy-decision-rows tr")) == 1
        assert not browser.find_elements(By.CSS_SELECTOR, "#cve-policy-decision-rows time")
        tile.send_keys(Keys.ENTER)
        assert Select(page.element("cve-policy-decision-filter")).first_selected_option.get_attribute("value") == "all"
        assert "Scheduled" not in page.element("cve-policy-decision-rows").text
        assert len(browser.find_elements(By.CSS_SELECTOR, "#cve-cron-preview-rows time")) == 3
        assert "Would install weekly" in page.element("cve-cron-preview-rows").text
