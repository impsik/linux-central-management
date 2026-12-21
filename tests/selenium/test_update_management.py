"""Use the live status API, then isolate write scenarios from shared host settings."""
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select


def select_page(page):
    page.nav("nav-hosts", "hosts-table-tab")
    page.wait(lambda b: page.element("hosts-select-page").is_enabled())
    page.click("hosts-select-page")
    page.click("updates-open")
    page.visible("updates-mode")
    return page.browser.find_elements(By.CSS_SELECTOR, "#updates-hosts article")


def test_update_management_inventory_and_layout(open_role_portal):
    with open_role_portal("admin") as page:
        data = page.get("/update-management")["body"]
        assert data["can_manage"] and data["hosts"]
        hosts = {h["agent_id"]: h for h in data["hosts"]}
        articles = select_page(page)
        assert articles
        for article in articles:
            h = hosts[article.get_attribute("data-agent-id")]
            assert h["hostname"] in article.text
            if h["sources"]:
                article.find_element(By.TAG_NAME, "summary").click()
                for source in h["sources"]:
                    assert source["timer"] in article.text
        for width in (320, 1280):
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 900, "deviceScaleFactor": 1, "mobile": False,
            })
            assert page.browser.execute_script("""
                const modal = document.getElementById('updates-modal');
                const r = modal.getBoundingClientRect();
                return r.left >= 0 && r.right <= innerWidth && modal.scrollWidth <= modal.clientWidth + 1 &&
                  [...modal.querySelectorAll('button,select')].every(e => {
                    const b = e.getBoundingClientRect();
                    return b.left >= r.left && b.right <= r.right;
                  });
            """), width


def test_update_management_confirmation_dry_run_and_restore(open_role_portal):
    with open_role_portal("admin") as page:
        data = page.get("/update-management")["body"]
        page.browser.execute_script("""
            const data = arguments[0], original = window.fetch;
            window.modeWrites = [];
            for (const host of data.hosts) Object.assign(host, {
              native:'On', mode:'restore', warning:'Conflicting installers', error:'',
              pending:false, blocked:'Waiting for an Apply scan.'
            });
            window.fetch = async (input, options) => {
              if (new URL(input.url || input, location.href).pathname !== '/update-management')
                return original(input, options);
              if (options?.method === 'PUT') {
                const change = JSON.parse(options.body);
                window.modeWrites.push(change);
                for (const h of data.hosts) if (change.agent_ids.includes(h.agent_id)) h.mode = change.mode;
                return Response.json({updated:change.agent_ids.length});
              }
              return Response.json(data);
            };
            window.guardianUpdates.dashboard(false);
        """, data)
        page.text("updates-warning", "Conflicting installers")
        articles = select_page(page)
        ids = [r.get_attribute("data-agent-id") for r in articles]
        assert ids
        mode = Select(page.element("updates-mode"))
        mode.select_by_value("guardian")
        page.text("updates-help", "Waiting for an Apply scan")
        assert not page.element("updates-apply").is_enabled()
        assert not page.element("updates-confirm").is_displayed()
        for index, value in enumerate(("os", "monitor", "restore"), 1):
            mode.select_by_value(value)
            assert not page.element("updates-apply").is_enabled()
            page.click("updates-confirm")
            page.click("updates-apply")
            page.wait(lambda b: len(b.execute_script("return window.modeWrites")) == index)
            page.text("updates-status", "Mode saved")
            change = page.browser.execute_script("return window.modeWrites.at(-1)")
            assert change["confirm"] and change["mode"] == value
            assert sorted(change["agent_ids"]) == sorted(ids)
