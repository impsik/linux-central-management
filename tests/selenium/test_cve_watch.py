"""Regression for a pending vendor fix. The browser never creates a real installation rule."""
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import Select


def test_cve_watchlist_scopes_and_refreshes(open_role_portal):
    with open_role_portal("admin") as page:
        page.browser.execute_script("""
          const original = window.fetch;
          const state = window.watchFixture = {items: []};
          window.fetch = async (input, options) => {
            const path = new URL(input.url || input, location.href).pathname;
            if (!path.startsWith('/cve-watches')) return original.call(window, input, options);
            if (options?.method === 'POST') {
              if (path === '/cve-watches') {
                const config = JSON.parse(options.body);
                const id = config.agent_ids[0];
                state.items = [{...config, enabled:true, id:'watch-fixture',
                  states:{[id]:{hostname:'test-host',state:'awaiting_vendor',detail:'Waiting for Ubuntu'}}}];
              } else state.items[0].enabled = path.endsWith('/resume');
              return Response.json({ok:true});
            }
            return Response.json({enabled:true, channels:[], items:state.items});
          };
        """)
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.visible("watch-card")
        mode = Select(page.element("watch-mode"))
        assert mode.first_selected_option.get_attribute("value") == "notify"
        page.enter("watch-id", "CVE-2026-143466")
        mode.select_by_value("immediate")
        page.browser.find_element(By.CSS_SELECTOR, "#watch-form summary").send_keys(Keys.ENTER)
        box = page.wait(lambda d: d.find_elements(By.CSS_SELECTOR, "#watch-hosts input"))[0]
        agent = box.get_attribute("value")
        box.send_keys(Keys.SPACE)
        page.browser.find_element(By.CSS_SELECTOR, "#watch-form button[type=submit]").send_keys(Keys.ENTER)
        page.text("watch-rows", "Waiting for Ubuntu")
        data = page.browser.execute_script("return window.watchFixture.items[0]")
        assert data["agent_ids"] == [agent] and data["minutes"] == 15 and data["mode"] == "immediate"
        page.browser.execute_script("""
            const row = Object.values(window.watchFixture.items[0].states)[0];
            row.state='resolved'; row.detail='Active kernel verified';
        """)
        page.text("watch-rows", "Active kernel verified")
        page.browser.find_element(By.CSS_SELECTOR, '#watch-rows [data-action="pause"]').send_keys(Keys.ENTER)
        page.text("watch-rows", "Paused")
        page.browser.find_element(By.CSS_SELECTOR, '#watch-rows [data-action="resume"]').send_keys(Keys.ENTER)
        page.text("watch-rows", "Check now")
        assert page.browser.find_elements(By.CSS_SELECTOR, "#watch-rows a[href$='fmt=pdf']")
