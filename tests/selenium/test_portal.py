import os
import secrets
import subprocess

from selenium.webdriver.common.by import By
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import Select


def find(page, selector, timeout=20):
    return page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, selector)), timeout, selector)


def select_if_needed(element, checked=True):
    if element.is_selected() != checked:
        element.click()


def test_login_mode_switch(page):
    page.load("/login")
    page.wait(ec.element_to_be_clickable((By.ID, "btn")))
    toggle = page.element("local-link")
    if not toggle.is_displayed():
        assert page.element("login-mode").text == "Local user"
        return
    assert page.element("login-mode").text == "Active Directory"
    toggle.click()
    assert page.element("login-mode").text == "Local user"
    assert toggle.text == "Back to Active Directory"
    toggle.send_keys(Keys.ENTER)
    assert page.element("login-mode").text == "Active Directory"
    assert page.browser.current_url == page.url + "/login"


def test_dashboard_and_theme(page):
    page.nav("nav-overview", "server-info-placeholder")
    initial = page.browser.execute_script("return document.documentElement.dataset.theme")
    header_contrast = """
        const context = document.createElement('canvas').getContext('2d');
        function luminance(cssColor) {
          context.fillStyle = cssColor;
          context.fillRect(0, 0, 1, 1);
          const [r, g, b] = Array.from(context.getImageData(0, 0, 1, 1).data)
            .map(channel => channel / 255)
            .map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        }
        const title = luminance(getComputedStyle(document.querySelector('#app-title')).color);
        const header = luminance(getComputedStyle(document.querySelector('.header')).backgroundColor);
        return (Math.max(title, header) + 0.05) / (Math.min(title, header) + 0.05);
    """
    next_theme = "light" if initial == "dark" else "dark"
    for expected in (next_theme, initial):
        page.click("theme-toggle")
        page.wait(lambda driver: driver.execute_script("return document.documentElement.dataset.theme") == expected)
        contrast = page.browser.execute_script(header_contrast)
        assert contrast >= 4.5, f"Header text contrast for {expected} theme: {contrast:.2f}"
    assert page.get("/auth/me").get("status") == 200


def test_maintenance_backlog_and_work_log(page):
    page.nav("nav-overview", "server-info-placeholder")
    assert page.visible("maintenance-backlog-title").text == "Maintenance backlog"
    assert not page.element("queue-health-card").is_displayed()
    response = page.get("/dashboard/maintenance-backlog")
    assert response["status"] == 200
    backlog = response["body"]
    items = backlog["items"]
    assert len(items) == min(backlog["total"], 5)
    expected = f"{len(items)} of {backlog['total']} actions shown" if items else "No maintenance actions need attention."
    page.text("maintenance-backlog-status", expected)
    rows_selector = "#maintenance-backlog-items > li"
    rows = page.browser.find_elements(By.CSS_SELECTOR, rows_selector)
    assert [row.get_attribute("data-kind") for row in rows] == [item["kind"] for item in items]
    assert [row.get_attribute("data-agent-id") for row in rows] == [item["host"]["agent_id"] for item in items]
    assert all("query-services" not in row.text for row in rows)
    assert not page.browser.execute_script(
        "return performance.getEntriesByType('resource').some(e => new URL(e.name).pathname === '/jobs')"
    )

    page.click("maintenance-worklog-open")
    assert page.element("maintenance-worklog-open").get_attribute("aria-expanded") == "true"
    page.visible("queue-health-card")
    page.text("queue-health-summary", " jobs")
    page.click("maintenance-worklog-open")
    assert page.element("maintenance-worklog-open").get_attribute("aria-expanded") == "false"
    assert not page.element("queue-health-card").is_displayed()

    item_with_job = next(((i, item) for i, item in enumerate(items) if item.get("job_id")), None)
    if item_with_job:
        i, item = item_with_job
        rows[i].find_element(By.XPATH, ".//button[.='View job']").click()
        page.visible("job-detail-modal")
        page.text("job-detail-modal-title", f"{item['job_type']} details")
        page.text("job-detail-modal-meta", item["job_id"])
        page.click("job-detail-modal-close")
    if items:
        rows[0].find_element(By.XPATH, ".//button[.='View host']").click()
        page.text("server-info-hostname", items[0]["host"]["hostname"])
        assert page.browser.execute_script("return window.scrollY") == 0


def test_maintenance_backlog_check_updates(page):
    page.nav("nav-overview", "server-info-placeholder")
    response = page.get("/hosts?online_only=true")
    assert response["status"] == 200
    host = next((host for host in response["body"] if host["ip_address"] == page.host_ip), None)
    assert host, f"Test host {page.host_ip} must be online and visible"

    # Seed the action in this browser only. The update request and job polling
    # still use the portal and the configured host's real agent.
    page.browser.execute_script(
        """
        const [host] = arguments;
        const realFetch = window.fetch;
        const checkPath = '/hosts/' + encodeURIComponent(host.agent_id) + '/packages/check-updates';
        const check = window.guardianUpdateCheck = { realFetch, queued: null, result: null };

        window.fetch = async function (input, options) {
            const url = new URL(input instanceof Request ? input.url : input, location.href);
            const result = await realFetch.call(window, input, options);
            if (url.origin !== location.origin || !result.ok) return result;
            if (url.pathname === checkPath && options?.method === 'POST') {
                check.queued = await result.clone().json();
            }
            if (check.queued?.job_id && url.pathname === '/jobs/' + encodeURIComponent(check.queued.job_id)) {
                const job = await result.clone().json();
                if (job.done) check.result = job;
            }
            if (!check.result && url.pathname === '/dashboard/maintenance-backlog') {
                return Response.json({ items: [{ kind: 'update_check_due', host, since: null }], total: 1 });
            }
            return result;
        };
        """,
        host,
    )

    agent_id = page.browser.execute_script("return CSS.escape(arguments[0]);", host["agent_id"])
    button = (By.CSS_SELECTOR, f"#maintenance-backlog-items button[data-update-agent={agent_id}]")
    try:
        page.click("overview-refresh")
        action = page.wait(ec.element_to_be_clickable(button), timeout=35, message="Check updates in the maintenance backlog")
        assert action.get_attribute("data-update-agent") == host["agent_id"]
        action.click()
        queued = page.wait(lambda driver: driver.execute_script("return window.guardianUpdateCheck.queued"),
                           message="Portal did not queue an update check")
        assert queued["job_id"]
        job = page.wait(lambda driver: driver.execute_script("return window.guardianUpdateCheck.result"),
                        timeout=205, message=f"Update check {queued['job_id']} did not finish")
        assert job["job_id"] == queued["job_id"] and job["type"] == "query-pkg-updates"
        assert job["payload"]["refresh"] is True
        assert [(run["agent_id"], run["status"]) for run in job["runs"]] == [(host["agent_id"], "success")], job["runs"]
        page.text("toast-container", "Update check completed")
        page.wait(ec.invisibility_of_element_located(button), message="Completed update check leaves the backlog")
        response = page.get("/dashboard/maintenance-backlog")
        assert response["status"] == 200
        assert not any(item["kind"] == "update_check_due" and item["host"]["agent_id"] == host["agent_id"]
                       for item in response["body"]["items"])
    finally:
        page.browser.execute_script(
            "window.fetch = window.guardianUpdateCheck.realFetch; delete window.guardianUpdateCheck;"
        )


def test_hosts_and_metadata(page):
    page.host()
    assert page.element("host-overview-status").text == "Online"
    assert find(page, "#server-info-labels").text
    page.click("host-meta-edit")
    page.visible("host-meta-dialog")
    assert page.element("host-meta-name").get_property("value")
    assert not page.element("host-meta-advanced").get_property("open")
    if page.get("/auth/me")["body"]["role"] == "admin":
        page.wait(ec.element_to_be_clickable((By.ID, "host-meta-owner-search")))
    else:
        assert not page.element("host-meta-owner").is_enabled()
    page.click("host-meta-cancel")
    assert not page.element("host-meta-dialog").is_displayed()


def check_search_activity(page, button_id, status_id):
    # Capture even a response that arrives before Selenium's next polling cycle.
    status = page.element(status_id)
    page.browser.execute_script("""
        const panel = arguments[0];
        const observer = new MutationObserver(() => {
            if (!panel.classList.contains('is-busy')) return;
            const icon = getComputedStyle(panel, '::before');
            const title = panel.querySelector('strong');
            const detail = panel.querySelector('.activity-detail');
            panel.activitySeen = Boolean(title?.innerText && detail?.innerText &&
              detail.offsetTop > title.offsetTop && parseFloat(icon.width) > 0 &&
              parseFloat(getComputedStyle(panel).borderInlineStartWidth) === 4 &&
              panel.scrollWidth <= panel.clientWidth + 1);
            observer.disconnect();
        });
        panel.activitySeen = false;
        observer.observe(panel, {attributes: true, childList: true});
    """, status)
    page.click(button_id)
    page.wait(lambda driver: driver.execute_script("return arguments[0].activitySeen", status),
              message=f"Missing two-line activity notice on {status_id}")
    page.wait(lambda driver: "is-busy" not in status.get_attribute("class"), timeout=60)
    assert not status.find_elements(By.CLASS_NAME, "activity-detail")


def search_user(page, username, live=False, query=None):
    page.nav("nav-user-management", "user-management-tab")
    page.enter("user-management-username", query if query is not None else username)
    select_if_needed(page.element("user-management-exact"), query is None)
    select_if_needed(page.element("user-management-live"), live)
    check_search_activity(page, "user-management-search", "user-management-status")
    row = f'#user-management-table-body [data-user-username="{username}"]'
    find(page, row, timeout=45)
    return row


def test_user_management_protects_root(page):
    row = search_user(page, "root", live=True)
    assert not find(page, row).is_enabled()
    assert not page.element("user-management-lock").is_enabled()
    assert not page.element("user-management-unlock").is_enabled()


def test_user_management_lock_and_unlock(page, linux_account):
    username, _, ssh = linux_account
    selector = search_user(page, username, live=True, query=username[:-4])
    assert page.get("/auth/me")["body"]["permissions"]["can_lock_users"]
    for action, expected in (("lock", "locked"), ("unlock", "unlocked")):
        checkbox = find(page, selector)
        assert checkbox.is_enabled(), page.element("user-management-selection-status").text
        checkbox.click()
        page.click(f"user-management-{action}")
        prompt = page.wait(ec.alert_is_present())
        assert username in prompt.text
        prompt.accept()
        page.text("user-management-status", f"{action.capitalize()} finished. 1 succeeded, 0 failed.", timeout=85)
        row = find(page, selector).find_element(By.XPATH, "./ancestor::tr")
        assert row.find_elements(By.TAG_NAME, "td")[5].text.lower() == expected
        status = subprocess.check_output(ssh + [f"sudo -n passwd -S {username}"], text=True).split()
        assert (status[1] in ("L", "LK")) == (action == "lock"), f"Live password status did not change for {action}"


def test_service_management_search(page):
    page.nav("nav-service-management", "service-management-tab")
    page.enter("service-management-name", "systemd-journald")
    check_search_activity(page, "service-management-search", "service-management-status")
    row = find(page, "#service-management-table-body [data-service-agent-id]", timeout=50)
    assert "systemd-journald" in row.find_element(By.XPATH, "./ancestor::tr").text


def test_firewall_management_scan(page):
    page.nav("nav-firewall-management", "firewall-management-tab")
    check_search_activity(page, "firewall-management-refresh", "firewall-management-status")
    page.wait(
        lambda driver: page.host_ip in page.element("firewall-management-table-body").text,
        timeout=50,
        message="Firewall scan did not return the test host",
    )
    Select(page.element("firewall-management-rule-type")).select_by_value("service")
    assert page.element("firewall-management-service").is_enabled()
    assert not page.element("firewall-management-port").is_enabled()


def cancel_test_schedule(page, row):
    # The policy report can resize during polling. Re-find the named test
    # row and wait for an unobstructed native click, even at the viewport edge.
    def ready(driver):
        return driver.execute_script("""
            const row = document.evaluate(arguments[0], document, null,
                XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
            const button = row?.querySelector('button[data-cancel-id]');
            if (!button || button.disabled) return null;
            button.scrollIntoView({block: 'center', inline: 'nearest', behavior: 'instant'});
            const rect = button.getBoundingClientRect();
            const top = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
            return button.contains(top) ? button : null;
        """, row[1])
    page.wait(ready, message="Cancel button is obscured").click()


def test_automation_host_picker_and_schedule(page):
    page.nav("nav-cronjobs", "cronjobs-tab")
    Select(page.element("cron-schedule-kind")).select_by_value("weekly")
    page.visible("cron-weekday")
    page.click("cron-hosts-open")
    page.visible("cron-hosts-panel")
    page.enter("cron-hosts-search", page.host_ip)
    page.wait(lambda driver: page.host_ip in page.element("cron-hosts-list").text)
    page.click("cron-hosts-select-all")
    page.text("cron-hosts-count", "1")
    page.click("cron-hosts-select-none")
    page.text("cron-hosts-count", "0")

    page.click("cron-hosts-select-all")
    Select(page.element("cron-schedule-kind")).select_by_value("once")
    Select(page.element("cron-action")).select_by_value("inventory-now")
    name = "qa-inventory-" + secrets.token_hex(6)
    page.enter("cron-name", name)
    assert page.browser.execute_script("""
        const time = new Date(Date.now() - 3600000);
        time.setMinutes(time.getMinutes() - time.getTimezoneOffset());
        const field = document.getElementById('cron-run-at');
        field.focus();
        field.value = time.toISOString().slice(0, 16);
        return field.validity.rangeUnderflow;
    """)
    page.click("cron-create")
    page.text("toast-container", "Scheduled time must be at least 1 minute in the future")
    assert not any(item["name"] == name for item in page.get("/cronjobs")["body"]["items"])

    page.browser.execute_script(
        """
        const time = new Date(Date.now() + 7 * 86400000);
        time.setMinutes(time.getMinutes() - time.getTimezoneOffset());
        const field = document.querySelector('#cron-run-at');
        field.value = time.toISOString().slice(0, 16);
        field.dispatchEvent(new Event('change', {bubbles:true}));
        """
    )
    row = (By.XPATH, f'//*[@id="cronjobs-table"]/tr[td[normalize-space()="{name}"]]')
    page.click("cron-create")
    scheduled = page.wait(ec.visibility_of_element_located(row), message="Scheduled test inventory was not listed")
    try:
        assert "scheduled" in scheduled.text and "inventory-now" in scheduled.text
        assert scheduled.find_elements(By.TAG_NAME, "td")[5].text == "1"
    finally:
        cancel_test_schedule(page, row)
    page.text("toast-container", "Cronjob canceled")
    page.wait(ec.invisibility_of_element_located(row), message="Canceled test schedule is still listed")


def test_automation_can_schedule_a_cve_with_maintenance_reboot_notice(open_role_portal):
    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.wait(lambda driver: page.element("cron-cve-option").is_enabled())
        Select(page.element("cron-action")).select_by_value("cve-auto-patch")
        Select(page.element("cron-schedule-kind")).select_by_value("once")
        page.visible("cron-cve")
        page.text("cron-cve-help", "Required host reboots run during the maintenance window.")
        page.click("cron-create")
        page.text("toast-container", "Enter a valid CVE ID")
        page.enter("cron-cve", "cve-2026-66046")
        name = "qa-cve-watch-" + secrets.token_hex(6)
        page.enter("cron-name", name)
        page.click("cron-hosts-open")
        page.enter("cron-hosts-search", page.host_ip)
        page.wait(lambda driver: page.host_ip in page.element("cron-hosts-list").text)
        page.click("cron-hosts-select-all")
        page.text("cron-hosts-count", "1")
        page.browser.execute_script(
            """
            const time = new Date(Date.now() + 7 * 86400000);
            time.setMinutes(time.getMinutes() - time.getTimezoneOffset());
            const field = document.querySelector('#cron-run-at');
            field.value = time.toISOString().slice(0, 16);
            field.dispatchEvent(new Event('change', {bubbles:true}));
            """
        )
        row = (By.XPATH, f'//*[@id="cronjobs-table"]/tr[td[normalize-space()="{name}"]]')
        page.click("cron-create")
        scheduled = page.wait(ec.visibility_of_element_located(row))
        try:
            assert "CVE-2026-66046" in scheduled.text
            assert "scheduled" in scheduled.text
            assert scheduled.find_elements(By.TAG_NAME, "td")[5].text == "1"
        finally:
            cancel_test_schedule(page, row)
        page.wait(ec.invisibility_of_element_located(row))


def test_security_key_list_and_scope_selector(page):
    page.nav("nav-sshkeys", "sshkeys-tab")
    page.click("sshkey-refresh")
    page.wait(lambda driver: "Loading" not in page.element("sshkeys-table").text)
    page.click("sshkey-hosts-open")
    page.visible("sshkey-hosts-panel")
    page.enter("sshkey-hosts-search", page.host_ip)
    page.wait(lambda driver: page.host_ip in page.element("sshkey-hosts-list").text)
    page.click("sshkey-hosts-select-all")
    page.text("sshkey-hosts-count", "1")
    page.click("sshkey-hosts-select-none")
    page.text("sshkey-hosts-count", "0")


def test_security_key_lifecycle(page, tmp_path):
    page.nav("nav-sshkeys", "sshkeys-tab")
    name = "qa-key-" + secrets.token_hex(6)
    key_path = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key_path)], check=True)
    public_key = key_path.with_suffix(".pub").read_text().strip()
    key_path.unlink()
    page.enter("sshkey-name", name)
    page.enter("sshkey-pub", public_key)
    page.click("sshkey-add")
    row = (By.XPATH, f'//*[@id="sshkeys-table"]/tr[td[normalize-space()="{name}"]]')
    key = page.wait(ec.visibility_of_element_located(row), message="Uploaded test key was not listed")
    try:
        assert "SHA256:" in key.text
    finally:
        key.find_element(By.CSS_SELECTOR, "button[data-revoke-id]").click()
        page.wait(ec.invisibility_of_element_located(row), message="Deleted test key is still listed")


def test_personal_settings(page):
    page.click("settings-btn")
    settings = page.element("settings-btn")
    dropdown = page.visible("settings-dropdown")
    settings.send_keys(Keys.TAB)
    assert dropdown.is_displayed()
    page.browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    assert not dropdown.is_displayed() and page.browser.switch_to.active_element == settings
    page.click("settings-btn")
    page.click("nav-reports")
    assert not dropdown.is_displayed() and settings.get_attribute("aria-expanded") == "false"
    page.click("settings-btn")
    page.click("personal-settings-menu-item")
    find(page, "#console-settings .console-key-slot")
    find(page, '#console-settings button[type="submit"]').click()
    assert not page.element("console-settings").is_displayed()


def test_admin_permissions_or_view(page):
    identity = page.get("/auth/me")["body"]
    page.click("settings-btn")
    if identity["role"] == "admin":
        page.click("admin-menu-item")
        page.visible("admin-tab")
        page.click("admin-users-refresh")
        page.wait(lambda driver: identity["username"] in page.element("admin-users-table").text)
    else:
        assert page.get("/auth/admin/users").get("status") == 403


def test_cve_history_and_exports(open_role_portal, portal_fixtures):
    prefix, _, _ = portal_fixtures
    with open_role_portal("admin") as page:
        check_cve_history_exports(page, prefix)


def check_cve_history_exports(page, prefix):
    page.nav("nav-reports", "reports-tab")
    page.text("reports-tab", "Installed fixes linked to a CVE")
    cve = os.environ.get("GUARDIAN_UI_CVE", "CVE-2026-66046")
    page.enter("reports-cve-history-query", cve)
    if "GUARDIAN_UI_CVE" not in os.environ:
        page.enter("reports-cve-history-host", f"{prefix}-ubuntu")
    find(page, "#reports-cve-history-form button[type=submit]").click()
    page.text("reports-cve-history-body", cve, timeout=35)
    page.visible("reports-cve-history-exports")
    for extension, content_type in (("html", "text/html"), ("pdf", "application/pdf")):
        link = page.element(f"reports-cve-history-{extension}").get_property("href")
        result = page.browser.execute_async_script(
            """
            const [href, done] = arguments;
            fetch(href).then(async response => done({status:response.status,
              type:response.headers.get('content-type'), start:(await response.text()).slice(0, 5)}))
              .catch(error => done({error:String(error)}));
            """,
            link,
        )
        assert result.get("status") == 200 and result.get("type", "").startswith(content_type), result
        if extension == "pdf":
            assert result["start"] == "%PDF-"
    page.click("reports-cve-history-select-page")
    page.visible("reports-cve-history-selected-actions")


def open_host_view(page, action, panel):
    page.host()
    page.nav(f"host-action-{action}", panel)


def test_host_accounts(page):
    open_host_view(page, "users", "users-tab")
    root = find(page, '#users-list .user-card[data-username="root"]', timeout=35)
    assert not root.find_element(By.CSS_SELECTOR, "[data-user-action]").is_enabled()


def test_host_services_filter(page):
    open_host_view(page, "services", "services-tab")
    find(page, "#services-list .service-card", timeout=35)
    page.enter("services-search", "systemd-journald")
    find(page, '#services-list .service-card[data-service-name="systemd-journald"]')
    page.click("services-search-clear")
    assert page.element("services-search").get_property("value") == ""


def test_host_firewall(page):
    open_host_view(page, "firewall", "firewall-tab")
    page.text("firewall-list", "Backend:", timeout=35)
    Select(page.element("host-firewall-rule-type")).select_by_value("service")
    assert page.element("host-firewall-service").is_enabled()


def test_host_packages_keyboard(page):
    open_host_view(page, "packages", "packages-tab")
    find(page, "#packages-list .package-card", timeout=35)
    page.enter("packages-search", "lib")
    page.wait(lambda driver: len(driver.find_elements(By.CSS_SELECTOR, "#packages-list .package-card")) > 1)
    search = page.element("packages-search")
    search.send_keys(Keys.ARROW_DOWN)
    active = page.browser.switch_to.active_element
    name = active.get_dom_attribute("data-pkg")
    assert name
    active.send_keys(Keys.ARROW_DOWN)
    next_package = page.browser.switch_to.active_element
    next_name = next_package.get_dom_attribute("data-pkg")
    assert next_name and next_name != name
    next_package.send_keys(Keys.ENTER)
    assert find(page, "#package-info h3", timeout=30).text == next_name
    page.browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    assert not page.element("package-info").is_displayed()
    assert search.get_property("value") == "lib"


def test_host_autoremove_previews_and_cancels_without_applying(page):
    open_host_view(page, "packages", "packages-tab")
    identity = page.get("/auth/me")["body"]
    if identity["role"] not in ("admin", "operator"):
        assert not page.element("packages-autoremove").is_displayed()
        return
    page.click("packages-autoremove")
    page.visible("packages-autoremove-dialog")
    assert page.element("packages-autoremove-host").text
    outcome = page.wait(lambda _: (
        page.element("packages-autoremove-status").text
        if "Checking" not in page.element("packages-autoremove-status").text else ""
    ), timeout=100)
    if "would remove" in outcome:
        assert page.visible("packages-autoremove-plan").text
        assert page.visible("packages-autoremove-confirm").text.startswith("Yes, remove ")
        assert page.element("packages-autoremove-cancel").text == "No, cancel"
    else:
        assert outcome == "No unused dependencies to remove."
    page.click("packages-autoremove-cancel")
    page.wait(ec.invisibility_of_element_located((By.ID, "packages-autoremove-dialog")))
    requests = page.browser.execute_script(
        "return performance.getEntriesByType('resource').map(entry => new URL(entry.name).pathname)"
    )
    assert any(path.endswith("/packages/autoremove/preview") for path in requests)
    assert not any(path.endswith("/packages/autoremove/apply") for path in requests)


def test_host_console(page):
    open_host_view(page, "terminal", "terminal-tab")
    terminal = find(page, "#terminal .xterm-rows", timeout=25)
    page.wait(lambda driver: "login:" in terminal.text.lower(), timeout=35, message="Console login prompt missing")


def test_host_console_sign_in(console_page, console_credentials):
    page = console_page
    username, password = console_credentials
    open_host_view(page, "terminal", "terminal-tab")
    terminal = find(page, "#terminal .xterm-rows", timeout=25)
    def wait_for_login():
        page.wait(
            lambda driver: terminal.text.rstrip().lower().endswith("login:"),
            timeout=35,
            message="Console login prompt missing",
        )

    wait_for_login()
    find(page, "#terminal .xterm-screen").click()

    def type_in_console(value):
        page.browser.execute_cdp_cmd("Input.insertText", {"text": value})
        ActionChains(page.browser).send_keys(Keys.ENTER).perform()
    try:
        for _ in range(2):
            type_in_console(username)
            page.wait(
                lambda driver: terminal.text.rstrip().lower().endswith(("password:", "parool:")),
                message="Console password prompt missing",
            )
            entry = next((line for line in reversed(terminal.text.splitlines()) if "login:" in line.lower()), "")
            assert entry.endswith(username), f"Linux username was not echoed correctly: {entry!r}"
            type_in_console(password)
            page.wait(lambda driver: terminal.text.rstrip().endswith(("$", "#")), message="Linux shell prompt missing")
            type_in_console("whoami")
            page.wait(lambda driver: username in terminal.text.splitlines(), message="Console command output missing")
            type_in_console("exit")
            wait_for_login()
    finally:
        page.load()
