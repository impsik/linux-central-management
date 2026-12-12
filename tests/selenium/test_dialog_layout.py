import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec


DIALOGS = (
    'hosts-target-dialog', 'hosts-owner-dialog', 'host-meta-dialog',
    'packages-autoremove-dialog', 'ansible-modal', 'user-modal', 'service-modal',
    'sshkey-approval-modal', 'mfa-setup', 'mfa-verify', 'audit-detail-modal',
    'approval-detail-modal', 'failed-run-detail-modal', 'job-detail-modal',
    'firewall-remove-dialog', 'firewall-edit-dialog', 'console-settings', 'console-ssh-login',
)


def browser_response(page, path, body):
    # Render deterministic example data in this tab without creating jobs, keys or rules.
    page.browser.execute_script("""
        const [path, body] = arguments;
        const fetch = window.fetch;
        window.fetch = (input, options) => {
            const url = new URL(input instanceof Request ? input.url : input, location.href);
            return url.origin === location.origin && url.pathname === path
                ? Promise.resolve(Response.json(body)) : fetch(input, options);
        };
    """, path, body)


def open_dialog(page, case):
    if case == 'host-meta-dialog':
        page.host()
        page.click('host-meta-edit')
        page.element('host-meta-advanced').find_element(By.TAG_NAME, 'summary').click()
        page.click('host-meta-env-add')
    elif case in ('firewall-remove-dialog', 'firewall-edit-dialog'):
        browser_response(page, '/reports/firewall-rules', {'items': [{
            'agent_id': 'layout-firewall', 'hostname': 'firewall-layout-example',
            'ip_address': '192.0.2.24', 'backend': 'ufw', 'status': 'active',
            'rules': [{'raw': '[ 1] 22/tcp ALLOW IN 2001:db8:1010:2020:3030:4040:5050:6060', 'id': '1',
                       'edit': {'key': 'a' * 64, 'action': 'allow', 'port': 22, 'protocol': 'tcp',
                                'service': '', 'source': '2001:db8:1010:2020:3030:4040:5050:6060'}}],
        }]})
        page.nav('nav-firewall-management', 'firewall-management-tab')
        page.click('firewall-management-refresh')
        if case == 'firewall-edit-dialog':
            selector = (By.CSS_SELECTOR, 'button[data-edit-host="layout-firewall"]')
            page.wait(ec.element_to_be_clickable(selector)).click()
            dialog = page.visible(case)
            source = dialog.find_element(By.NAME, 'source')
            assert source.get_property('value') == '2001:db8:1010:2020:3030:4040:5050:6060'
            source.clear()
            source.send_keys('2001:db8::1')
            save = dialog.find_element(By.CSS_SELECTOR, 'button[type=submit]')
            assert not save.is_enabled()
            dialog.find_element(By.NAME, 'confirmChange').click()
            assert save.is_enabled()
            return dialog
        row = (By.CSS_SELECTOR, '[data-firewall-agent-id="layout-firewall"]')
        page.wait(ec.element_to_be_clickable(row)).click()
        page.click('firewall-management-delete')
        page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, '[data-remove-rule]')))
    elif case in ('console-settings', 'console-ssh-login'):
        browser_response(page, '/sshkeys/console', {'limit': 2, 'keys': {'1': {
            'fingerprint': 'SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEF',
        }}})
        page.browser.execute_script("""
            if (arguments[0] === 'console-settings') return window.fleetConsoleSettings.openSettings();
            window.fleetConsoleSettings.openLogin(() => {});
        """, case)
        page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, f'#{case} .console-key-slot')))
    elif case in ('mfa-setup', 'mfa-verify'):
        page.browser.execute_script('openMfaModal(arguments[0]);', case.removeprefix('mfa-'))
        return page.visible('mfa-modal')
    elif case == 'sshkey-approval-modal':
        page.browser.execute_script("""
            openSshKeyDeployApprovalModal({job_id: 'layout-example', agent_ids: ['layout-host'], user_name: 'qa'});
        """)
    else:
        if case.startswith('hosts-'):
            page.nav('nav-hosts', 'hosts-table-tab')
        # Layout-only cases use the actual template without requiring a mutable target or a live job.
        page.browser.execute_script("""
            const dialog = arguments[0];
            if (dialog instanceof HTMLDialogElement) {
                if (dialog.id === 'packages-autoremove-dialog') {
                    document.getElementById('packages-autoremove-confirm').hidden = false;
                }
                dialog.showModal();
            } else {
                dialog.hidden = false;
                dialog.classList.add('open');
                dialog.setAttribute('aria-hidden', 'false');
            }
        """, page.element(case))
    return page.visible(case)


@pytest.mark.parametrize('case', DIALOGS)
def test_dialog_controls_fit(page, case):
    dialog = open_dialog(page, case)
    if dialog.tag_name != 'dialog':
        dialog = dialog.find_element(By.CSS_SELECTOR, '[role="dialog"]')

    issues = {}
    try:
        for width in (320, 1280):
            # Use CSS viewport dimensions even when Brave imposes an outer window minimum.
            page.browser.execute_cdp_cmd('Emulation.setDeviceMetricsOverride', {
                'width': width, 'height': 800, 'deviceScaleFactor': 1, 'mobile': False,
            })
            layout = page.browser.execute_script("""
                const panel = arguments[0];
                const controls = Array.from(panel.querySelectorAll('button, input[type="checkbox"], a.btn'))
                    .filter(control => control.checkVisibility({visibilityProperty: true}));
                const bounds = panel.getBoundingClientRect();
                const horizontal = controls.map(control => control.getBoundingClientRect());
                const clipped = [];
                for (const [index, control] of controls.entries()) {
                    // Measure horizontal placement before scrolling. Vertical scrolling is valid for long dialogs.
                    const start = horizontal[index];
                    const leftInset = Math.round(start.left - bounds.left);
                    const rightInset = Math.round(bounds.right - start.right);
                    control.scrollIntoView({block: 'nearest', inline: 'nearest', behavior: 'instant'});
                    const rect = control.getBoundingClientRect();
                    const visiblePanel = panel.getBoundingClientRect();
                    if (leftInset < 4 || rightInset < 4 || rect.top < Math.max(0, visiblePanel.top) - 1
                        || rect.bottom > Math.min(innerHeight, visiblePanel.bottom) + 1) {
                        clipped.push({control: control.id || control.textContent.trim() || control.type,
                            leftInset, rightInset, top: Math.round(rect.top), bottom: Math.round(rect.bottom)});
                    }
                }
                return {viewport: innerWidth, visibleControls: controls.length, clipped,
                    panelInside: bounds.left >= -1 && bounds.right <= innerWidth + 1};
            """, dialog)
            if layout['viewport'] != width or not layout['visibleControls'] or not layout['panelInside'] or layout['clipped']:
                issues[width] = layout
    finally:
        page.browser.execute_cdp_cmd('Emulation.clearDeviceMetricsOverride', {})
    assert not issues, issues
