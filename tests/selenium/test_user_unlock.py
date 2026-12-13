"""Regression for a local login with no password hash (RHEL !! or Ubuntu !)."""
import re
import subprocess

from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec


def test_unlock_keeps_password_disabled(page, linux_account):
    username, _, ssh = linux_account
    assert re.fullmatch(r"gqa_[0-9a-f]{14}", username)
    subprocess.run(ssh + [f"sudo -n usermod --shell /bin/sh --password '!!' --expiredate 2099-12-31 {username}"], check=True)

    def state():
        # Return only the expiry and whether the password marker was preserved.
        command = (f"getent passwd {username} | cut -d: -f7; "
                   f"sudo -n getent shadow {username} | awk -F: '{{print ($2 == \"!!\"), $8}}'")
        return subprocess.check_output(ssh + [command], text=True).split()

    def button(action):
        selector = f'#users-list [data-username="{username}"][data-user-action="{action}"]'
        return page.wait(ec.element_to_be_clickable((By.CSS_SELECTOR, selector)), timeout=45)

    before = state()
    assert before[:2] == ["/bin/sh", "1"]
    page.host()
    page.nav("host-action-users", "users-tab")
    button("lock").click()
    unlock = button("unlock")
    assert state() == ["/usr/sbin/nologin", "1", "1"]
    unlock.click()
    button("lock")
    assert state() == before
