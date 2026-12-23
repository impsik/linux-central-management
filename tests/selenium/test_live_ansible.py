import os
from pathlib import Path
import re

from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select


def test_ansible_persistent_connections(page, access_host_ips, ansible_check_playbook):
    page.nav("nav-hosts", "hosts-table-tab")
    targets = set()
    for ip in access_host_ips:
        def select_host(_):
            try:
                row = page.host_cell(ip).find_element(By.XPATH, "ancestor::tr")
                checkbox = row.find_element(By.CSS_SELECTOR, ".hosts-row-select")
                agent_id = checkbox.get_dom_attribute("data-agent-id")
                if not checkbox.is_selected():
                    checkbox.click()
                return agent_id
            except StaleElementReferenceException:
                return False

        targets.add(page.wait(select_host, message=f"Select {ip}"))
    assert len(targets) == len(access_host_ips)
    page.text("hosts-selection-status", f"{len(access_host_ips)} selected")

    page.click("hosts-tab-ansible")
    page.wait(
        lambda _: any(option.get_property("value") == ansible_check_playbook for option in
                      Select(page.visible("ansible-playbook")).options),
        message=ansible_check_playbook,
    )
    Select(page.element("ansible-playbook")).select_by_value(ansible_check_playbook)
    page.click("ansible-open")
    page.text("ansible-modal-meta", f"Targets: {len(targets)}")
    page.click("ansible-modal-run")
    page.visible("hosts-target-dialog")
    entries = page.element("hosts-target-list").find_elements(By.TAG_NAME, "li")
    assert {entry.get_dom_attribute("data-agent-id") for entry in entries} == targets
    page.click("hosts-target-confirm")

    def completed(_):
        status = page.element("ansible-modal-status").text
        return status if status.startswith(("Completed successfully", "Run failed")) else False

    status = page.wait(completed, timeout=160, message="Ansible playbook completion")
    output = page.element("ansible-modal-output").text
    if report := os.environ.get("GUARDIAN_UI_ARTIFACTS"):
        (Path(report) / "ansible-access.txt").write_text(output + "\n", encoding="utf-8")
    assert status == "Completed successfully.", status
    assert page.visible("ansible-modal-log").find_element(By.TAG_NAME, "a").get_attribute("href")
    assert "PLAY RECAP" in output
    recap = output.split("PLAY RECAP", 1)[1]
    for ip in access_host_ips:
        row = re.search(rf"^\s*{re.escape(ip)}\s*:\s+(.*)$", recap, re.MULTILINE)
        assert row, f"No Ansible recap for {ip}"
        counts = dict(re.findall(r"([a-z_]+)=(\d+)", row[1]))
        assert int(counts["ok"]) >= 3, (ip, counts)
        for field in ("changed", "unreachable", "failed", "skipped"):
            assert counts[field] == "0", (ip, counts)
    page.click("ansible-modal-close")
