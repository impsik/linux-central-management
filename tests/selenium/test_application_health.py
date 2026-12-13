"""Read-only live probes. No package changes or rollback requests."""
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec


def test_recovery_dashboard_and_host_checks(open_role_portal):
    with open_role_portal("admin") as page:
        page.text("recovery-card", "Portal backup")
        page.text("recovery-card", "Restore tested")
        agent_id = next(h["agent_id"] for h in page.get("/hosts")["body"] if h["ip_address"] == page.host_ip)
        page.nav("nav-hosts", "hosts-table-tab")
        page.enter("host-search", agent_id)
        page.text("hosts-visible-counter", "1-1 of 1 matching")
        page.wait(ec.element_to_be_clickable((By.CSS_SELECTOR, "#hosts-table-body .host-col-name"))).click()
        page.text("host-overview-ip", page.host_ip)
        page.click("host-action-health")
        page.visible("health-tab")
        page.text("health-tab", "Snapshot protection")
        page.wait(ec.element_to_be_clickable((By.ID, "run-application-health"))).click()
        page.wait(lambda driver: (
            "Passed" in page.element("health-tab").text or
            "No checks configured" in page.element("health-tab").text or
            "Failed" in page.element("health-tab").text
        ), timeout=120)
        text = page.element("health-tab").text
        assert "Failed" not in text, text
        assert agent_id in text
        assert page.element("run-application-health").is_enabled()
