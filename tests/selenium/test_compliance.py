"""Live, read-only view tests. Leave the fleet's schedule and exceptions intact."""
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select


def test_compliance_host_filters_and_access(open_role_portal):
    with open_role_portal("admin") as page:
        page.nav("nav-compliance", "compliance-tab")
        page.visible("bc-scan")
        page.enter("bc-search", page.host_ip)
        page.text("bc-count", "1 of ")
        page.element("bc-hosts").find_element(By.TAG_NAME, "summary").click()
        checks = lambda: page.element("bc-hosts").find_elements(By.CLASS_NAME, "bc-check")
        assert len(checks()) == 6
        Select(page.element("bc-control")).select_by_value("firewall")
        page.wait(lambda _: len(checks()) == 1, message="Filter to the firewall check")
        page.text("bc-hosts", "UFW or firewalld active")
        assert len(checks()) == 1
        page.enter("bc-search", "no-host-matches-this.invalid")
        page.text("bc-hosts", "No hosts match")
        assert page.visible("bc-settings") and page.visible("bc-export")

    with open_role_portal("readonly") as page:
        page.nav("nav-compliance", "compliance-tab")
        page.text("bc-cards", "Checks passed")
        for key in ("bc-scan", "bc-settings", "bc-export"):
            assert not page.element(key).is_displayed()
        assert page.request("/baseline/scan", "POST")["status"] == 403
        assert page.get("/baseline/evidence?start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z")["status"] == 403
