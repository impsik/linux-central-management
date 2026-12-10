import json

from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec


def test_cve_policy_is_admin_only_and_exports_report(open_role_portal):
    with open_role_portal("admin") as page:
        page.click("nav-cronjobs")
        page.visible("cve-policy-card")
        page.wait(ec.element_to_be_clickable((By.ID, "cve-policy-mode")))
        config = page.get("/cve-patch-policy")
        assert config["status"] == 200
        assert page.element("cve-policy-mode").get_attribute("value") == config["body"]["config"]["mode"]
        assert page.element("cve-policy-zone").get_attribute("value") == config["body"]["config"]["timezone"]
        report = page.get("/cve-patch-policy/report")
        assert report["status"] == 200
        assert report["body"]["policy"] == config["body"]["config"]
        page.browser.find_element(By.LINK_TEXT, "Download JSON report").click()
        downloaded = page.downloads / "cve-patch-report.json"
        page.wait(lambda driver: downloaded.is_file(), message="The CVE policy report was not downloaded")
        assert json.loads(downloaded.read_text())["policy"] == config["body"]["config"]

    with open_role_portal("operator") as page:
        assert page.get("/cve-patch-policy")["status"] == 403
        assert page.get("/cve-patch-policy/report")["status"] == 403
        assert not page.element("cve-policy-card").is_displayed()
