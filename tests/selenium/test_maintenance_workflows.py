from datetime import datetime
import shutil
import subprocess
from zoneinfo import ZoneInfo

import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import Select


def visible(page, selector):
    return page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, selector)), message=selector)


def test_package_history_search_and_export_across_distributions(open_role_portal, portal_fixtures, tmp_path):
    prefix, _, fixture = portal_fixtures
    fixture("package-history")
    with open_role_portal("operator") as page:
        page.nav("nav-reports", "reports-tab")
        cve_tab = page.visible("reports-history-cve-tab")
        assert cve_tab.get_attribute("aria-selected") == "true"
        cve_tab.send_keys(Keys.ARROW_RIGHT)
        page.visible("reports-history-pkg")
        assert not page.element("reports-history-cve").is_displayed()
        assert page.element("reports-history-pkg-tab").get_attribute("aria-selected") == "true"

        form = "#reports-pkg-history-form"
        visible(page, f'{form} [name="package"]').send_keys(prefix + "-nginx")
        action = Select(visible(page, f'{form} [name="action"]'))
        action.select_by_value("upgrade")
        visible(page, f'{form} button[type="submit"]').click()
        page.text("reports-pkg-history-status", "of 2 records · 2 hosts")
        rows = page.element("reports-pkg-history-body").text
        assert all(name in rows for name in (prefix + "-ubuntu", prefix + "-rhel", "ubuntu-maintainer", "rhel-maintainer", "Transaction 21"))
        assert prefix + "-private" not in rows
        assert rows.count("Upgraded") == 2
        summaries = page.browser.find_elements(By.CSS_SELECTOR, "#reports-pkg-history-body summary")
        assert [item.text for item in summaries] == ["+ 1 dependency", "+ 1 dependency"]
        summaries[0].click()
        assert prefix + "-nginx-common" in page.element("reports-pkg-history-body").text

        html = page.visible("reports-pkg-history-html").get_property("href")
        page.click("reports-pkg-history-html")
        page.wait(ec.number_of_windows_to_be(2))
        source, report = page.browser.window_handles
        page.browser.switch_to.window(report)
        assert page.browser.current_url == html
        assert prefix + "-ubuntu" in visible(page, "main").text
        assert prefix + "-rhel" in visible(page, "main").text
        assert prefix + "-private" not in visible(page, "main").text
        assert len(page.browser.find_elements(By.CSS_SELECTOR, "main details summary")) == 2
        visible(page, "main summary").click()
        assert prefix + "-nginx-common" in visible(page, "main").text
        page.browser.close()
        page.browser.switch_to.window(source)

        page.browser.execute_cdp_cmd("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": str(page.downloads)})
        page.click("reports-pkg-history-pdf")
        pdf = page.downloads / "package-history.pdf"
        page.wait(lambda _: pdf.is_file(), message="Brave downloaded package-history.pdf")
        text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True)
        assert prefix + "-ubuntu" in text and prefix + "-rhel" in text
        assert prefix + "-private" not in text
        assert "Hosts with matching events 2" in text and text.count("Upgraded") >= 2
        assert "ubuntu-maintainer" in text and "rhel-maintainer" in text and text.count("+ 1 dependency") == 2
        render = tmp_path / "package-history-preview"
        subprocess.run(["pdftoppm", "-singlefile", "-png", "-r", "110", str(pdf), str(render)], check=True)
        assert render.with_suffix(".png").stat().st_size > 1000

        distribution = visible(page, f'{form} [name="distribution"]')
        distribution.send_keys("Red Hat")
        action.select_by_value("remove")
        visible(page, f'{form} button[type="submit"]').click()
        page.text("reports-pkg-history-status", "of 1 records · 1 host")
        page.text("reports-pkg-history-body", "Removed")
        assert prefix + "-ubuntu" not in page.element("reports-pkg-history-body").text
        page.click("reports-history-cve-tab")
        page.visible("reports-history-cve")
        page.click("reports-history-pkg-tab")
        page.text("reports-pkg-history-body", "Removed")
        assert visible(page, f'{form} [name="distribution"]').get_property("value") == "Red Hat"


@pytest.mark.parametrize("role", ["admin", "operator", "readonly"])
def test_maintenance_role_scope(open_role_portal, portal_fixtures, role):
    prefix, _, _ = portal_fixtures
    job = prefix + "-job"
    allowed = prefix + "-ubuntu"
    private = prefix + "-private"
    with open_role_portal(role, path=f"/?job={job}") as page:
        page.text("job-detail-modal-title", "pkg-upgrade details")
        allowed_row = visible(page, f'#job-detail-runs tr[data-agent-id="{allowed}"]')
        assert "Temporary test repository unavailable" in allowed_row.text
        assert bool(allowed_row.find_elements(By.TAG_NAME, "button")) == (role != "readonly")
        assert (private in page.element("job-detail-runs").text) == (role == "admin")

        result = page.get(f"/jobs/{job}")["body"]
        assert (private in result["selector"]["agent_ids"]) == (role == "admin")
        assert (private in result["payload"]["packages_by_agent"]) == (role == "admin")
        listed = page.get(f"/jobs?agent_id={allowed}")["body"]["items"]
        work_log = next(item for item in listed if item["job_id"] == job)
        assert work_log["runs"]["total"] == (2 if role == "admin" else 1)
        assert (private in work_log["selector"]["agent_ids"]) == (role == "admin")
        assert page.get(f"/jobs?agent_id={private}")["body"]["total"] == (1 if role == "admin" else 0)
        assert page.get("/auth/admin/users")["status"] == (200 if role == "admin" else 403)
        assert page.get(f"/hosts/{private}/drift")["status"] == (200 if role == "admin" else 404)
        if role == "readonly":
            assert page.request(f"/jobs/{job}/requeue?agent_id={allowed}", "POST")["status"] == 403
        if role == "operator":
            assert page.request(f"/jobs/{job}/requeue?agent_id={private}", "POST")["status"] == 404

        page.click("job-detail-modal-close")
        page.nav("nav-hosts", "hosts-table-tab")
        # A randomly named VM can sort ahead of the ninth role fixture.
        # Check the whole inventory so a page boundary cannot mimic access control.
        Select(page.visible("hosts-page-size")).select_by_value("all")
        page.text("hosts-table-body", allowed)
        assert (private in page.element("hosts-table-body").text) == (role == "admin")


def test_maintenance_job_retry_and_link(open_role_portal, portal_fixtures):
    prefix, _, fixture = portal_fixtures
    agent_id = prefix + "-ubuntu"
    with open_role_portal("operator") as page:
        page.nav("nav-overview", "server-info-placeholder")
        page.text("maintenance-backlog-status", "5 of ")
        backlog = page.browser.find_elements(By.CSS_SELECTOR, "#maintenance-backlog-items li")
        assert len(backlog) == 5
        row = visible(page, f'#maintenance-backlog-items li[data-agent-id="{agent_id}"][data-kind="failed_job"]')
        row.find_element(By.XPATH, ".//button[.='View job']").click()
        result = f'#job-detail-runs tr[data-agent-id="{agent_id}"]'
        assert "Temporary test repository unavailable" in visible(page, result).text
        page.click("job-detail-link")
        page.wait(ec.number_of_windows_to_be(2))
        source, linked = page.browser.window_handles
        page.browser.switch_to.window(linked)
        assert "Temporary test repository unavailable" in visible(page, result).text
        page.browser.close()
        page.browser.switch_to.window(source)

        visible(page, result + " button").click()
        page.wait(ec.alert_is_present()).accept()
        visible(page, result + ' [data-status="queued"]')
        fixture("finish")
        visible(page, result + ' [data-status="success"]')
        page.browser.refresh()
        visible(page, result + ' [data-status="success"]')
        page.click("job-detail-modal-close")
        assert "?job=" not in page.browser.current_url
        assert not page.browser.find_elements(By.CSS_SELECTOR, f'#maintenance-backlog-items li[data-agent-id="{agent_id}"][data-kind="failed_job"]')


@pytest.mark.parametrize("distro", ["ubuntu", "rhel"])
def test_maintenance_restart_states(open_role_portal, portal_fixtures, distro):
    prefix, _, fixture = portal_fixtures
    agent_id = prefix + "-" + distro
    with open_role_portal("operator") as page:
        page.nav("nav-hosts", "hosts-table-tab")
        page.wait(ec.element_to_be_clickable(
            (By.XPATH, f'//*[@id="hosts-table-body"]//td[b[normalize-space()="{agent_id}"]]')
        )).click()
        page.text("host-overview-reboot", "Unknown")
        fixture("reboot", suffix=distro, required=True)
        visible(page, '#host-overview-reboot[data-state="required"]')
        assert page.element("host-overview-reboot-checked").get_attribute("datetime")
        fixture("reboot", suffix=distro, required=None)
        visible(page, '#host-overview-reboot[data-state="unknown"]')
        page.nav("nav-overview", "server-info-placeholder")
        selector = f'#maintenance-backlog-items li[data-agent-id="{agent_id}"][data-kind="reboot_required"]'
        page.wait(ec.text_to_be_present_in_element((By.CSS_SELECTOR, selector), "Latest check inconclusive"))
        visible(page, selector).find_element(By.XPATH, ".//button[.='View host']").click()
        fixture("reboot", suffix=distro, required=False)
        visible(page, '#host-overview-reboot[data-state="not_required"]')
        page.nav("nav-overview", "server-info-placeholder")
        page.wait(ec.invisibility_of_element_located((By.CSS_SELECTOR, selector)), message="Resolved restart action")


@pytest.mark.parametrize("distro,release,source", [("ubuntu", "24.04", "apt"), ("rhel", "9.9", "dnf")])
def test_selected_cve_download(open_role_portal, portal_fixtures, tmp_path, distro, release, source):
    prefix, _, _ = portal_fixtures
    assert shutil.which("pdftotext") and shutil.which("pdftoppm"), "Poppler is required for the PDF content test"
    host = prefix + "-" + distro
    excluded = prefix + "-" + ("rhel" if distro == "ubuntu" else "ubuntu")
    with open_role_portal("operator") as page:
        page.nav("nav-reports", "reports-tab")
        page.enter("reports-cve-history-query", "CVE-2026-66046")
        page.enter("reports-cve-history-host", host)
        page.enter("reports-cve-history-distribution", f"{distro} {release}")
        visible(page, '#reports-cve-history-form button[type="submit"]').click()
        page.text("reports-cve-history-status", "of 2 records")
        rows = page.browser.find_elements(By.CSS_SELECTOR, "#reports-cve-history-body tr")
        assert len(rows) == 2 and all(host in row.text for row in rows)
        expected_package = f"qa-{distro}-pkg-1"
        selected_row = next(row for row in rows if expected_package in row.text)
        assert "Installed" in selected_row.text
        assert f"{distro}-maintainer" in selected_row.text
        stamp = selected_row.find_element(By.TAG_NAME, "time").get_attribute("datetime")
        zone = ZoneInfo(page.browser.execute_script("return Intl.DateTimeFormat().resolvedOptions().timeZone"))
        date = datetime.fromisoformat(stamp).astimezone(zone).strftime("%d.%m.%Y %H:%M:%S")
        selected_row.find_element(By.CSS_SELECTOR, "input[data-history-record]").click()
        page.text("reports-cve-history-selection", "1 selected")
        page.browser.execute_cdp_cmd("Browser.setDownloadBehavior", {
            "behavior": "allow", "downloadPath": str(page.downloads),
        })
        visible(page, 'button[data-history-export="pdf"]').click()
        pdf = page.downloads / "CVE-2026-66046-patch-report.pdf"
        page.wait(lambda _: pdf.is_file(), message="Brave did not save the selected PDF")
        text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True)
        record = next(line for line in text.splitlines() if expected_package in line)
        for value in (date, host, f"{distro} {release}", source, f"{distro}-maintainer"):
            assert value in record
        assert "Installed" in text and "CVE-2026-66046 patch history" in text
        assert excluded not in text and f"qa-{distro}-pkg-2" not in text
        subprocess.run(["pdftoppm", "-f", "1", "-l", "1", "-scale-to", "1200", "-png", str(pdf), str(tmp_path / "selected")], check=True)
