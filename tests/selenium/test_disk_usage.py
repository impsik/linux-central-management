from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions as ec


def test_disk_usage_checkbox_stays_inside_toolbar(page):
    page.host()
    page.click("disk-card")
    page.visible("disk-modal")
    page.wait(ec.visibility_of_element_located((By.CSS_SELECTOR, "#disk-modal-output table")))
    checkbox = page.visible("disk-modal-show-virtual")

    try:
        for width in (320, 1280):
            # Headless Chromium can enforce a minimum outer window width.
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 800, "deviceScaleFactor": 1, "mobile": False,
            })
            checkbox.send_keys(Keys.SPACE)
            layout = page.browser.execute_script("""
                const checkbox = arguments[0];
                const label = checkbox.closest('label');
                const toolbar = label.closest('.modal-actions');
                const refresh = document.getElementById('disk-modal-refresh');
                const bounds = toolbar.getBoundingClientRect();
                const box = checkbox.getBoundingClientRect();
                const contains = element => {
                    const rect = element.getBoundingClientRect();
                    return rect.left >= bounds.left - 1 && rect.right <= bounds.right + 1
                        && rect.top >= bounds.top - 1 && rect.bottom <= bounds.bottom + 1;
                };
                return {
                    viewport: window.innerWidth,
                    leftInset: box.left - bounds.left,
                    verticalInset: Math.min(box.top - bounds.top, bounds.bottom - box.bottom),
                    labelInside: contains(label),
                    refreshInside: contains(refresh),
                    keyboardFocus: checkbox.matches(':focus-visible'),
                };
            """, checkbox)
            assert layout["viewport"] == width, layout
            assert layout["leftInset"] >= 6 and layout["verticalInset"] >= 4, layout
            assert layout["labelInside"] and layout["refreshInside"] and layout["keyboardFocus"], layout
    finally:
        page.browser.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})
