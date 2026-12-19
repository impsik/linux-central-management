"""Check the policy form layout without submitting changes."""


def test_policy_hosts_and_exclusions_align(open_role_portal):
    with open_role_portal("admin") as page:
        page.nav("nav-cronjobs", "cronjobs-tab")
        page.visible("cve-policy-excluded-cves")
        page.wait(lambda b: b.execute_script("return document.querySelectorAll('#cve-policy-hosts li').length"))
        for width in (1880, 1280, 920, 320):
            page.browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
                "width": width, "height": 900, "deviceScaleFactor": 1, "mobile": False,
            })
            layout = page.browser.execute_script("""
                const rect = el => el.getBoundingClientRect().toJSON();
                const scope = document.querySelector('.cve-policy-scope');
                const field = document.getElementById('cve-policy-excluded-cves');
                const hosts = document.getElementById('cve-policy-hosts');
                return {
                    fits: [scope, hosts, field].every(el => el.scrollWidth <= el.clientWidth + 1),
                    title: rect(document.getElementById('cve-policy-hosts-title')),
                    label: rect(field.labels[0]), hosts: rect(hosts), field: rect(field)
                };
            """)
            hosts, field = layout["hosts"], layout["field"]
            assert layout["fits"] and abs(hosts["width"] - field["width"]) <= 1, (width, layout)
            if width == 320:
                assert layout["label"]["top"] >= hosts["bottom"], layout
                assert abs(hosts["left"] - field["left"]) <= 1, layout
            else:
                assert hosts["right"] < field["left"], (width, layout)
                assert abs(layout["title"]["top"] - layout["label"]["top"]) <= 1, (width, layout)
                for edge in ("top", "bottom"):
                    assert abs(hosts[edge] - field[edge]) <= 1, (width, layout)
