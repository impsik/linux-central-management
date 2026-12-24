"""Count Selenium identifiers in the deployed portal after lab teardown."""

import json
import os
from pathlib import Path
import sys
from xml.etree import ElementTree as ET


# Search identity fields and stored references, including JSON keys and snapshots
# that can outlive a host. Do not fetch records, credentials or command output.
FIELDS = {
    "hosts": "agent_id hostname fqdn labels",
    "host_enrollments": "agent_id created_by",
    "host_users": "username home",
    "app_users": "username",
    "app_user_scopes": "selector",
    "app_saved_views": "name payload",
    "host_metrics_snapshots": "agent_id",
    "host_load_metrics": "agent_id",
    "cve_package_history": "agent_id host_snapshot",
    "host_package_events": "agent_id host_snapshot initiator",
    "jobs": "job_key created_by selector payload",
    "job_runs": "agent_id result stdout stderr error",
    "cron_jobs": "name selector payload",
    "cron_job_runs": "job_key error",
    "ansible_runs": "created_by targets extra_vars stdout stderr",
    "cve_patch_policy": "apply_agent_ids excluded_agent_ids options reboot_plan report",
    "cve_watches": "config states",
    "patch_campaigns": "created_by selector rings",
    "patch_campaign_hosts": "agent_id",
    "ssh_key_deployment_requests": "agent_ids",
    "baseline_schedule": "targets",
    "baseline_exceptions": "actor reason",
    "baseline_samples": "checks",
    "backup_verification_runs": "created_by detail",
    "high_risk_action_requests": "payload",
    "notification_dedupe_state": "dedupe_key last_title",
    "policy_summaries": "data delivery",
    "oidc_auth_events": "username meta",
    "audit_events": "action actor_username target_type target_id target_name meta",
    "audit_log": "action actor entity_type entity_key detail",
}
AUDIT = {"audit_events", "audit_log"}


def count_matches(connection):
    from sqlalchemy import column, func, select, table

    counts = {}
    for name, fields in FIELDS.items():
        source = table(name, *(column(key) for key in fields.split()), schema="public")
        # PostgreSQL word start matches gqa-, gqa_ and lab VM names in JSON too.
        matches = func.concat_ws(" ", *source.c).op("~*")(r"\mgqa")
        counts[name] = connection.scalar(select(func.count()).select_from(source).where(matches))
    return counts


def probe():
    # Use the deployed server's configured URL, including external PostgreSQL.
    from sqlalchemy import create_engine

    engine = create_engine(os.environ["DATABASE_URL"], connect_args={"connect_timeout": 5})
    with engine.connect() as db:
        db.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        db.exec_driver_sql("SET LOCAL statement_timeout = '15s'")
        db.exec_driver_sql("SET LOCAL lock_timeout = '3s'")
        return count_matches(db)


def record(report, probe_ok):
    # This dependency is needed only on the workstation, not in deployed images.
    from defusedxml import ElementTree as safe_xml

    outcome = "error"
    message = "Could not verify the deployed portal database and audit logs."
    try:
        counts = json.loads((report / "portal-isolation.json").read_text())
        if (probe_ok and isinstance(counts, dict) and counts.keys() == FIELDS.keys()
                and all(type(n) is int and n >= 0 for n in counts.values())):
            audit = sum(counts[k] for k in AUDIT)
            other = sum(counts.values()) - audit
            hits = ", ".join(f"{key}={n}" for key, n in counts.items() if n)
            outcome = "failure" if hits else "passed"
            message = f"gqa* rows in portal data: {other}, audit logs: {audit} ({len(counts)} tables)"
            if hits:
                message += f". Matches: {hits}"
    except (OSError, ValueError):
        pass
    print(f"Portal isolation {outcome.upper()} — {message}", flush=True)

    # Count this separately from the minimum number of browser tests.
    path = report / "junit.xml"
    try:
        tree = safe_xml.parse(path, forbid_dtd=True)
        root = tree.getroot()
        suite = root.find("testsuite")
        if root.tag != "testsuites" or suite is None or len(root.findall("testsuite")) != 1:
            raise ValueError("Unexpected pytest report")
    except (ET.ParseError, OSError, ValueError):
        print("Missing or unreadable browser report. Cannot publish a complete run.")
        return 1
    cases = list(suite.iter("testcase"))
    complete = len(cases) >= 105 and all(
        case.get("classname") != "deployment"
        and all(case.find(tag) is None for tag in ("skipped", "failure", "error"))
        for case in cases
    )
    if not complete:
        print(f"Expected at least 105 successful browser tests, found {len(cases)} cases.")
    case = ET.SubElement(suite, "testcase", classname="deployment",
                         name="test_portal_has_no_gqa_records_after_teardown")
    if outcome != "passed":
        ET.SubElement(case, outcome, message=message)
    else:
        ET.SubElement(case, "system-out").text = message
    for node in (suite, root):
        for attr, tag in (("tests", "testcase"), ("failures", "failure"), ("errors", "error")):
            node.set(attr, str(sum(1 for _ in node.iter(tag))))
    tmp = path.with_suffix(".xml.tmp")
    tree.write(tmp, encoding="utf-8", xml_declaration=True)
    tmp.replace(path)
    return int(not complete or outcome != "passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        try:
            print(json.dumps(probe(), sort_keys=True))
        except Exception as exc:
            # Connection exceptions may include private database details.
            print(f"Read-only isolation query failed ({type(exc).__name__})", file=sys.stderr)
            sys.exit(1)
    elif len(sys.argv) == 4 and sys.argv[1] == "--record":
        sys.exit(record(Path(sys.argv[2]), sys.argv[3] == "0"))
    else:
        sys.exit("Expected --probe or --record REPORT_DIR PROBE_STATUS")
