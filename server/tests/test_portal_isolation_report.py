"""Regression tests for the deployment runner's final JUnit case."""

import json
from pathlib import Path
import runpy
from defusedxml import ElementTree as ET

import pytest

probe = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/portal_isolation.py"))


@pytest.fixture
def report(tmp_path):
    (tmp_path / "junit.xml").write_text(
        '<testsuites><testsuite tests="105"><testcase name="browser"/>'
        + "".join(f'<testcase name="test_{i}"/>' for i in range(104))
        + '</testsuite></testsuites>'
    )
    return tmp_path


def run_check(report, counts, ok=True):
    (report / "portal-isolation.json").write_text(json.dumps(counts))
    status = probe["record"](report, ok)
    tree = ET.parse(report / "junit.xml")
    suite = tree.find("testsuite")
    assert tree.getroot().get("tests") == suite.get("tests") == "106"
    assert suite.find("testcase").get("name") == "browser"
    return status, suite.find("testcase[@classname='deployment']")


def test_clean_portal(report):
    status, case = run_check(report, dict.fromkeys(probe["FIELDS"], 0))
    assert status == 0
    assert "audit logs: 0" in case.findtext("system-out")


@pytest.mark.parametrize("table", ["hosts", "audit_events", "audit_log", "jobs", "job_runs", "host_package_events"])
def test_any_match_fails(report, table):
    counts = dict.fromkeys(probe["FIELDS"], 0)
    counts[table] = 1
    status, case = run_check(report, counts)
    assert status == 1
    assert f"{table}=1" in case.find("failure").get("message")


@pytest.mark.parametrize("fault", ["connection", "incomplete", "invalid"])
def test_inconclusive_query_is_an_error(report, fault):
    counts = dict.fromkeys(probe["FIELDS"], 0)
    if fault == "incomplete":
        del counts["audit_log"]
    if fault == "invalid":
        counts["hosts"] = False
    status, case = run_check(report, counts, ok=fault != "connection")
    assert status == 1 and case.find("error") is not None

@pytest.mark.parametrize("data", [
    '<!DOCTYPE testsuites [<!ENTITY token "text">]><testsuites><testsuite/></testsuites>',
    '<!DOCTYPE testsuites><testsuites><testsuite/></testsuites>',
    '<invalid',
])
def test_unsafe_or_malformed_report_is_rejected_without_rewriting(report, data):
    path = report / "junit.xml"
    path.write_text(data)
    (report / "portal-isolation.json").write_text(json.dumps(dict.fromkeys(probe["FIELDS"], 0)))
    assert probe["record"](report, True) == 1
    assert path.read_text() == data


@pytest.mark.parametrize("replacement", ["", "<testcase><skipped/></testcase>",
                                        "<testcase><failure/></testcase>", "<testcase><error/></testcase>"])
def test_clean_database_does_not_mask_incomplete_browser_suite(report, replacement):
    path = report / "junit.xml"
    path.write_text(path.read_text().replace('<testcase name="browser"/>', replacement))
    (report / "portal-isolation.json").write_text(json.dumps(dict.fromkeys(probe["FIELDS"], 0)))
    assert probe["record"](report, True) == 1
