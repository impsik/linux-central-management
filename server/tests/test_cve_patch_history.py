from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.deps import require_ui_user
from app.models import AppUser, AppUserScope, AuditEvent, CVEPackageHistory, Host, Job, JobRun
from app.routers import jobs, reports, reports_html
from app.services.cve_patch_history import _run_outcome

CVE = "CVE-2026-66046"


def test_patch_history_has_persisted_host_details_and_enforces_current_scope(monkeypatch):
    db_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(db_engine)
    app = FastAPI()
    app.include_router(jobs.router)
    app.include_router(reports.router)
    app.include_router(reports_html.router)

    def session():
        with Session(db_engine) as db:
            yield db

    async def skip_dispatch(**kwargs):
        pass

    monkeypatch.setattr(jobs, "push_job_to_agents", skip_dispatch)
    app.dependency_overrides[get_db] = session
    admin = AppUser(username="admin", role="admin", password_hash="unused")
    reader = AppUser(username="reader", role="readonly", password_hash="unused")
    app.dependency_overrides[require_ui_user] = lambda: admin
    applied_at = datetime(2026, 11, 21, 19, 48, 36, tzinfo=timezone.utc)
    debian = "staged-debian"
    rhel = "rhel-agent"
    removed_legacy = "old-ubuntu-agent"
    with Session(db_engine, expire_on_commit=False) as db:
        db.add_all([
            admin, reader,
            Host(agent_id=debian, hostname="debian", ip_address="192.0.2.10", os_id="debian", os_version="13"),
            Host(agent_id=rhel, hostname="redhat", ip_address="192.0.2.20", os_id="rhel", os_version="9.9",
                 labels={"env": "visible"}),
        ])
        db.flush()
        db.add(AppUserScope(user_id=reader.id, scope_type="label_selector", selector={"env": ["visible"]}))
        db.commit()

    with TestClient(app) as client:
        planned = {debian: ["libexpat1:amd64"], rhel: ["expat.x86_64"]}
        response = client.post("/jobs/pkg-upgrade", json={
            "cve": CVE, "agent_ids": list(planned), "packages_by_agent": planned,
        })
        assert response.status_code == 200, response.text
        job_id = response.json()["job_id"]
        with Session(db_engine) as db:
            job = db.scalar(select(Job).where(Job.job_key == job_id))
            assert job.payload["host_snapshots"][debian]["os_id"] == "debian"
            for run in db.scalars(select(JobRun).where(JobRun.job_id == job.id)):
                run.status = "success"
                run.exit_code = 0
                run.finished_at = applied_at if run.agent_id == rhel else applied_at - timedelta(seconds=4)
                run.stdout = (
                    "Running transaction\nUpgraded:\n  expat-2.5.0-9.el9_9.4.x86_64\n\nComplete!"
                    if run.agent_id == rhel else
                    "Unpacking libexpat1:amd64 (2.6.1-2ubuntu0.6) over (2.6.1-2build1) ..."
                )
            db.delete(db.scalar(select(Host).where(Host.agent_id == debian)))
            db.scalar(select(Host).where(Host.agent_id == rhel)).hostname = "renamed"
            db.add_all([
                AuditEvent(action="host.enrollment.redeemed", target_type="host", target_id=removed_legacy,
                           meta={"hostname": "old-ubuntu"}, created_at=applied_at - timedelta(hours=1)),
                AuditEvent(action="agent.ip.changed", target_type="host", target_id=removed_legacy,
                           meta={"new_ip": "192.0.2.30"}, created_at=applied_at - timedelta(hours=1)),
                AuditEvent(action="agent.ip.changed", target_type="host", target_id=removed_legacy,
                           meta={"new_ip": "192.0.2.99"}, created_at=applied_at + timedelta(hours=1)),
            ])
            legacy = Job(job_key="legacy-patch", job_type="cve-upgrade",
                         payload={"cve": CVE, "packages_by_agent": {removed_legacy: ["libexpat1"]}}, selector={})
            check = Job(job_key="check-only", job_type="cve-check", payload={"cve": CVE}, selector={})
            db.add_all([legacy, check])
            db.flush()
            db.add_all([
                JobRun(job_id=legacy.id, agent_id=removed_legacy, status="success", exit_code=0,
                       finished_at=applied_at - timedelta(minutes=10),
                       stdout="Unpacking libexpat1:amd64 (2.6.1-2ubuntu0.6) over (2.6.1-2build1) ..."),
                JobRun(job_id=check.id, agent_id=rhel, status="success", finished_at=applied_at),
            ])
            db.commit()

        result = client.get("/reports/cve-patch-history", params={"cve": f" {CVE.lower()} "}).json()
        assert result["total"] == 3
        rows = result["items"]
        assert [(r["hostname"], r["outcome"]) for r in rows] == [
            ("redhat", "applied"), ("debian", "applied"), ("old-ubuntu", "applied"),
        ]
        assert datetime.fromisoformat(rows[0]["finished_at"].replace("Z", "+00:00")) == applied_at
        assert rows[0]["os_id"] == "rhel" and rows[0]["ip_address"] == "192.0.2.20"
        assert rows[1]["os_id"] == "debian" and rows[1]["host_removed"] is True
        assert rows[2]["package_manager"] == "apt" and rows[2]["ip_address"] == "192.0.2.30"
        assert client.get("/reports/cve-patch-history", params={"cve": CVE, "limit": 1, "offset": 1}).json()["items"] == [rows[1]]
        assert client.get("/reports/cve-patch-history", params={"cve": "CVE-2026-6604"}).json()["total"] == 0
        assert client.get("/reports/cve-patch-history", params={"cve": "expat"}).status_code == 400

        report_path = "/reports/cve-patch-history.html"
        report = client.get(report_path, params={"cve": CVE.lower(), "tz": "Europe/Tallinn"})
        assert report.status_code == 200
        assert "21.11.2026 21:48:36" in report.text
        assert "2026-11-21T21:48:36+02:00" in report.text
        assert "Europe/Tallinn" in report.text
        assert "Download HTML" in report.text and report.headers["cache-control"] == "no-store"
        assert 'href="/reports/cve-patch-history.pdf?cve=CVE-2026-66046&amp;tz=Europe%2FTallinn"' in report.text
        assert "192.0.2.20" in report.text and "old-ubuntu" in report.text
        assert client.get(report_path, params={"cve": CVE, "tz": "invalid"}).status_code == 400
        assert client.get(report_path, params={"cve": "<svg>"}).status_code == 400
        assert "No patch history found" in client.get(report_path, params={"cve": "CVE-2026-9999"}).text
        download = client.get(report_path, params={"cve": CVE, "download": "true"})
        assert download.headers["content-disposition"] == f'attachment; filename="{CVE}-patch-report.html"'
        assert "Download HTML" not in download.text and "Download PDF" not in download.text
        assert "<script" not in download.text
        pdf_path = "/reports/cve-patch-history.pdf"
        assert client.get(pdf_path, params={"cve": CVE, "tz": "invalid"}).status_code == 400
        assert client.get(pdf_path, params={"cve": "<svg>"}).status_code == 400
        pdf = client.get(pdf_path, params={"cve": CVE.lower(), "tz": "Europe/Tallinn"})
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.headers["content-disposition"] == f'attachment; filename="{CVE}-patch-report.pdf"'
        assert pdf.headers["cache-control"] == "no-store"

        external_id = "e" * 64
        with Session(db_engine) as db:
            db.add(CVEPackageHistory(
                id=external_id, agent_id=rhel, cve="CVE-2026-9999", installed_at=applied_at - timedelta(days=1),
                manager="rpm", package="openssl.x86_64", before_version="1", after_version="2",
                fixed_version="2", source="dnf",
                host_snapshot={"hostname": "rpm-patch", "ip_address": "192.0.2.20", "os_id": "rhel", "os_version": "9.9"},
            ))
            db.commit()
        history_path = "/reports/cve-patch-history"
        filtered = client.get(history_path, params={"distribution": "Red Hat 9.9", "limit": 1, "offset": 1}).json()
        assert filtered["total"] == 2
        assert filtered["items"][0]["record_id"] == f"package-log:{external_id}"
        assert client.get(history_path, params={"host": "192.0.2.20", "distribution": "rhel"}).json()["total"] == 2
        assert client.get(history_path, params={"host": "redhat", "distribution": "debian"}).json()["total"] == 0
        assert client.get(history_path, params={"host": "renamed"}).json()["total"] == 0
        assert client.get(history_path, params={"host": "old-ubuntu", "distribution": "Debian family"}).json()["total"] == 1
        assert client.get(history_path, params={"host": "%"}).json()["total"] == 0
        distro_html = client.get(report_path, params={"distribution": "Red Hat"})
        assert distro_html.status_code == 200 and "Distribution Red Hat" in distro_html.text
        assert '<th scope="col">CVE</th>' in distro_html.text
        assert CVE in distro_html.text and "CVE-2026-9999" in distro_html.text and "old-ubuntu" not in distro_html.text
        assert 'distribution=Red+Hat&amp;tz=UTC' in distro_html.text
        assert client.get(pdf_path, params={"distribution": "rhel"}).content.startswith(b"%PDF-")

        export_path = "/reports/cve-patch-history/export"
        selection = {"format": "html", "record_ids": [rows[1]["record_id"], f"package-log:{external_id}"]}
        selected = client.post(export_path, json=selection)
        assert selected.status_code == 200
        assert "Selected records" in selected.text and "CVE-2026-9999" in selected.text
        assert "192.0.2.10" in selected.text and "old-ubuntu" not in selected.text and "<strong>redhat</strong>" not in selected.text
        assert client.post(export_path, json={**selection, "format": "pdf"}).content.startswith(b"%PDF-")
        assert client.post(export_path, json={"format": "html", "record_ids": ["portal:bad"]}).status_code == 422

        app.dependency_overrides[require_ui_user] = lambda: reader
        scoped_html = client.get(report_path, params={"cve": CVE})
        assert scoped_html.status_code == 200
        assert "192.0.2.20" in scoped_html.text
        assert "old-ubuntu" not in scoped_html.text and "192.0.2.10" not in scoped_html.text

        render = reports_html.render_patch_history_pdf

        def check_scoped_records(report):
            assert [row["agent_id"] for row in report.records] == [rhel]
            return render(report)

        monkeypatch.setattr(reports_html, "render_patch_history_pdf", check_scoped_records)
        assert client.get(pdf_path, params={"cve": CVE}).content.startswith(b"%PDF-")
        selected_scoped = client.post(export_path, json=selection)
        assert selected_scoped.status_code == 200
        assert "192.0.2.10" not in selected_scoped.text and "CVE-2026-9999" in selected_scoped.text
        scoped = client.get("/reports/cve-patch-history", params={"cve": CVE}).json()
        assert scoped["total"] == 1
        assert scoped["items"] == [rows[0]]
        detail = client.get(f"/jobs/{job_id}").json()
        assert "host_snapshots" not in detail["payload"]
        assert detail["payload"]["packages_by_agent"] == {rhel: ["expat.x86_64"]}
        assert detail["selector"]["agent_ids"] == [rhel]


@pytest.mark.parametrize(("state", "code", "output", "expected"), [
    ("success", 0, "Nothing to do.\nComplete!", ("no_change", "rpm")),
    ("success", 0, "0 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.", ("no_change", "apt")),
    ("success", 0, "Upgraded:\n  other-2.5.0-9.el9.x86_64\n\nComplete!", ("completed", None)),
    ("failed", 1, "Upgraded:\n  expat-2.5.0-9.el9.x86_64\n", ("failed", None)),
])
def test_report_outcome_does_not_claim_an_unverified_update(state, code, output, expected):
    run = JobRun(status=state, exit_code=code, stdout=output)
    assert _run_outcome(run, ["expat.x86_64"]) == expected
