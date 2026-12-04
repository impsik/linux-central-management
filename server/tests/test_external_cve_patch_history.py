from datetime import datetime, timedelta, timezone
import re
from types import SimpleNamespace

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base
from app.models import CVEDefinition, CVEPackage, CVEPackageHistory, Host, Job, JobRun
from app.routers.reports_html import cve_patch_history_html, cve_patch_history_pdf
from app.schemas import PatchHistoryInventory
from app.services.cve_patch_history import list_cve_patch_history
from app.services.package_patch_evidence import record_cve_patch_evidence


def test_external_cve_history_matches_distributions_and_ignores_portal_duplicates():
    cve = "CVE-2026-66046"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    db_engine = create_engine("sqlite://")
    Base.metadata.create_all(db_engine)
    with Session(db_engine) as db:
        ubuntu = Host(agent_id="ubuntu", hostname="slave", ip_address="10.42.0.224", os_id="ubuntu", os_version="24.04")
        debian = Host(agent_id="debian", hostname="debian", os_id="debian", os_version="12")
        redhat = Host(agent_id="rhel", hostname="redhat", os_id="rhel", os_version="9.9")
        portal_job = Job(job_key="test-portal-cve", job_type="cve-upgrade",
                         payload={"cve": cve, "packages": ["expat.x86_64"]}, selector={})
        db.add_all([ubuntu, debian, redhat, portal_job, CVEDefinition(cve_id=cve)])
        db.flush()
        db.add_all([
            CVEPackage(cve_id=cve, package_name="libexpat1", release="noble", status="released", fixed_version="2.6.1-2ubuntu0.6"),
            CVEPackage(cve_id=cve, package_name="expat", release="bookworm", status="released", fixed_version="2.5.0-1+deb12u3"),
            JobRun(job_id=portal_job.id, agent_id=redhat.agent_id, status="success",
                   started_at=now - timedelta(minutes=1), finished_at=now + timedelta(seconds=5), exit_code=0,
                   stdout="Upgraded:\n  expat-2.5.0-9.el9_9.4.x86_64\n\nComplete!"),
        ])
        db.commit()

        deb_entry = dict(
            package="libexpat1", arch="amd64", before="2.6.1-2ubuntu0.4",
            after="2.6.1-2ubuntu0.6", installed_unix=int(now.timestamp()), source="dpkg",
        )
        observe_ubuntu = PatchHistoryInventory(agent_id=ubuntu.agent_id, manager="dpkg", entries=[
            deb_entry, {**deb_entry, "before": "2.6.1-2ubuntu0.6", "after": "2.6.1-2ubuntu0.7"},
        ])
        record_cve_patch_evidence(db, ubuntu, observe_ubuntu)
        db.commit()
        record_cve_patch_evidence(db, ubuntu, PatchHistoryInventory(agent_id=ubuntu.agent_id, manager="dpkg", entries=[
            {**deb_entry, "source": "unattended-upgrade"},
        ]))
        db.commit()

        record_cve_patch_evidence(db, debian, PatchHistoryInventory(agent_id=debian.agent_id, manager="dpkg", entries=[
            {**deb_entry, "source_package": "expat", "before": "2.5.0-1+deb12u2+b1", "after": "2.5.0-1+deb12u3+b1"},
        ]))
        rpm_entry = dict(package="expat", arch="x86_64", before="2.5.0-6.el9_8.7", after="2.5.0-9.el9_9.4",
                         cve=cve, fixed_version="2.5.0-9.el9_9.4")
        record_cve_patch_evidence(db, redhat, PatchHistoryInventory(agent_id=redhat.agent_id, manager="rpm", entries=[
            {**rpm_entry, "installed_unix": int(now.timestamp()), "source": "dnf"},
            {**rpm_entry, "installed_unix": int((now - timedelta(days=1)).timestamp()), "source": "dnf-automatic",
             "before": "2.5.0-9.el9_9.2"},
            {**rpm_entry, "installed_unix": int((now - timedelta(days=1)).timestamp()), "source": "dnf-automatic",
             "before": "2.5.0-9.el9_9.2", "fixed_version": "2.5.0-6.el9_8.5"},
            {**rpm_entry, "installed_unix": int((now - timedelta(days=2)).timestamp()), "source": "dnf",
             "before": "2.5.0-6.el8_8.7", "after": "2.5.0-9.el8_9.4"},
        ]))
        db.commit()

        rows = list_cve_patch_history(db, SimpleNamespace(role="admin"), cve, limit=20, offset=0)
        assert rows["total"] == 4
        assert rows["items"][0]["source"] == "portal"
        ubuntu_row = next(row for row in rows["items"] if row["agent_id"] == ubuntu.agent_id)
        assert ubuntu_row["source"] == "unattended-upgrade"
        assert ubuntu_row["job_id"] is None
        assert ubuntu_row["finished_at"] == now
        assert ubuntu_row["ip_address"] == "10.42.0.224"
        assert ubuntu_row["packages"] == ["libexpat1:amd64"]
        assert ubuntu_row["after_version"] == "2.6.1-2ubuntu0.6"
        assert rows["items"][-1]["source"] == "dnf-automatic"
        assert rows["items"][-1]["packages"] == ["expat.x86_64"]
        assert len(db.scalars(select(CVEPackageHistory)).all()) == 3
        last = list_cve_patch_history(db, SimpleNamespace(role="admin"), cve, limit=1, offset=3)
        assert last["items"] == [rows["items"][-1]]


def test_cve_exports_include_records_beyond_one_page_and_render_host_names_safely():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    cve = "CVE-2026-66046"
    with Session(engine) as db:
        db.add_all([
            CVEPackageHistory(id=f"patch-{i}", agent_id="server", cve=cve,
                              installed_at=now - timedelta(minutes=i), source="apt", manager="dpkg",
                              package=f"pkg-{i}", before_version="1.0", after_version="2.0", fixed_version="2.0",
                              host_snapshot={"hostname": "<script>alert(1)</script>", "ip_address": None,
                                             "os_id": "debian", "os_version": "13"})
            for i in range(201)
        ])
        db.commit()
        report = cve_patch_history_html(cve=cve, tz="UTC", download=True, db=db, user=SimpleNamespace(role="admin"))
        html = report.body.decode()
        assert "History records <strong>201</strong>" in html
        assert "Hosts with confirmed upgrades <strong>1</strong>" in html
        assert html.index("<code>pkg-0</code>") < html.index("<code>pkg-200</code>")
        assert "<script>" not in html and "&lt;script&gt;" in html

        pdf = cve_patch_history_pdf(cve=cve, tz="UTC", db=db, user=SimpleNamespace(role="admin"))
        # The report paginates long tables while retaining a valid PDF document.
        assert pdf.body.startswith(b"%PDF-") and pdf.body.rstrip().endswith(b"%%EOF")
        assert len(re.findall(rb"/Type /Page\b", pdf.body)) > 1
