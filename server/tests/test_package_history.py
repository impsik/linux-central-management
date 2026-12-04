from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.deps import require_ui_user
from app.models import AppUser, CVEPackageHistory, Host, HostPackageEvent, Job, JobRun
from app.routers import agent, reports, reports_html
from app.services.agent_auth import require_agent_token_dep
from app.services.cve_patch_history import list_cve_patch_history
from app.services.package_history import PackageHistoryFilters, list_package_history, record_package_history
from app.schemas import PackageHistoryInventory


def test_package_history_ingestion_filters_exports_and_host_scope():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    portal = FastAPI()
    for router in (agent.router, reports.router, reports_html.router):
        portal.include_router(router)

    with Session(engine) as db, TestClient(portal) as client:
        db.add_all([
            AppUser(username="operator", role="operator", password_hash="unused"),
            Host(agent_id="deb", hostname="slave", ip_address="10.42.0.224", os_id="ubuntu",
                 os_version="24.04", labels={"owner": "operator"}),
            Host(agent_id="rpm", hostname="rpm", os_id="rhel", os_version="9.9", labels={"owner": "operator"}),
            Host(agent_id="private", hostname="<Private>", os_id="rocky"),
        ])
        db.commit()
        user = db.scalar(select(AppUser))
        portal.dependency_overrides[get_db] = lambda: db
        portal.dependency_overrides[require_ui_user] = lambda: user

        def authenticated_agent(request: Request):
            request.state.agent_auth_kind = "per_agent"
            request.state.agent_auth_agent_id = request.headers["X-Test-Agent"]

        portal.dependency_overrides[require_agent_token_dep] = authenticated_agent
        midnight = int(datetime(2026, 1, 1, 22, tzinfo=timezone.utc).timestamp())
        ubuntu = dict(package="nginx", arch="amd64", action="upgrade", before="1.0", after="1.2",
                      occurred_unix=midnight, source="dpkg")
        rpm = dict(package="nginx", arch="x86_64", action="upgrade", before="1.1-1.el9", after="1.2-1.el9",
                   occurred_unix=midnight + 3600, source="dnf", transaction_id="50")

        def upload(agent_id, manager, *entries, authenticated_as=None):
            return client.post(
                "/agent/inventory/package-history", headers={"X-Test-Agent": authenticated_as or agent_id},
                json={"agent_id": agent_id, "manager": manager, "entries": entries},
            )

        assert upload("rpm", "rpm", rpm, authenticated_as="deb").status_code == 403
        assert upload("deb", "dpkg", ubuntu).status_code == 200
        assert upload("deb", "dpkg", {**ubuntu, "source": "unattended-upgrade"}).status_code == 200
        assert upload("deb", "dpkg", ubuntu, {**ubuntu, "occurred_unix": midnight - 1}).status_code == 200
        removal = {**rpm, "action": "remove", "before": rpm["after"], "after": None, "transaction_id": "51"}
        assert upload("rpm", "rpm", rpm, removal).status_code == 200
        assert upload("private", "rpm", rpm).status_code == 200
        assert db.scalar(select(func.count()).select_from(HostPackageEvent)) == 5

        search = dict(package="nginx", action="upgrade", since="2026-01-02", until="2026-01-02", tz="Europe/Tallinn")
        base = "/reports/package-history"
        listing = client.get(base, params={**search, "limit": 1, "offset": 1})
        assert listing.status_code == 200, listing.text
        data = listing.json()
        assert (data["total"], data["hosts"], data["limit"], data["offset"]) == (2, 2, 1, 1)
        assert data["items"][0]["source"] == "unattended-upgrade"
        assert data["items"][0]["occurred_at"] == "2026-01-01T22:00:00+00:00"
        assert client.get(base, params={**search, "host": "10.42.0.224"}).json()["total"] == 1
        assert client.get(base, params={**search, "distribution": "Red Hat 9.9"}).json()["items"][0]["transaction_id"] == "50"
        assert client.get(base, params={**search, "distribution": "Debian family"}).json()["total"] == 1
        assert client.get(base, params={**search, "action": "remove"}).json()["items"][0]["before_version"] == "1.2-1.el9"
        assert client.get(base, params={**search, "since": "2026-01-03"}).status_code == 422
        assert client.get(base, params={**search, "tz": "Unknown/Zone"}).status_code == 422
        html = client.get(base + ".html", params={**search, "download": True})
        assert html.status_code == 200, html.text
        assert "Hosts with matching events <strong>2</strong>" in html.text
        assert "02.01.2026 00:00:00" in html.text and "&lt;Private&gt;" not in html.text
        assert html.headers["content-disposition"].startswith("attachment")
        pdf = client.get(base + ".pdf", params=search)
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")

        user = SimpleNamespace(role="admin")
        assert client.get(base, params=search).json()["hosts"] == 3
        admin_html = client.get(base + ".html", params=search).text
        assert "&lt;Private&gt;" in admin_html and "<Private>" not in admin_html


def test_history_enriches_legacy_events_and_shows_only_same_transaction_dependencies():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    viewer = SimpleNamespace(role="admin")
    with Session(engine) as db:
        host = Host(agent_id="sample", hostname="sample", os_id="debian", os_version="13")
        db.add(host)
        db.flush()
        when = datetime(2026, 1, 2, 1, tzinfo=timezone.utc)
        stamp = int(when.timestamp())
        ref = f"{stamp - 1}:{stamp + 2}"
        install = dict(action="install", package="mc", arch="amd64", source="apt", after="3:1.2-1",
                       occurred_unix=stamp)
        dep = {**install, "package": "mc-data", "arch": "all", "transaction_ref": ref, "dependency": True}
        upgrade = {**install, "action": "upgrade", "before": "3:1.2-1", "after": "3:1.2-2",
                   "occurred_unix": stamp + 60}
        remove = dict(action="remove", package="mc", arch="amd64", before="3:1.2-2", source="apt-get",
                      occurred_unix=stamp + 120)

        def upload(*entries):
            record_package_history(db, host, PackageHistoryInventory(agent_id="sample", manager="dpkg", entries=entries))
            db.flush()

        upload(install)
        upload({**install, "transaction_ref": ref, "initiator": "operator"}, dep, upgrade,
               {**dep, "package": "unrelated", "occurred_unix": stamp + 10,
                "transaction_ref": f"{stamp + 9}:{stamp + 11}"}, remove)
        upload(install)  # A legacy replay must preserve the initiator and grouping.

        job = Job(job_key="operator-removal", job_type="pkg-remove", created_by="ruth", payload={}, selector={})
        db.add(job)
        db.flush()
        db.add(JobRun(
            agent_id="sample", job_id=job.id, status="success", started_at=when + timedelta(seconds=119),
            finished_at=when + timedelta(seconds=121), stdout="Removing mc (3:1.2-2) ...",
        ))
        cve = "CVE-2026-66046"
        db.add(CVEPackageHistory(
            id="a" * 64, agent_id=host.agent_id, cve=cve, installed_at=when + timedelta(seconds=60),
            source="apt", manager="dpkg", package="mc:amd64", before_version="3:1.2-1",
            after_version="3:1.2-2", fixed_version="3:1.2-2", host_snapshot={"hostname": "sample"},
        ))
        cve_job = Job(job_key="portal-patch", job_type="cve-upgrade", created_by="sam",
                      payload={"cve": cve, "packages": ["mc"]}, selector={})
        db.add(cve_job)
        db.flush()
        db.add(JobRun(agent_id="sample", job_id=cve_job.id, status="success", finished_at=when))
        db.commit()
        upload({**upgrade, "initiator": "linux-admin"})

        history = list_package_history(db, viewer, PackageHistoryFilters(package="mc"), limit=10)
        rows = {row["action"]: row for row in history["items"]}
        assert history["total"] == 3
        assert rows["install"]["initiated_by"] == "operator"
        assert rows["install"]["dependency_count"] == 1
        assert rows["install"]["dependencies"] == ["mc-data:all"]
        assert rows["upgrade"]["initiated_by"] == "linux-admin"
        assert rows["remove"]["initiated_by"] == "ruth (portal)"
        assert rows["remove"]["dependencies"] == []
        broad = list_package_history(db, viewer, PackageHistoryFilters(), limit=10)
        broad_install = next(row for row in broad["items"] if row["package"] == "mc" and row["action"] == "install")
        assert broad_install["dependency_count"] == 1 and broad_install["dependencies"] == []
        cve_rows = {row["source"]: row for row in list_cve_patch_history(db, viewer, cve, limit=10)["items"]}
        assert cve_rows["apt"]["initiated_by"] == "linux-admin"
        assert cve_rows["portal"]["initiated_by"] == "sam (portal)"

        report = reports_html.export_package_history(
            "html", reports_html.PackageHistoryExport(package="mc", action="install"), db=db, user=viewer,
        ).body.decode()
        assert "<th scope=\"col\">Initiated by</th>" in report
        assert "<td>operator</td>" in report
        assert "<summary>+ 1 dependency</summary>" in report
        assert "mc-data:all" in report and "unrelated" not in report
