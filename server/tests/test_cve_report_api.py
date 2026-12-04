import importlib
from datetime import datetime, timezone


def test_cve_high_severity_report_api(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from app.db import SessionLocal
    from app.models import CVEDefinition, CVEPackage, Host, HostPackage, HostPackageUpdate
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text

        with SessionLocal() as db:
            host = Host(
                agent_id="srv-cve-1",
                hostname="srv-cve-1",
                os_id="ubuntu",
                os_version="Ubuntu 24.04 noble",
                last_seen=datetime.now(timezone.utc),
                labels={"env": "prod"},
            )
            db.add(host)
            db.flush()
            db.add(
                HostPackage(
                    host_id=host.id,
                    name="openssl",
                    arch="amd64",
                    version="1.0.0",
                    manager="apt",
                    collected_at=datetime.now(timezone.utc),
                )
            )
            db.add(
                HostPackageUpdate(
                    host_id=host.id,
                    name="openssl",
                    installed_version="1.0.0",
                    candidate_version="1.0.3",
                    is_security=True,
                    update_available=True,
                    checked_at=datetime.now(timezone.utc),
                )
            )
            db.add(
                HostPackage(
                    host_id=host.id,
                    name="udisks2",
                    arch="amd64",
                    version="2.10.1-6ubuntu1.3",
                    manager="apt",
                    collected_at=datetime.now(timezone.utc),
                )
            )
            db.add(CVEDefinition(cve_id="CVE-2026-9999", definition_data={"severity": 8.8}, severity="8.8"))
            db.add(CVEDefinition(cve_id="CVE-2026-9998", definition_data={"severity": 9.1}, severity="9.1"))
            db.add(CVEDefinition(cve_id="CVE-2025-6019", definition_data={"severity": 8.9}, severity="8.9"))
            db.add(
                CVEPackage(
                    cve_id="CVE-2026-9999",
                    package_name="openssl",
                    release="noble",
                    fixed_version="1.0.2",
                    status="released",
                    severity="8.8",
                )
            )
            db.add(
                CVEPackage(
                    cve_id="CVE-2026-9998",
                    package_name="openssl",
                    release="noble",
                    fixed_version="1.0.3",
                    status="released",
                    severity="9.1",
                )
            )
            db.add(
                CVEPackage(
                    cve_id="CVE-2025-6019",
                    package_name="udisks2",
                    release="noble",
                    fixed_version="0:2.10.1-6ubuntu1.2",
                    status="released",
                    severity="8.9",
                )
            )
            db.commit()

        r = client.get("/reports/cve-high-severity?min_severity=7.0&sort=severity&order=desc&limit=50")
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["total"] >= 1
        item = next((it for it in data["items"] if it["hostname"] == "srv-cve-1" and it["package_name"] == "openssl"), None)
        assert item is not None
        assert item["cve_count"] == 2
        assert item["candidate_fixes"] is True
        assert not any(it["package_name"] == "udisks2" for it in data["items"])
        assert set(item["cve_ids"]) == {"CVE-2026-9998", "CVE-2026-9999"}
        assert float(item["severity"]) == 9.1

        r = client.get("/reports/cve-high-severity.html?min_severity=7.0")
        assert r.status_code == 200, r.text
        assert "High Severity CVE Package Report" in r.text
        assert "openssl" in r.text
        assert "Upgrade fixes" in r.text
        assert "https://ubuntu.com/security/CVE-2026-9998" in r.text


def test_dashboard_urgent_updates_ranks_critical_cves_first(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")

    app_factory = importlib.import_module("app.app_factory")
    app = app_factory.create_app()

    from app.db import SessionLocal
    from app.models import CVEDefinition, CVEPackage, Host, HostPackage, HostPackageUpdate
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text

        with SessionLocal() as db:
            critical = Host(
                agent_id="critical-1",
                hostname="critical-1",
                os_id="ubuntu",
                os_version="Ubuntu 24.04 noble",
                last_seen=datetime.now(timezone.utc),
                labels={"env": "prod"},
            )
            backlog = Host(
                agent_id="backlog-1",
                hostname="backlog-1",
                os_id="ubuntu",
                os_version="Ubuntu 24.04 noble",
                last_seen=datetime.now(timezone.utc),
                labels={"env": "prod"},
            )
            db.add_all([critical, backlog])
            db.flush()

            db.add(
                HostPackage(
                    host_id=critical.id,
                    name="qa-openssl",
                    arch="amd64",
                    version="1.0.0",
                    manager="apt",
                    collected_at=datetime.now(timezone.utc),
                )
            )
            db.add(
                HostPackageUpdate(
                    host_id=critical.id,
                    name="qa-openssl",
                    installed_version="1.0.0",
                    candidate_version="1.0.2",
                    is_security=True,
                    update_available=True,
                    checked_at=datetime.now(timezone.utc),
                )
            )
            db.add(CVEDefinition(cve_id="CVE-2026-1111", definition_data={"severity": 9.8}, severity="9.8"))
            db.add(
                CVEPackage(
                    cve_id="CVE-2026-1111",
                    package_name="qa-openssl",
                    release="noble",
                    fixed_version="1.0.2",
                    status="released",
                    severity="9.8",
                )
            )
            db.add(HostPackage(
                host_id=critical.id, name="qa-openssl-tools", arch="amd64", version="1.0.0",
                manager="dpkg", collected_at=datetime.now(timezone.utc),
            ))
            db.add(CVEPackage(
                cve_id="CVE-2026-1111", package_name="qa-openssl-tools", release="noble",
                fixed_version="1.0.2", status="released", severity="9.8",
            ))

            for idx in range(12):
                name = f"pkg{idx}"
                db.add(
                    HostPackageUpdate(
                        host_id=backlog.id,
                        name=name,
                        installed_version="1.0.0",
                        candidate_version="1.0.1",
                        is_security=True,
                        update_available=True,
                        checked_at=datetime.now(timezone.utc),
                    )
                )
            db.commit()

        r = client.get("/dashboard/urgent-updates?limit=10")
        assert r.status_code == 200, r.text
        data = r.json()
        hostnames = [item["hostname"] for item in data["items"]]
        critical_idx = hostnames.index("critical-1")
        backlog_idx = hostnames.index("backlog-1")
        assert critical_idx < backlog_idx
        critical_item = data["items"][critical_idx]
        backlog_item = data["items"][backlog_idx]
        assert critical_item["critical_cves"] == 1
        assert critical_item["vulnerable_packages"] == 2
        assert critical_item["security_updates"] == 1
        assert backlog_item["security_updates"] == 12

        route = "/hosts/critical-1/packages"
        urgent = client.get(route, params={"cve_severity": "urgent"}).json()
        assert urgent["total"] == 2
        assert {item["name"]: item["cves"] for item in urgent["packages"]} == {
            "qa-openssl": ["CVE-2026-1111"],
            "qa-openssl-tools": ["CVE-2026-1111"],
        }
        assert urgent["packages"][1]["update_available"] is False
        pending = client.get(route, params={"cve_severity": "urgent", "upgradable_only": True}).json()
        assert [item["name"] for item in pending["packages"]] == ["qa-openssl"]
