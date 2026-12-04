import importlib
import sqlite3


def _boot_app(monkeypatch):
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
    return app_factory.create_app()


def test_backup_verification_happy_path(monkeypatch, tmp_path):
    app = _boot_app(monkeypatch)

    db_path = tmp_path / "backup.sqlite"
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("PRAGMA user_version=3;")
    cur.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY, name TEXT);")
    cur.execute("INSERT INTO sample(name) VALUES('ok');")
    conn.commit()
    conn.close()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text
        csrf = client.cookies.get("fleet_csrf")
        headers = {"X-CSRF-Token": csrf} if csrf else {}

        run = client.post(
            "/backup-verification/runs",
            json={
                "backup_path": str(db_path),
                "expected_schema_version": 2,
            },
            headers=headers,
        )
        assert run.status_code == 200, run.text
        data = run.json()
        assert data["status"] == "verified"
        assert data["integrity_ok"] is True
        assert data["restore_ok"] is True
        assert data["compatibility_ok"] is True
        assert data["schema_version"] == 3

        latest = client.get("/backup-verification/latest")
        assert latest.status_code == 200, latest.text
        assert latest.json()["id"] == data["id"]


def test_backup_verification_schema_mismatch_fails(monkeypatch, tmp_path):
    app = _boot_app(monkeypatch)

    db_path = tmp_path / "backup-low-schema.sqlite"
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("PRAGMA user_version=1;")
    cur.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY, name TEXT);")
    conn.commit()
    conn.close()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert r.status_code == 200, r.text
        csrf = client.cookies.get("fleet_csrf")
        headers = {"X-CSRF-Token": csrf} if csrf else {}

        run = client.post(
            "/backup-verification/runs",
            json={
                "backup_path": str(db_path),
                "expected_schema_version": 2,
            },
            headers=headers,
        )
        assert run.status_code == 200, run.text
        data = run.json()
        assert data["status"] == "failed"
        assert data["integrity_ok"] is True
        assert data["restore_ok"] is True
        assert data["compatibility_ok"] is False
        assert data["schema_version"] == 1


def test_backup_rehearsal_reads_sqlite_member_into_private_workspace(tmp_path):
    import tarfile

    from app.services.backup_verification import rehearse_restore

    db_path = tmp_path / "sample.sqlite"
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA user_version=3")
    archive_path = tmp_path / "sample.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(db_path, arcname="snapshot/sample.sqlite")
    assert rehearse_restore(archive_path, 3)[:3] == (True, True, 3)


def test_backup_rehearsal_rejects_symbolic_links(tmp_path):
    import tarfile

    from app.services.backup_verification import rehearse_restore

    archive_path = tmp_path / "sample.tar"
    member = tarfile.TarInfo("sample.sqlite")
    member.type = tarfile.SYMTYPE
    member.linkname = "other.sqlite"
    with tarfile.open(archive_path, "w") as archive:
        archive.addfile(member)
    assert rehearse_restore(archive_path, None)[:3] == (False, False, None)
