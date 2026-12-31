import importlib
import sys
from types import SimpleNamespace


def _create_app(monkeypatch, *, account_limit=10, ip_limit=30):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    monkeypatch.setenv("LOGIN_RATE_LIMIT_PER_MINUTE", str(account_limit))
    monkeypatch.setenv("LOGIN_IP_RATE_LIMIT_PER_MINUTE", str(ip_limit))
    for name in list(sys.modules):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)
    return importlib.import_module("app.app_factory").create_app()


def test_unknown_user_still_performs_password_verification(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch)
    auth = importlib.import_module("app.routers.auth")
    original_verify = auth.pwd_context.verify
    checked_hashes = []

    def recording_verify(password, password_hash):
        checked_hashes.append(password_hash)
        return original_verify(password, password_hash)

    monkeypatch.setattr(auth.pwd_context, "verify", recording_verify)
    with TestClient(app) as client:
        unknown = client.post(
            "/auth/login",
            json={"username": "definitely-unknown", "password": "wrong-password"},
        )
        known = client.post(
            "/auth/login",
            json={"username": "admin", "password": "wrong-password"},
        )

    assert unknown.status_code == known.status_code == 401
    assert unknown.json() == known.json() == {"detail": "Invalid username or password"}
    assert len(checked_hashes) == 2
    assert checked_hashes[0] == auth._DUMMY_PASSWORD_HASH
    assert checked_hashes[1] != auth._DUMMY_PASSWORD_HASH


def test_ip_limit_blocks_username_spraying(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch, account_limit=10, ip_limit=2)
    # Keep all attempts in one window, even on slow CI runners or at a minute boundary.
    rate_limit = importlib.import_module("app.services.rate_limit")
    monkeypatch.setattr(rate_limit, "time", SimpleNamespace(time=lambda: 120.0))
    with TestClient(app) as client:
        first = client.post("/auth/login", json={"username": "guess-one", "password": "wrong"})
        second = client.post("/auth/login", json={"username": "guess-two", "password": "wrong"})
        blocked = client.post("/auth/login", json={"username": "guess-three", "password": "wrong"})

    assert first.status_code == second.status_code == 401
    assert blocked.status_code == 429
    assert blocked.json()["detail"].startswith("Too many login attempts.")


def test_local_and_directory_logins_share_attempt_limit(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch, account_limit=1)
    rate_limit = importlib.import_module("app.services.rate_limit")
    monkeypatch.setattr(rate_limit, "time", SimpleNamespace(time=lambda: 120.0))
    with TestClient(app) as client:
        first = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        second = client.post("/auth/ad/login", json={"username": "ADMIN", "password": "unused"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["Retry-After"] == "60"


def test_password_reset_revokes_only_target_sessions_and_clears_own_cookies(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch)
    with TestClient(app) as admin:
        login = {"username": "admin", "password": "admin-password-123"}
        assert admin.post("/auth/login", json=login).status_code == 200
        headers = {"X-CSRF-Token": admin.cookies["fleet_csrf"]}
        other = {"username": "other", "password": "old-password"}
        assert admin.post("/auth/register", json=other, headers=headers).status_code == 200
        # Both sessions share the app lifespan, not the browser cookie jar.
        viewer = TestClient(app)
        assert viewer.post("/auth/login", json=other).status_code == 200
        result = admin.post("/auth/reset-password", headers=headers, json={
            "username": other["username"], "password": "changed-password",
        })
        assert result.status_code == 200 and result.json()["login_required"] is False
        assert viewer.get("/auth/me").status_code == 401
        assert admin.get("/auth/me").status_code == 200

        result = admin.post("/auth/reset-password", headers=headers, json={
            "username": "admin", "password": "new-password",
        })
        assert result.status_code == 200 and result.json()["login_required"] is True
        assert "fleet_session" not in admin.cookies and "fleet_csrf" not in admin.cookies
        assert admin.get("/auth/me").status_code == 401


def test_operator_cannot_change_an_admin_account_status(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch)
    models = importlib.import_module("app.models")
    sessions = importlib.import_module("app.db").SessionLocal
    with TestClient(app) as admin:
        assert admin.post("/auth/login", json={"username": "admin", "password": "admin-password-123"}).is_success
        headers = {"X-CSRF-Token": admin.cookies["fleet_csrf"]}
        operator = {"username": "operator-account", "password": "operator-password"}
        assert admin.post("/auth/register", headers=headers, json=operator).is_success
        with sessions() as db:
            db.add(models.AppUser(username="second-admin", role="admin", password_hash="unused"))
            db.commit()
        other = TestClient(app)
        assert other.post("/auth/login", json=operator).is_success
        operator_headers = {"X-CSRF-Token": other.cookies["fleet_csrf"]}
        for action in ("delete", "activate"):
            path = f"/auth/users/second-admin/{action}"
            assert other.post(path, headers=operator_headers).status_code == 403
            assert admin.post(path, headers=headers).status_code == 200


def test_https_refresh_keeps_secure_cookies_and_limits_login_fields(monkeypatch):
    from fastapi.testclient import TestClient

    app = _create_app(monkeypatch)
    monkeypatch.delenv("UI_COOKIE_SECURE")
    with TestClient(app, base_url="https://portal.test") as client:
        for path in ("/auth/login", "/auth/ad/login"):
            invalid = client.post(path, json={"username": "x" * 513, "password": "private-value"})
            assert invalid.status_code == 422 and "private-value" not in invalid.text
        assert client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"}).is_success
        assert client.get("/auth/me").status_code == 200
        assert {cookie.name for cookie in client.cookies.jar if cookie.secure} == {"fleet_session", "fleet_csrf"}
