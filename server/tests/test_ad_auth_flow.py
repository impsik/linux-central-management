import importlib
import sys
from types import SimpleNamespace

import pytest


def _reload_app_modules():
    for k in list(sys.modules.keys()):
        if k == "app" or k.startswith("app."):
            sys.modules.pop(k, None)


def _base_env(monkeypatch):
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))


def _login_admin(client):
    r = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
    assert r.status_code == 200, r.text
    csrf = client.cookies.get("fleet_csrf") or ""
    return {"X-CSRF-Token": csrf}


def test_admin_can_save_ad_settings_without_exposing_bind_password(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    app = importlib.import_module("app.app_factory").create_app()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        headers = _login_admin(client)
        r = client.post(
            "/auth/admin/ad-settings",
            headers=headers,
            json={
                "enabled": True,
                "server_uri": "ldaps://dc.example.local:636",
                "domain": "example.local",
                "base_dn": "DC=example,DC=local",
                "bind_dn": "CN=fleet-bind,DC=example,DC=local",
                "bind_password": "secret-bind-password",
                "user_filter": "(sAMAccountName={username})",
                "use_ssl": True,
                "role": "operator",
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["enabled"] is True
        assert r.json()["bind_password_set"] is True

        got = client.get("/auth/admin/ad-settings")
        assert got.status_code == 200, got.text
        data = got.json()
        assert data["enabled"] is True
        assert data["bind_password_set"] is True
        assert "secret-bind-password" not in got.text


def test_ad_enabled_exposes_login_switch_state(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    app = importlib.import_module("app.app_factory").create_app()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        headers = _login_admin(client)
        r = client.post(
            "/auth/admin/ad-settings",
            headers=headers,
            json={
                "enabled": True,
                "server_uri": "ldaps://dc.example.local:636",
                "domain": "example.local",
                "base_dn": "DC=example,DC=local",
                "bind_dn": "CN=fleet-bind,DC=example,DC=local",
                "bind_password": "secret-bind-password",
                "user_filter": "(sAMAccountName={username})",
                "use_ssl": True,
                "role": "operator",
            },
        )
        assert r.status_code == 200, r.text

        info = client.get("/auth/admin-info")
        assert info.status_code == 200, info.text
        assert info.json()["ad_enabled"] is True
        assert info.json()["bootstrap_complete"] is True
        assert info.json()["admin_username"] is None
        assert info.headers["cache-control"] == "no-store"

        login_page = client.get("/login")
        assert login_page.status_code == 200, login_page.text
        assert "Use a Local User" in login_page.text
        assert "cache: 'no-store'" in login_page.text
        assert "credentials: 'same-origin'" in login_page.text
        assert "Cannot reach ${useLocalLogin ? '/auth/login' : '/auth/ad/login'}" in login_page.text


def test_admin_info_exposes_bootstrap_username_only_before_setup(monkeypatch):
    _base_env(monkeypatch)
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "")
    _reload_app_modules()

    app = importlib.import_module("app.app_factory").create_app()

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        info = client.get("/auth/admin-info")
        assert info.status_code == 200, info.text
        assert info.json()["bootstrap_complete"] is False
        assert info.json()["admin_username"] == "admin"


def test_ad_search_uses_generic_attributes_for_generic_ldap_filters(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    ad_mod = importlib.import_module("app.services.ad_auth")

    class Entry:
        entry_dn = "uid=gauss,dc=example,dc=com"
        cn = "Carl Friedrich Gauss"
        mail = "gauss@ldap.forumsys.com"

    class Conn:
        def __init__(self):
            self.entries = []
            self.searches = []
            self.result = {"result": ad_mod.RESULT_SUCCESS}

        def search(self, search_base, search_filter, attributes, size_limit):
            self.searches.append(attributes)
            if "sAMAccountName" in attributes:
                raise ad_mod.LDAPAttributeError("invalid attribute type sAMAccountName")
            self.entries = [Entry()]
            return True

    conn = Conn()
    ad_mod._search_user(conn, "dc=example,dc=com", "(uid=gauss)")

    assert conn.searches == [["*", "+"]]
    assert len(conn.entries) == 1


def test_ad_search_falls_back_for_ad_attribute_rejection(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    ad_mod = importlib.import_module("app.services.ad_auth")

    class Entry:
        entry_dn = "uid=gauss,dc=example,dc=com"
        cn = "Carl Friedrich Gauss"
        mail = "gauss@ldap.forumsys.com"

    class Conn:
        def __init__(self):
            self.entries = []
            self.searches = []
            self.result = {"result": ad_mod.RESULT_SUCCESS}

        def search(self, search_base, search_filter, attributes, size_limit):
            self.searches.append(attributes)
            if "sAMAccountName" in attributes:
                raise ad_mod.LDAPAttributeError("invalid attribute type sAMAccountName")
            self.entries = [Entry()]
            return True

    conn = Conn()
    ad_mod._search_user(conn, "dc=example,dc=com", "(sAMAccountName=gauss)")

    assert conn.searches == [
        ["distinguishedName", "displayName", "mail", "sAMAccountName", "userPrincipalName"],
        ["*", "+"],
    ]
    assert len(conn.entries) == 1


def test_ad_search_rejects_partial_result_if_directory_is_unavailable():
    ad_mod = importlib.import_module("app.services.ad_auth")
    conn = SimpleNamespace(entries=[object()], result={"result": ad_mod.RESULT_UNAVAILABLE}, search=lambda **_: True)
    with pytest.raises(RuntimeError, match="temporarily unavailable"):
        ad_mod._search_user(conn, "dc=example,dc=com", "(uid=alice)")


@pytest.mark.parametrize("verify_user", [False, True])
def test_ad_bind_reopens_after_socket_error_and_closes_connections(monkeypatch, verify_user):
    ad_mod = importlib.import_module("app.services.ad_auth")
    connections = []

    class Conn:
        def __init__(self, server, **kwargs):
            self.server = server
            self.closed = True
            connections.append(self)

        def bind(self, *, read_server_info):
            assert read_server_info is not verify_user
            if len(connections) == 1:
                raise ad_mod.LDAPSocketOpenError("connection reset")
            self.closed = False
            return True

        def unbind(self):
            self.closed = True

    monkeypatch.setattr(ad_mod, "Connection", Conn)
    monkeypatch.setattr(ad_mod, "_LDAP_RETRY_DELAY", 0)
    with ad_mod._bound_connection("ldap://dc.example.local", False, "alice", "test-password", verify_user=verify_user) as conn:
        assert not conn.closed
    assert len(connections) == 2
    assert connections[0].server is not connections[1].server
    assert all(conn.closed for conn in connections)


@pytest.mark.parametrize(
    "verify_user, outcomes, expected_error",
    [
        (True, [49], ValueError),
        (False, [49], RuntimeError),
        (True, [51, None], None),
        (True, [52, 52], RuntimeError),
    ],
)
def test_ad_bind_handles_directory_results(monkeypatch, verify_user, outcomes, expected_error):
    ad_mod = importlib.import_module("app.services.ad_auth")
    connections = []

    class Conn:
        def __init__(self, *args, **kwargs):
            self.closed = True
            self.code = outcomes[len(connections)]
            connections.append(self)

        def bind(self, **kwargs):
            self.closed = False
            self.result = {"result": self.code}
            return self.code is None

        def unbind(self):
            self.closed = True

    monkeypatch.setattr(ad_mod, "Connection", Conn)
    monkeypatch.setattr(ad_mod, "_LDAP_RETRY_DELAY", 0)
    connection = ad_mod._bound_connection("ldap://dc.example.local", False, "alice", "test-password", verify_user=verify_user)
    if expected_error is None:
        with connection:
            pass
    else:
        with pytest.raises(expected_error):
            with connection:
                pytest.fail("A failed LDAP bind must not establish an authenticated connection")
    assert len(connections) == len(outcomes)
    assert all(conn.closed for conn in connections)


def test_ad_login_auto_creates_operator_user(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    app = importlib.import_module("app.app_factory").create_app()
    auth_mod = importlib.import_module("app.routers.auth")
    ad_mod = importlib.import_module("app.services.ad_auth")

    def fake_authenticate_ad(row, username, password):
        assert row.ad_enabled is True
        assert username == "alice"
        assert password == "alice-password"
        return ad_mod.ADAuthResult(username="alice", display_name="Alice Example", email="alice@example.local")

    monkeypatch.setattr(auth_mod, "authenticate_ad", fake_authenticate_ad)

    from app.db import SessionLocal
    from app.models import AppUser
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    with TestClient(app) as client:
        headers = _login_admin(client)
        r = client.post(
            "/auth/admin/ad-settings",
            headers=headers,
            json={
                "enabled": True,
                "server_uri": "ldaps://dc.example.local:636",
                "domain": "example.local",
                "base_dn": "DC=example,DC=local",
                "bind_dn": "CN=fleet-bind,DC=example,DC=local",
                "bind_password": "secret-bind-password",
                "user_filter": "(sAMAccountName={username})",
                "use_ssl": True,
                "role": "operator",
            },
        )
        assert r.status_code == 200, r.text

        ad = client.post("/auth/ad/login", json={"username": "alice", "password": "alice-password"})
        assert ad.status_code == 200, ad.text

    with SessionLocal() as db:
        user = db.execute(select(AppUser).where(AppUser.username == "alice")).scalar_one()
        assert user.auth_provider == "ad"
        assert user.role == "operator"
        assert user.is_active is True


def test_ad_login_does_not_take_over_local_user(monkeypatch):
    _base_env(monkeypatch)
    _reload_app_modules()

    app = importlib.import_module("app.app_factory").create_app()
    auth_mod = importlib.import_module("app.routers.auth")
    ad_mod = importlib.import_module("app.services.ad_auth")

    monkeypatch.setattr(
        auth_mod,
        "authenticate_ad",
        lambda row, username, password: ad_mod.ADAuthResult(username="admin"),
    )

    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        headers = _login_admin(client)
        r = client.post(
            "/auth/admin/ad-settings",
            headers=headers,
            json={
                "enabled": True,
                "server_uri": "ldaps://dc.example.local:636",
                "domain": "example.local",
                "base_dn": "DC=example,DC=local",
                "bind_dn": "CN=fleet-bind,DC=example,DC=local",
                "bind_password": "secret-bind-password",
                "user_filter": "(sAMAccountName={username})",
                "use_ssl": True,
                "role": "operator",
            },
        )
        assert r.status_code == 200, r.text

        takeover = client.post("/auth/ad/login", json={"username": "admin", "password": "any"})
        assert takeover.status_code == 409
        assert "existing local user" in takeover.text
