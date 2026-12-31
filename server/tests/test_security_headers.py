import hashlib
import importlib
import re
import sys

from fastapi.testclient import TestClient


def _reload_app_modules():
    for name in list(sys.modules.keys()):
        if name == "app" or name.startswith("app."):
            sys.modules.pop(name, None)


def _boot_app(monkeypatch, *, secure=False):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("SERVER_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("BOOTSTRAP_PASSWORD", "admin-password-123")
    monkeypatch.setenv("UI_COOKIE_SECURE", "true" if secure else "false")
    monkeypatch.setenv("ALLOW_INSECURE_NO_AGENT_TOKEN", "true")
    monkeypatch.setenv("AGENT_SHARED_TOKEN", "")
    monkeypatch.setenv("DB_AUTO_CREATE_TABLES", "true")
    monkeypatch.setenv("DB_REQUIRE_MIGRATIONS_UP_TO_DATE", "false")
    monkeypatch.setenv("MFA_REQUIRE_FOR_PRIVILEGED", "false")
    _reload_app_modules()
    app_factory = importlib.import_module("app.app_factory")
    return app_factory.create_app()


def test_default_csp_blocks_script_attrs_and_framing():
    app_factory = importlib.import_module("app.app_factory")
    csp = app_factory._default_content_security_policy("test-nonce")

    assert "script-src 'self' 'nonce-test-nonce'" in csp
    assert "script-src-attr 'none'" in csp
    assert "form-action 'self'" in csp
    assert "frame-src 'none'" in csp
    assert "manifest-src 'self'" in csp
    assert "worker-src 'none'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "frame-ancestors 'none'" in csp


def test_provisioning_bearer_is_scoped_and_does_not_require_ui_cookie(monkeypatch, tmp_path):
    app = _boot_app(monkeypatch)
    from app.routers import enrollment

    token = 'provisioning-fixture-' * 3
    key_hash = hashlib.sha256(token.encode()).hexdigest()
    monkeypatch.setenv('FLEET_PUBLIC_URL', 'https://fleet.example.test')
    monkeypatch.setenv('FLEET_PROVISIONING_TOKEN_SHA256', key_hash)
    monkeypatch.setenv('FLEET_ENROLLMENT_CERT_DIR', str(tmp_path))
    monkeypatch.setattr(enrollment, 'bootstrap_source', lambda url: b'# test fixture')
    (tmp_path / 'master-ca.crt').write_text('test-ca')
    headers = {'Authorization': f'Bearer {token}'}

    with TestClient(app, base_url='https://fleet.example.test') as client:
        assert client.post(enrollment.PROVISIONING_PATH).status_code == 401
        response = client.post(enrollment.PROVISIONING_PATH, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()['user_data'].startswith('#cloud-config')
        assert client.post('/onboarding/enrollments', headers=headers).status_code == 401
        assert client.post('/agent-updates', headers=headers, json={'agent_ids': ['test']}).status_code == 401


def test_ui_response_gets_hardened_default_csp(monkeypatch):
    app = _boot_app(monkeypatch)

    with TestClient(app) as client:
        response = client.get("/login")

    assert response.status_code == 200
    csp = response.headers.get("Content-Security-Policy", "")
    assert "script-src 'self' 'nonce-" in csp
    assert "script-src-attr 'none'" in csp
    assert "form-action 'self'" in csp
    assert "frame-src 'none'" in csp
    assert "worker-src 'none'" in csp


def test_https_headers_also_cover_redirects_and_errors(monkeypatch):
    app = _boot_app(monkeypatch, secure=True)

    @app.get("/agent/test-unexpected-error")
    def unexpected_error():
        raise RuntimeError("private diagnostic")

    with TestClient(app, base_url="https://fleet.example.test:8443", raise_server_exceptions=False) as client:
        for path, status in (
            ("/login", 200),
            ("/", 302),
            ("/auth/me", 401),
            ("/assets/missing.css", 404),
            ("/agent/test-unexpected-error", 500),
        ):
            response = client.get(path, follow_redirects=False)
            assert response.status_code == status, path
            assert "private diagnostic" not in response.text
            headers = response.headers
            assert headers["Cache-Control"] == "no-store"
            assert headers["Strict-Transport-Security"] == "max-age=15552000"
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert headers["Referrer-Policy"] == "same-origin"
            assert headers["X-Frame-Options"] == "DENY"
            assert "camera=()" in headers["Permissions-Policy"]
            csp = headers["Content-Security-Policy"]
            assert "connect-src 'self' wss://fleet.example.test:8443/ws/terminal/;" in csp


def test_cache_policy_protects_session_data_and_keeps_public_assets_cacheable(monkeypatch):
    app = _boot_app(monkeypatch)
    with TestClient(app) as client:
        response = client.post("/auth/login", json={"username": "admin", "password": "admin-password-123"})
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        for path in ("/auth/me", "/terminal"):
            response = client.get(path)
            assert response.status_code == 200
            assert response.headers["Cache-Control"] == "no-store"
        for path in ("/static/js/xterm.js", "/assets/fleet-ui.css"):
            response = client.get(path)
            assert response.status_code == 200
            assert "no-store" not in response.headers.get("Cache-Control", "")


def test_console_csp_and_nonce_follow_the_current_response(monkeypatch):
    app = _boot_app(monkeypatch, secure=True)
    with TestClient(app, base_url="http://localhost:8000") as client:
        direct = client.get("/login")
        proxied = client.get("/login", headers={"X-Forwarded-Proto": "https"})
    assert "Strict-Transport-Security" not in direct.headers
    assert "Strict-Transport-Security" in proxied.headers
    nonces = set()
    for response, scheme in ((direct, "ws"), (proxied, "wss")):
        csp = response.headers["Content-Security-Policy"]
        assert f"connect-src 'self' {scheme}://localhost:8000/ws/terminal/;" in csp
        nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
        assert f'nonce="{nonce}"' in response.text
        nonces.add(nonce)
    assert len(nonces) == 2


def test_custom_csp_survives_and_invalid_authorities_are_not_copied(monkeypatch):
    custom = "default-src 'none'; frame-ancestors 'none'"
    monkeypatch.setenv("CONTENT_SECURITY_POLICY", custom)
    app = _boot_app(monkeypatch)
    with TestClient(app) as client:
        assert client.get("/login").headers["Content-Security-Policy"] == custom
    app_factory = importlib.import_module("app.app_factory")
    csp = app_factory._default_content_security_policy("test-nonce", host="invalid host")
    assert "connect-src 'self';" in csp


def test_validation_errors_keep_field_hints_without_credentials_or_exceptions(monkeypatch):
    from fastapi import HTTPException
    from pydantic import BaseModel, field_validator

    app = _boot_app(monkeypatch)

    class TestPayload(BaseModel, extra="forbid"):
        token: str

        @field_validator("token")
        @classmethod
        def validate_token(cls, value):
            raise ValueError(f"Unrecognized token {value}")

    @app.post("/agent/test-validation")
    def validate(payload: TestPayload):
        return {}

    @app.get("/agent/test-public-error")
    def public_error():
        raise HTTPException(422, "Choose at least one host")

    with TestClient(app) as client:
        missing = client.post("/auth/login", json={"password": "omitted-from-response"})
        assert missing.status_code == 422
        assert missing.json()["detail"] == [
            {"type": "missing", "loc": ["body", "username"], "msg": "Field required"}
        ]
        response = client.post("/agent/test-validation", json={"token": "private-value", "private-key": 1})
        assert response.status_code == 422
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json()["detail"] == [
            {"type": "value_error", "loc": ["body", "token"], "msg": "Check the token field."},
            {"type": "extra_forbidden", "loc": ["body"], "msg": "Unexpected field"},
        ]
        explicit = client.get("/agent/test-public-error")
        assert explicit.status_code == 422
        assert explicit.json() == {"detail": "Choose at least one host"}
