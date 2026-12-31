"""Public client assets must not expose other files shipped with the portal."""

from pathlib import Path
import re

from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_all_shell_assets_are_explicit_and_have_browser_mime_types():
    from app.routers import ui

    app = FastAPI()
    app.include_router(ui.router)
    files = set()
    # Include links created by scripts and styles loaded through CSS @import.
    for template in ui.TEMPLATES_DIR.iterdir():
        if template.suffix in {".html", ".js", ".css"}:
            files.update(re.findall(r"""/(?:assets|static)/[\w./-]+""", template.read_text()))
    assert "/assets/fleet-app.js" in files and "/static/js/xterm.js" in files
    assert "/assets/fleet-ui-v2.css" in files
    with TestClient(app) as client:
        for path in sorted(files):
            if path == "/assets/fleet-console-bcrypt.js" and not (ui.TEMPLATES_DIR / Path(path).name).exists():
                # Bundled by the Docker build.
                assert Path(path).name in ui._PUBLIC_ASSETS
                continue
            response = client.get(path)
            assert response.status_code == 200, path
            expected = "text/css" if path.endswith(".css") else "application/javascript"
            assert response.headers["content-type"].startswith(expected), path
        assert client.head("/static/js/xterm.js").status_code == 200


def test_only_public_files_are_served(tmp_path, monkeypatch):
    from app.routers import ui

    monkeypatch.setattr(ui, "TEMPLATES_DIR", tmp_path)
    monkeypatch.setattr(ui, "STATIC_DIR", tmp_path)
    app = FastAPI()
    app.include_router(ui.router)
    private = ["index.html", "join-node.py", "config.js", "test.css", "backup.sql", ".env", "app.js.map"]
    for name in private:
        (tmp_path / name).write_text("private")
    (tmp_path / "fleet-app.js").symlink_to(tmp_path / "config.js")
    with TestClient(app) as client:
        for prefix in ("/assets/", "/static/"):
            for name in private + ["fleet-app.js"]:
                response = client.get(prefix + name)
                assert response.status_code == 404
                assert "private" not in response.text


def test_http_access_log_keeps_path_and_status_only():
    import logging
    from app.main import _AccessLogPathFilter

    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("client", "GET", "/auth/oidc/callback?code=example&state=state", "1.1", 302), None)
    assert _AccessLogPathFilter().filter(record)
    assert record.getMessage() == 'client - "GET /auth/oidc/callback HTTP/1.1" 302'
