from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlencode


from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import get_current_user_from_request, require_ui_user
from ..models import AppUser
from ..version import APP_VERSION

router = APIRouter(tags=["ui"])

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"


def login_url_for_request(request: Request) -> str:
    job_id = request.query_params.get("job", "")
    if job_id and len(job_id) <= 128:
        # Only used as a same-origin RedirectResponse Location. The job ID is URL-encoded.
        # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string
        return "/login?" + urlencode({"job": job_id})
    return "/login"


def _compute_asset_version() -> str:
    """Build a stable per-process cache-busting token from template asset mtimes."""
    latest_mtime_ns = 0
    try:
        for p in TEMPLATES_DIR.glob("*"):
            if p.is_file() and p.suffix.lower() in (".js", ".css"):
                try:
                    latest_mtime_ns = max(latest_mtime_ns, int(p.stat().st_mtime_ns))
                except Exception:
                    continue
    except Exception:
        latest_mtime_ns = 0
    # Keep token short for URLs.
    return str(latest_mtime_ns or 1)


ASSET_VERSION = _compute_asset_version()


def _read_template(name: str) -> str:
    path = (TEMPLATES_DIR / name).resolve()
    # Basic safety: prevent path traversal
    if TEMPLATES_DIR not in path.parents:
        raise ValueError("Invalid template path")
    return path.read_text(encoding="utf-8", errors="ignore")


def _render_template_with_nonce(name: str, request: Request) -> str:
    html = _read_template(name)
    if name == "index.html":
        html = html.replace("__PACKAGES_CVE_FILTER__", _read_template("packages-cve-filter.html").strip())
        html = html.replace("__HOST_PATCH_PROGRESS__", _read_template("host-patch-progress.html").strip())
        html = html.replace("__REBOOT_WINDOWS__", _read_template("reboot-windows.html"))
        html = html.replace("__UPDATE_MANAGEMENT__", _read_template("update-management.html"))
        html = html.replace("__PERFORMANCE_PANEL__", _read_template("performance.html"))
        html = html.replace("__SETTINGS_ICON__", _read_template("settings-icon.svg"))
        html = html.replace("__COMPLIANCE_PANEL__", _read_template("compliance.html"))
        html = html.replace("__CVE_WATCHLIST_PANEL__", _read_template("cve-watchlist.html").strip())
    html = html.replace("__ASSET_VERSION__", ASSET_VERSION)
    html = html.replace("__APP_VERSION__", APP_VERSION)
    nonce = getattr(getattr(request, "state", None), "csp_nonce", None)
    if nonce:
        return html.replace("__CSP_NONCE__", str(nonce))
    return html.replace(' nonce="__CSP_NONCE__"', "")


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return HTMLResponse(
        content=_render_template_with_nonce("login.html", request),
        headers={"Cache-Control": "no-store"},
    )


# Only publish scripts/styles referenced by the portal shells. The template
# directory also contains enrollment helpers and private HTML fragments.
_PUBLIC_ASSETS = frozenset(
    filename
    for shell in ("index.html", "login.html", "terminal_popup.html", "performance.html", "update-management.html")
    for filename in re.findall(r"""(?:href|src)=["']/assets/([a-zA-Z0-9_-]+\.(?:css|js))[?"']""", _read_template(shell))
) | {
    "fleet-console-licenses.txt",
    "fleet-ui-v2.css",  # Attached dynamically by fleet-theme-bootstrap.js.
}
_STATIC_ASSETS = frozenset({"css/xterm.css", "js/xterm.js", "js/xterm-addon-fit.js"})
STATIC_DIR = TEMPLATES_DIR.parent / "static"


def _asset(root: Path, allowed: frozenset[str], name: str) -> FileResponse:
    if name not in allowed:
        raise HTTPException(status_code=404, detail="Asset not found")
    path = root / name
    if not path.is_file() or path.resolve() != path:
        raise HTTPException(status_code=404, detail="Asset not found")
    media_type = {".css": "text/css", ".js": "application/javascript", ".txt": "text/plain"}[path.suffix]
    return FileResponse(path, media_type=media_type)


@router.get("/assets/{asset_path:path}")
def ui_asset_file(asset_path: str):
    return _asset(TEMPLATES_DIR, _PUBLIC_ASSETS, asset_path)


@router.api_route("/static/{path:path}", methods=["GET", "HEAD"], name="static", include_in_schema=False)
def static_asset_file(path: str):
    return _asset(STATIC_DIR, _STATIC_ASSETS, path)


@router.get("/terminal", response_class=HTMLResponse)
def terminal_popup_page(request: Request, user: AppUser = Depends(require_ui_user)):
    return _render_template_with_nonce("terminal_popup.html", request)


@router.get("/", response_class=HTMLResponse)
def ui(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_from_request(request, db)
    if not user:
        return RedirectResponse(url=login_url_for_request(request), status_code=302)

    # Avoid caching during rapid UI iteration; otherwise browsers may keep old JS.
    return HTMLResponse(
        content=_render_template_with_nonce("index.html", request),
        headers={"Cache-Control": "no-store"},
    )
