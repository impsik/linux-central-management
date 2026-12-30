from __future__ import annotations

import logging
import re
import secrets
import ipaddress
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy import delete, inspect, select, text
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
# NOTE: DB schema should be managed by Alembic in production.

from .db import Base, SessionLocal, engine
from .deps import sha256_hex
from .routers import baseline, update_management
from .routers import agent, agent_releases, ansible, approvals, audit, auth, backup_verification, cronjobs, cve_patch_policy, dashboard, hosts, jobs, maintenance_windows, migrations, mfa, onboarding, enrollment, patching, reports, reports_html, search, sshkeys, terminal_ws, ui

logger = logging.getLogger(__name__)


_PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "change-me-long-random",
    "change-me-agent-token",
    "change-me-terminal-token",
    "fleet",
    "password",
    "admin",
    "token",
}


def _is_placeholder_secret(value: str | None) -> bool:
    v = (value or "").strip().lower()
    return v in _PLACEHOLDER_VALUES or v.startswith("change-me")


def _is_loopback_bind_host(value: str | None) -> bool:
    host = (value or "").strip().lower()
    if host in {"localhost", "testclient"}:
        return True
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_non_local_deployment() -> bool:
    """Best-effort detector for non-local deployments.

    Signals considered non-local:
    - ALLOW_INSECURE_NO_AGENT_TOKEN is false
    - otherwise, DATABASE_URL host is not localhost/loopback

    Important: explicit insecure dev/LAN mode must win, even when running
    through Docker Compose where the DB host is typically `db` rather than a
    loopback hostname. That mode is intentionally used for HTTP-only LAN test
    deployments.
    """
    from urllib.parse import urlparse

    from .config import settings

    if bool(getattr(settings, "allow_insecure_no_agent_token", False)):
        return False

    db_url = str(getattr(settings, "database_url", "") or "")
    try:
        parsed = urlparse(db_url)
        host = (parsed.hostname or "").lower()
    except Exception:
        host = ""

    local_hosts = {"", "localhost", "127.0.0.1", "::1"}
    return host not in local_hosts


def _enforce_non_local_security_guardrails() -> None:
    from urllib.parse import urlparse

    from .config import settings

    if not _is_non_local_deployment():
        return

    failures: list[str] = []

    if _is_placeholder_secret(getattr(settings, "bootstrap_password", None)):
        failures.append("BOOTSTRAP_PASSWORD is missing or placeholder")

    if _is_placeholder_secret(getattr(settings, "agent_shared_token", None)):
        failures.append("AGENT_SHARED_TOKEN is missing or placeholder")

    if bool(getattr(settings, "mfa_require_for_privileged", True)) and _is_placeholder_secret(
        getattr(settings, "mfa_encryption_key", None)
    ):
        failures.append("MFA_ENCRYPTION_KEY is required (and must be non-placeholder) when MFA is enabled")

    if not bool(getattr(settings, "ui_cookie_secure", False)):
        failures.append("UI_COOKIE_SECURE must be true in non-local deployments")

    if bool(getattr(settings, "db_auto_create_tables", True)):
        failures.append("DB_AUTO_CREATE_TABLES must be false in non-local deployments")

    try:
        parsed_db = urlparse(str(getattr(settings, "database_url", "") or ""))
        db_password = parsed_db.password
    except Exception:
        db_password = None
    if _is_placeholder_secret(db_password):
        failures.append("DATABASE_URL password is missing or placeholder")

    terminal_token = getattr(settings, "agent_terminal_token", None)
    terminal_scheme = str(getattr(settings, "agent_terminal_scheme", "ws") or "ws").lower()
    if terminal_token:
        if _is_placeholder_secret(terminal_token):
            failures.append("AGENT_TERMINAL_TOKEN is placeholder")
        if terminal_scheme != "wss":
            failures.append("AGENT_TERMINAL_SCHEME must be 'wss' when terminal proxy is enabled")

    if failures:
        raise RuntimeError("Startup blocked by production guardrails: " + "; ".join(failures))


def _default_content_security_policy(nonce: str, *, host: str = "", https: bool = True) -> str:
    # Some browsers do not match WebSockets against 'self'. Allow only the
    # Console's own authority, never a general ws: or wss: source.
    connect = "'self'"
    if re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?", host):
        connect += f" {'wss' if https else 'ws'}://{host}/ws/terminal/"
    return (
        "default-src 'self'; "
        "script-src 'self' 'nonce-" + str(nonce) + "'; "
        "script-src-attr 'none'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        f"connect-src {connect}; "
        "form-action 'self'; "
        "frame-src 'none'; "
        "manifest-src 'self'; "
        "worker-src 'none'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )


# Validation errors can include the entire request, arbitrary dictionary
# keys and exception text containing submitted values. Use fixed messages.
_VALIDATION_MESSAGES = {
    "missing": "Field required",
    "json_invalid": "Invalid JSON",
    "extra_forbidden": "Unexpected field",
    "string_type": "Expected text",
    "string_too_long": "Text is too long",
    "string_too_short": "Text is too short",
    "string_pattern_mismatch": "Invalid format",
    "int_type": "Expected an integer",
    "int_parsing": "Expected an integer",
    "bool_type": "Expected true or false",
    "literal_error": "Select an allowed value",
    "value_error": "Invalid value",
}


def _public_validation_errors(request: Request, exc: RequestValidationError) -> list[dict]:
    # Only include declared top-level fields. Nested keys may be user input.
    field = getattr(request.scope.get("route"), "body_field", None)
    body_fields = getattr(field.field_info.annotation, "model_fields", {}) if field else {}
    detail = []
    for error in exc.errors():
        kind = error["type"] if error.get("type") in _VALIDATION_MESSAGES else "value_error"
        loc = error.get("loc", ())
        if not loc or loc[0] not in ("path", "query", "header", "cookie", "body"):
            path = []
        elif kind == "extra_forbidden" or (loc[0] == "body" and (len(loc) < 2 or loc[1] not in body_fields)):
            path = [loc[0]]
        else:
            path = list(loc[:2])
        message = _VALIDATION_MESSAGES[kind]
        if kind == "value_error" and len(path) == 2 and path[0] == "body":
            message = f"Check the {path[1].replace('_', ' ')} field."
        detail.append({"type": kind, "loc": path, "msg": message})
    return detail


def _startup() -> None:
    from .config import settings

    # Security guardrail: require AGENT_SHARED_TOKEN unless explicitly running insecure loopback-only dev/test mode.
    if not getattr(settings, "agent_shared_token", None):
        insecure_no_token = bool(getattr(settings, "allow_insecure_no_agent_token", False))
        bind_host = getattr(settings, "server_bind_host", None)
        if insecure_no_token and _is_loopback_bind_host(bind_host):
            pass
        else:
            bind_detail = f" SERVER_BIND_HOST={bind_host!r} is not loopback." if insecure_no_token else ""
            raise RuntimeError(
                "AGENT_SHARED_TOKEN is required to start the server. "
                "ALLOW_INSECURE_NO_AGENT_TOKEN only permits loopback/test-client agent calls."
                + bind_detail
            )

    # OIDC config sanity checks (enabled path only)
    if bool(getattr(settings, "auth_oidc_enabled", False)):
        missing = []
        for name in ("auth_oidc_issuer", "auth_oidc_client_id", "auth_oidc_client_secret", "auth_oidc_redirect_uri"):
            if not (getattr(settings, name, None) or "").strip():
                missing.append(name.upper())
        if missing:
            raise RuntimeError(f"OIDC is enabled but missing required settings: {', '.join(missing)}")

    _enforce_non_local_security_guardrails()

    if bool(getattr(settings, "db_auto_create_tables", True)):
        import app.models  # ensure all model tables are registered in Base.metadata before create_all()

        Base.metadata.create_all(bind=engine)
        logger.info("DB auto-create enabled: ensured database tables exist")

        # Lightweight schema backfill for older MVP databases when Alembic wasn't applied.
        # Keeps live instances bootable during upgrades; no destructive changes.
        try:
            insp = inspect(engine)
            app_user_cols = {c.get("name") for c in insp.get_columns("app_users")}
            app_session_cols = {c.get("name") for c in insp.get_columns("app_sessions")}
            app_saved_views_cols = set()
            try:
                app_saved_views_cols = {c.get("name") for c in insp.get_columns("app_saved_views")}
            except Exception:
                app_saved_views_cols = set()
            has_app_auth_settings = False
            try:
                has_app_auth_settings = insp.has_table("app_auth_settings")
            except Exception:
                has_app_auth_settings = False
            ssh_deploy_cols = set()
            try:
                ssh_deploy_cols = {c.get("name") for c in insp.get_columns("ssh_key_deployment_requests")}
            except Exception:
                ssh_deploy_cols = set()
            job_run_cols = set()
            try:
                job_run_cols = {c.get("name") for c in insp.get_columns("job_runs")}
            except Exception:
                job_run_cols = set()
            cve_definition_cols = set()
            try:
                cve_definition_cols = {c.get("name") for c in insp.get_columns("cve_definitions")}
            except Exception:
                cve_definition_cols = set()
            cve_package_cols = set()
            try:
                cve_package_cols = {c.get("name") for c in insp.get_columns("cve_packages")}
            except Exception:
                cve_package_cols = set()

            dialect = engine.dialect.name
            stmts: list[str] = []
            if "mfa_enabled" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT false")
            if "totp_secret_enc" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN totp_secret_enc TEXT")
            if "totp_secret_pending_enc" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN totp_secret_pending_enc TEXT")
            if "mfa_enrolled_at" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN mfa_enrolled_at TIMESTAMP WITH TIME ZONE")
            if "mfa_pending_at" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN mfa_pending_at TIMESTAMP WITH TIME ZONE")
            if "recovery_codes" not in app_user_cols:
                if dialect == "postgresql":
                    stmts.append("ALTER TABLE app_users ADD COLUMN recovery_codes JSONB NOT NULL DEFAULT '[]'::jsonb")
                else:
                    stmts.append("ALTER TABLE app_users ADD COLUMN recovery_codes JSON NOT NULL DEFAULT '[]'")
            if "auth_provider" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local'")
            if "oidc_issuer" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN oidc_issuer TEXT")
            if "oidc_subject" not in app_user_cols:
                stmts.append("ALTER TABLE app_users ADD COLUMN oidc_subject TEXT")
            if "mfa_verified_at" not in app_session_cols:
                stmts.append("ALTER TABLE app_sessions ADD COLUMN mfa_verified_at TIMESTAMP WITH TIME ZONE")
            if app_saved_views_cols and "is_shared" not in app_saved_views_cols:
                stmts.append("ALTER TABLE app_saved_views ADD COLUMN is_shared BOOLEAN NOT NULL DEFAULT false")
            if app_saved_views_cols and "is_default_startup" not in app_saved_views_cols:
                stmts.append("ALTER TABLE app_saved_views ADD COLUMN is_default_startup BOOLEAN NOT NULL DEFAULT false")
            if ssh_deploy_cols and "sudo_profile" not in ssh_deploy_cols:
                stmts.append("ALTER TABLE ssh_key_deployment_requests ADD COLUMN sudo_profile TEXT NOT NULL DEFAULT 'B'")
            if job_run_cols and "job_nonce" not in job_run_cols:
                stmts.append("ALTER TABLE job_runs ADD COLUMN job_nonce TEXT")
            if job_run_cols and "retry_count" not in job_run_cols:
                stmts.append("ALTER TABLE job_runs ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0")
            host_cols = {c.get("name") for c in insp.get_columns("hosts")}
            if "agent_version" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN agent_version TEXT")
            if "agent_update_key" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN agent_update_key VARCHAR(64)")
            if "agent_token_hash" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN agent_token_hash TEXT")
            if "reboot_required_since" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN reboot_required_since TIMESTAMP WITH TIME ZONE")
            if "package_updates_checked_at" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN package_updates_checked_at TIMESTAMP WITH TIME ZONE")
            if "reboot_checked_at" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN reboot_checked_at TIMESTAMP WITH TIME ZONE")
            if "reboot_status_known" not in host_cols:
                stmts.append("ALTER TABLE hosts ADD COLUMN reboot_status_known BOOLEAN NOT NULL DEFAULT false")
            if cve_definition_cols and "severity" not in cve_definition_cols:
                stmts.append("ALTER TABLE cve_definitions ADD COLUMN severity TEXT")
            if cve_package_cols and "severity" not in cve_package_cols:
                stmts.append("ALTER TABLE cve_packages ADD COLUMN severity TEXT")

            if stmts:
                with engine.begin() as conn:
                    for sql in stmts:
                        conn.execute(text(sql))
                logger.warning("Applied legacy schema backfill (%s statements)", len(stmts))
            if not has_app_auth_settings:
                Base.metadata.tables["app_auth_settings"].create(bind=engine, checkfirst=True)
        except Exception:
            logger.exception("Legacy MFA schema backfill failed")

        # NOTE: legacy runtime migrations removed; use Alembic.
    else:
        logger.info("DB auto-create disabled: expecting schema to be managed by Alembic")
        if bool(getattr(settings, "db_require_migrations_up_to_date", True)):
            try:
                from .services.migrations_check import assert_db_up_to_date

                assert_db_up_to_date(engine)
                logger.info("Alembic migration status OK (DB is at head)")
            except Exception:
                # Fail fast to avoid confusing runtime errors.
                raise

    # Optional hard reset of UI sessions on each startup.
    # Useful for environments where restart should force everyone to re-login.
    if bool(getattr(settings, "ui_revoke_all_sessions_on_startup", False)):
        from .models import AppSession

        db = SessionLocal()
        try:
            deleted_count = db.execute(delete(AppSession)).rowcount or 0
            db.commit()
            logger.warning("Revoked all UI sessions on startup (deleted=%s)", deleted_count)
        except Exception:
            logger.exception("Failed to revoke UI sessions on startup")
            db.rollback()
        finally:
            db.close()

    # Seed initial UI user (configurable via env)
    from passlib.context import CryptContext
    from sqlalchemy import select

    from .config import settings
    from .models import AppUser

    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    username = getattr(settings, "bootstrap_username", None) or "admin"
    password = getattr(settings, "bootstrap_password", None)
    if not password:
        logger.warning(
            "BOOTSTRAP_PASSWORD not set; not seeding initial UI user password. "
            "Set BOOTSTRAP_PASSWORD to enable initial user creation."
        )
        return

    db = SessionLocal()
    try:
        existing = db.execute(select(AppUser).where(AppUser.username == username)).scalar_one_or_none()
        if not existing:
            db.add(AppUser(username=username, password_hash=pwd_context.hash(password), auth_provider="local", role="admin", is_active=True))
            db.commit()
            logger.info(f"Seeded initial UI user '{username}'")
    except Exception as e:
        logger.error(f"Failed to seed initial UI user: {e}", exc_info=True)
        db.rollback()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    from .config import settings

    _startup()

    # Background patch campaign dispatcher (best-effort)
    import asyncio

    from .services.patching import campaign_loop

    stop_event = asyncio.Event()
    task = asyncio.create_task(campaign_loop(stop_event))

    # Background cronjob dispatcher (one-shot scheduled jobs)
    try:
        from .services.cronjobs import cronjob_loop

        task2 = asyncio.create_task(cronjob_loop(stop_event))
        logger.info('Started cronjob dispatcher loop')
    except Exception:
        logger.exception('Failed to start cronjob dispatcher loop')

    # Background metrics refresher (keeps cached disk/load fresh)
    try:
        from .services.metrics_refresh import metrics_refresh_loop

        task3 = asyncio.create_task(metrics_refresh_loop(stop_event))
        logger.info('Started metrics refresh loop')
    except Exception:
        logger.exception('Failed to start metrics refresh loop')
        task3 = None

    # Background CVE sync loop
    if settings.cve_sync_external:
        task4 = None  # The separate worker owns the schedule.
    elif settings.cve_sync_enabled:
        try:
            from .services.cve_sync import cve_sync_loop
            task4 = asyncio.create_task(cve_sync_loop(stop_event))
            logger.info('Started CVE sync loop')
        except Exception:
            logger.exception('Failed to start CVE sync loop')
            task4 = None
    else:
        logger.info('CVE sync loop disabled by configuration')
        task4 = None

    watch_task = None
    policy_task = None
    digest_task = None
    intel_task = None
    if settings.policy_public_feeds and settings.cve_patch_policy_scan_seconds > 0:
        from .services.policy_intelligence import intelligence_loop
        intel_task = asyncio.create_task(intelligence_loop(stop_event))
    if settings.cve_patch_policy_scan_seconds > 0:
        from .services.cve_watch import watch_loop
        watch_task = asyncio.create_task(watch_loop(stop_event))
        from .services.cve_patch_policy import policy_loop
        policy_task = asyncio.create_task(policy_loop(stop_event, settings.cve_patch_policy_scan_seconds))
        from .services.policy_digest import digest_loop
        digest_task = asyncio.create_task(digest_loop(stop_event))

    # Background hourly CVE report loop
    if settings.cve_reporting_enabled and settings.cve_report_recipient:
        try:
            from .services.cve_reporting import cve_reporting_loop
            task5 = asyncio.create_task(cve_reporting_loop(stop_event))
            logger.info('Started CVE reporting loop')
        except Exception:
            logger.exception('Failed to start CVE reporting loop')
            task5 = None
    else:
        logger.info('CVE reporting loop disabled by configuration')
        task5 = None

    # Bound automatic metrics job history independently of interactive requests.
    from .services.job_retention import job_retention_loop
    retention_task = asyncio.create_task(job_retention_loop(stop_event))
    from .services.baseline import monitor
    baseline_task = asyncio.create_task(monitor(stop_event))

    telemetry_task = None
    if settings.fleet_telemetry_enabled:
        from .services.telemetry import telemetry_loop
        telemetry_task = asyncio.create_task(telemetry_loop(stop_event))

    try:
        yield
    finally:
        stop_event.set()
        tasks = [task, retention_task, baseline_task]
        if digest_task is not None:
            tasks.append(digest_task)
        if intel_task is not None:
            tasks.append(intel_task)
        if watch_task is not None:
            tasks.append(watch_task)
        if policy_task is not None:
            tasks.append(policy_task)
        if telemetry_task is not None:
            tasks.append(telemetry_task)
        try:
            if task2:
                tasks.append(task2)
        except Exception:
            pass
        try:
            if task3:
                tasks.append(task3)
        except Exception:
            pass
        try:
            if task4:
                tasks.append(task4)
        except Exception:
            pass
        try:
            if task5:
                tasks.append(task5)
        except Exception:
            pass

        for t in tasks:
            try:
                t.cancel()
            except Exception:
                pass

        import asyncio
        await asyncio.gather(*tasks, return_exceptions=True)


@dataclass(frozen=True)
class _UIAuthState:
    role: str
    mfa_enabled: bool
    mfa_verified: bool
    session_expires: datetime


def _resolve_ui_auth_state(token: str | None) -> _UIAuthState | None:
    """Read authentication in a worker, returning no session-bound ORM objects."""
    if not token:
        return None
    from .models import AppSession, AppUser

    with SessionLocal() as db:
        row = db.execute(
            select(AppUser.role, AppUser.mfa_enabled, AppSession.mfa_verified_at, AppSession.expires_at)
            .select_from(AppSession)
            .join(AppUser, AppUser.id == AppSession.user_id)
            .where(
                AppSession.token_sha256 == sha256_hex(token),
                AppSession.expires_at > datetime.now(timezone.utc),
                AppUser.is_active.is_(True),
            )
        ).one_or_none()
        if row is None:
            return None
        return _UIAuthState(
            role=(row.role or "operator").lower(),
            mfa_enabled=bool(row.mfa_enabled),
            mfa_verified=row.mfa_verified_at is not None,
            session_expires=row.expires_at,
        )


def create_app() -> FastAPI:
    app = FastAPI(title="Fleet Ubuntu MVP", lifespan=lifespan)

    # CORS for separate-origin frontend. Off by default.
    from .config import settings

    if settings.cors_allow_origins or settings.cors_allow_origin_regex:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allow_origins,
            allow_origin_regex=settings.cors_allow_origin_regex,
            allow_methods=settings.cors_allow_methods,
            allow_headers=settings.cors_allow_headers,
            allow_credentials=bool(settings.cors_allow_credentials),
        )

    # Configure logging (keep MVP simple)
    # INFO request URLs can contain webhook tokens or advisory queries.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        # Agent and provisioning handlers enforce their own header authentication.
        path = request.url.path or ""
        if request.method == "POST" and path in (enrollment.PROVISIONING_PATH, "/dashboard/recovery-worker"):
            return await call_next(request)
        if path.startswith("/agent/") or path.startswith("/patching/cve/") or path in ("/health", "/login"):
            return await call_next(request)

        # Only the sign-in flow, session introspection and logout may precede
        # MFA. /auth/me and /auth/mfa/verify validate their own sessions.
        # All account management and saved-view routes use the usual gate.
        if path in {
            "/auth/login", "/auth/ad/login", "/auth/admin-info", "/auth/oidc/login",
            "/auth/oidc/callback", "/auth/me", "/auth/mfa/verify", "/auth/logout",
        }:
            return await call_next(request)

        # Allow unauthenticated UI shell assets and websocket upgrade endpoints.
        if path.startswith("/assets/") or path.startswith("/static/"):
            return await call_next(request)

        # Allow unauthenticated access to websocket upgrade endpoints via their own handlers
        if path.startswith("/ws/"):
            return await call_next(request)

        from .services.background import run_blocking

        token = request.cookies.get("fleet_session")
        auth_state = await run_blocking(_resolve_ui_auth_state, token)
        if auth_state is None:
            if path == "/":
                return RedirectResponse(url=ui.login_url_for_request(request), status_code=302)
            return JSONResponse(status_code=401, content={"detail": "Not authenticated"})

        # The auth worker has closed its transaction before downstream handlers
        # can wait for a body, another connection, or an asynchronous operation.
        require_mfa = bool(getattr(settings, "mfa_require_for_privileged", True)) and auth_state.role in ("admin", "operator")
        if require_mfa:
            # Keep the authenticated shell accessible for MFA enrollment.
            if path in ("/", "/terminal"):
                return await call_next(request)
            if not auth_state.mfa_enabled:
                if path in ("/auth/mfa/enroll/start", "/auth/mfa/enroll/confirm"):
                    return await call_next(request)
                return JSONResponse(status_code=403, content={"detail": "MFA enrollment required"})
            if not auth_state.mfa_verified:
                return JSONResponse(status_code=403, content={"detail": "MFA verification required"})

        # Auth handlers own their cookies, including session invalidation.
        if path.startswith("/auth/"):
            return await call_next(request)
        response = await call_next(request)

        # Refresh idle cookies using immutable auth data; no DB transaction is
        # held while the endpoint runs, and no ORM objects cross thread borders.
        from .deps import CSRF_COOKIE
        from .routers.auth import _set_auth_cookies

        _set_auth_cookies(
            response,
            token=token,
            session_expires=auth_state.session_expires,
            csrf=(request.cookies.get(CSRF_COOKIE) or None),
            request=request,
        )
        return response

    @app.middleware("http")
    async def csrf_middleware(request: Request, call_next):
        """CSRF protection for cookie-authenticated requests.

        Double-submit cookie: require X-CSRF-Token to match fleet_csrf cookie
        on state-changing requests.
        """

        from .deps import CSRF_COOKIE, SESSION_COOKIE

        path = request.url.path or ""
        method = (request.method or "GET").upper()

        # Exemptions:
        # - agent endpoints use header token auth
        # - health check
        # - websockets
        # - login (no session yet)
        # - logout (safe to allow without CSRF to prevent MFA lock-in loops)
        if method == "POST" and path == enrollment.PROVISIONING_PATH:
            return await call_next(request)
        if path.startswith("/agent/") or path == "/health" or path.startswith("/ws/") or path in ("/auth/login", "/auth/ad/login", "/auth/logout"):
            return await call_next(request)

        if method in ("GET", "HEAD", "OPTIONS"):
            return await call_next(request)

        # Only enforce if a session cookie is present (UI auth uses cookies).
        if request.cookies.get(SESSION_COOKIE):
            csrf_cookie = request.cookies.get(CSRF_COOKIE)
            csrf_header = request.headers.get("X-CSRF-Token")
            if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header:
                return JSONResponse(status_code=403, content={"detail": "CSRF token missing or invalid"})

        return await call_next(request)

    def secure_response(request: Request, resp: Response) -> Response:
        # Keep browser caching for public scripts, styles and fonts. Session
        # data, enrollment credentials, reports and errors must not be stored.
        public_asset = (
            request.method in ("GET", "HEAD")
            and request.scope["path"].startswith(("/assets/", "/static/"))
            and resp.status_code in (200, 206, 304)
            and "set-cookie" not in resp.headers
        )
        if not public_asset:
            resp.headers["Cache-Control"] = "no-store"

        if not settings.security_headers_enabled:
            return resp

        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        resp.headers.setdefault("X-Frame-Options", "DENY")

        xfp = request.headers.get("x-forwarded-proto", "").lower()
        is_https = request.scope.get("scheme") == "https" or xfp == "https"
        if is_https and settings.ui_cookie_secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=15552000")

        if "Content-Security-Policy" not in resp.headers:
            resp.headers["Content-Security-Policy"] = settings.content_security_policy or _default_content_security_policy(
                request.state.csp_nonce, host=request.headers.get("host", ""), https=is_https
            )
        return resp

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        request.state.csp_nonce = secrets.token_urlsafe(16)
        return secure_response(request, await call_next(request))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": _public_validation_errors(request, exc)})

    @app.exception_handler(500)
    async def server_error(request: Request, exc: Exception):
        # Starlette generates unhandled errors outside the HTTP middleware.
        return secure_response(request, PlainTextResponse("Internal Server Error", status_code=500))

    # Routers
    app.include_router(ui.router)
    app.include_router(baseline.router)
    app.include_router(update_management.router)
    app.include_router(onboarding.router)
    app.include_router(enrollment.router)
    app.include_router(agent_releases.router)
    app.include_router(auth.router)
    app.include_router(mfa.router)
    app.include_router(approvals.router)
    app.include_router(audit.router)
    app.include_router(agent.router)
    app.include_router(dashboard.router)
    app.include_router(cronjobs.router)
    from .routers import cve_watch
    from .routers import reboots
    app.include_router(reboots.router)
    app.include_router(cve_watch.router)
    app.include_router(cve_patch_policy.router)
    app.include_router(sshkeys.router)
    app.include_router(hosts.router)
    app.include_router(reports.router)
    app.include_router(reports_html.router)
    app.include_router(jobs.router)
    app.include_router(ansible.router)
    app.include_router(maintenance_windows.router)
    from .config import settings
    if bool(getattr(settings, "admin_enable_migrations_endpoint", False)):
        app.include_router(migrations.router)
    app.include_router(search.router)
    app.include_router(patching.router)
    app.include_router(backup_verification.router)
    app.include_router(terminal_ws.router)

    # Simple health endpoint
    @app.get("/health")
    def health():
        return {"ok": True, "service": "fleet-server", "ts": datetime.now(timezone.utc).isoformat()}

    return app
