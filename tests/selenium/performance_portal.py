"""Run only the real feed scheduler and UI in a disposable portal container."""

import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets

import uvicorn
from cryptography.fernet import Fernet

os.environ.update(
    DATABASE_URL="sqlite+pysqlite:////tmp/selenium-performance.sqlite3",
    MFA_ENCRYPTION_KEY=Fernet.generate_key().decode(),
    CVE_SYNC_ENABLED="true",
    CVE_SYNC_EXTERNAL="true",
)

from app.app_factory import create_app
from app.db import SessionLocal, engine
from app.models import AppUser, Base, Host
from app.routers.auth import pwd_context
from app.services import portal_worker
from app.services.mfa import encrypt_secret

Base.metadata.create_all(engine)
password = secrets.token_urlsafe(24)
secret = base64.b32encode(secrets.token_bytes(20)).decode()
os.umask(0o077)
Path("/tmp/selenium-login").write_text(password + "\n" + secret)
with SessionLocal.begin() as db:
    db.add(AppUser(username="performance-test", role="admin", password_hash=pwd_context.hash(password),
                   mfa_enabled=True, totp_secret_enc=encrypt_secret(secret),
                   mfa_enrolled_at=datetime.now(timezone.utc)))
    db.add(Host(agent_id="fixture", hostname="fixture", os_id="ubuntu", os_version="24.04"))


async def fixture_import(db, *, releases, progress):
    # Simulate a slow feed for two UI polls. No external download or patch jobs.
    await asyncio.sleep(12)
    return {"completed": releases, "failed": [], "processed": 17, "unchanged": 0}


@asynccontextmanager
async def lifespan(app):
    stop = asyncio.Event()
    task = asyncio.create_task(portal_worker.run_scheduler(stop, initial_delay=3600, interval=43200))
    try:
        yield
    finally:
        stop.set()
        await task


portal_worker.sync_cve_definitions = fixture_import
app = create_app()
app.router.lifespan_context = lifespan
uvicorn.run(app, host="0.0.0.0", port=8000)
