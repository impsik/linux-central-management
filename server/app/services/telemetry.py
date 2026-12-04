"""Send the optional daily portal ID and registered VM count."""

import asyncio
import logging
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ..config import settings
from ..db import SessionLocal
from ..models import Host, PortalTelemetry
from .background import run_blocking

logger = logging.getLogger(__name__)


def usage_snapshot() -> dict[str, str | int]:
    with SessionLocal() as db:
        identity = db.get(PortalTelemetry, 1)
        if identity is None:
            identity = PortalTelemetry(id=1)
            db.add(identity)
            try:
                db.commit()
            except IntegrityError:
                # Another worker may have created the same singleton at startup.
                db.rollback()
                identity = db.get(PortalTelemetry, 1)
                if identity is None:
                    raise
        vm_count = db.scalar(select(func.count()).select_from(Host).where(Host.virtual_machine.is_(True)))
        return {"portal_id": str(identity.portal_id), "vm_count": int(vm_count or 0)}


def _valid_receiver(url: str) -> bool:
    try:
        receiver = urlsplit(url)
        return (receiver.scheme == "https" and bool(receiver.hostname) and bool(receiver.path)
                and receiver.username is None and not receiver.query and not receiver.fragment)
    except ValueError:
        return False


async def telemetry_loop(stop_event: asyncio.Event) -> None:
    token = settings.fleet_telemetry_token
    url = settings.fleet_telemetry_url
    if not token or not token.get_secret_value() or not _valid_receiver(url):
        logger.warning("Usage reporting requires an HTTPS receiver URL and token")
        return

    async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as client:
        while not stop_event.is_set():
            try:
                payload = await run_blocking(usage_snapshot)
                response = await client.post(url, json=payload, headers={"Authorization": f"Bearer {token.get_secret_value()}"})
                if response.status_code != 204:
                    logger.warning("Usage receiver returned HTTP %d", response.status_code)
            except Exception as error:
                logger.warning("Usage report failed (%s)", type(error).__name__)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=86400)
            except TimeoutError:
                pass
