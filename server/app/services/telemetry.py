"""Report the daily portal ID and registered VM count."""

import asyncio
import logging
import time
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from ..config import DEFAULT_TELEMETRY_URL, settings
from ..db import SessionLocal
from ..models import Host, PortalTelemetry
from .background import run_blocking

logger = logging.getLogger(__name__)
REPORT_INTERVAL_SECONDS = 24 * 60 * 60


def claim_usage_report(now: int) -> tuple[dict[str, str | int] | None, int]:
    with SessionLocal() as db:
        if db.get(PortalTelemetry, 1) is None:
            db.add(PortalTelemetry(id=1))
            try:
                db.commit()
            except IntegrityError:
                # Another worker may have created the same singleton at startup.
                db.rollback()

        # Claim before making the request. The stored slot also covers restarts
        # and HTTP failures where the receiver may have accepted the report.
        portal_id = db.execute(
            update(PortalTelemetry)
            .where(PortalTelemetry.id == 1, PortalTelemetry.next_report_at <= now)
            .values(next_report_at=now + REPORT_INTERVAL_SECONDS)
            .returning(PortalTelemetry.portal_id)
        ).scalar_one_or_none()
        if portal_id is None:
            next_report_at = db.scalar(select(PortalTelemetry.next_report_at).where(PortalTelemetry.id == 1))
            return None, max(1, min(REPORT_INTERVAL_SECONDS, next_report_at - now))

        vm_count = db.scalar(select(func.count()).select_from(Host).where(Host.virtual_machine.is_(True)))
        db.commit()
        return {"portal_id": str(portal_id), "vm_count": int(vm_count or 0)}, REPORT_INTERVAL_SECONDS


def _valid_receiver(url: str) -> bool:
    try:
        receiver = urlsplit(url)
        return (receiver.scheme == "https" and bool(receiver.hostname) and bool(receiver.path)
                and receiver.username is None and not receiver.query and not receiver.fragment)
    except ValueError:
        return False


async def telemetry_loop(stop_event: asyncio.Event) -> None:
    url = settings.fleet_telemetry_url or DEFAULT_TELEMETRY_URL
    if not _valid_receiver(url):
        logger.warning("Usage reporting requires an HTTPS receiver URL")
        return

    headers = {"User-Agent": "Linux-Guardian-Telemetry"}
    token = settings.fleet_telemetry_token
    if url != DEFAULT_TELEMETRY_URL and token and token.get_secret_value():
        headers["Authorization"] = f"Bearer {token.get_secret_value()}"
    async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False, headers=headers) as client:
        while not stop_event.is_set():
            delay = 300
            try:
                payload, delay = await run_blocking(claim_usage_report, int(time.time()))
                if payload is not None:
                    response = await client.post(url, json=payload)
                    if response.status_code != 204:
                        logger.warning("Usage receiver returned HTTP %d", response.status_code)
            except Exception as error:
                logger.warning("Usage report failed (%s)", type(error).__name__)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
            except TimeoutError:
                pass
