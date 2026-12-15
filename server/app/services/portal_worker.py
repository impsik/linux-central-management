"""Inventory-aware CVE scheduler shared by the standalone and Compose deployments."""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from ..db import AsyncSessionLocal, SessionLocal, engine
from ..models import Host, PortalWorker
from .cve_sync import SUPPORTED_RELEASES, sync_cve_definitions
from .distro_release import release_key_for_host
from .package_manager import package_manager_for_os

log = logging.getLogger(__name__)
UTC = timezone.utc


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["inventory", "all"] = "inventory"
    mode: Literal["interval", "daily"] = "interval"
    at: str = Field(default="02:00", pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
    zone: str = Field(default="Europe/Tallinn", min_length=1, max_length=80)

    @field_validator("zone")
    @classmethod
    def validate_zone(cls, value):
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("Invalid IANA time zone") from exc
        return value


def next_run(schedule: Schedule, now: datetime, interval: int) -> datetime:
    if schedule.mode == "interval":
        return now + timedelta(seconds=max(300, interval))
    zone = ZoneInfo(schedule.zone)
    local = now.astimezone(zone)
    hour, minute = map(int, schedule.at.split(":"))
    # Use the first occurrence of an ambiguous time. During a spring gap,
    # round-trip through UTC to move forward by the missing hour.
    slot = local.replace(hour=hour, minute=minute, second=0, microsecond=0, fold=0)
    if slot.astimezone(UTC) <= now:
        slot += timedelta(days=1)
    return slot.astimezone(UTC)


def inventory(db, scope):
    # Offline hosts are still managed. RPM security metadata comes from DNF.
    systems = db.execute(select(Host.os_id, Host.os_version).distinct())
    needed, unknown = set(), False
    for os_id, version in systems:
        if package_manager_for_os(os_id) != "dpkg":
            continue
        key = release_key_for_host(os_id, version)
        if key in SUPPORTED_RELEASES:
            needed.add(key)
        else:
            unknown = True
    return [r for r in SUPPORTED_RELEASES if scope == "all" or r in needed], unknown


def state_for_update(db):
    row = db.get(PortalWorker, 1, with_for_update=True)
    if row is None:
        db.execute(insert(PortalWorker).values(id=1, schedule={}, activity={}, last_result={},
                                              requested=False).on_conflict_do_nothing())
        row = db.get(PortalWorker, 1, with_for_update=True)
    return row


class Usage:
    """CPU time as a percentage of one core, and current resident memory."""
    def __init__(self):
        self.previous = None
        self.percent = None

    def sample(self):
        now = time.monotonic()
        cpu = time.process_time()
        if self.previous is None:
            self.previous = (now, cpu)
        elif now - self.previous[0] >= 0.5:
            self.percent = round(100 * (cpu - self.previous[1]) / (now - self.previous[0]), 1)
            self.previous = (now, cpu)
        rss = limit = None
        try:
            for line in Path("/proc/self/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss = round(int(line.split()[1]) / 1024, 1)
                    break
            quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
            if quota != "max":
                limit = round(int(quota) / int(period), 3)
        except (OSError, ValueError, IndexError, ZeroDivisionError):
            pass
        return {"cpu": self.percent, "memory": rss, "limit": limit}


def _tick(activity, result, initial_delay, interval, first):
    now = datetime.now(UTC)
    with SessionLocal.begin() as db:
        row = state_for_update(db)
        schedule = Schedule(**row.schedule)
        if first and row.activity.get("running"):
            # The previous worker lost its DB session before finishing.
            row.requested = True
        if row.next_at is None:
            row.next_at = (next_run(schedule, now, interval) if schedule.mode == "daily"
                           else now + timedelta(seconds=max(0, initial_delay)))
        if result is not None:
            row.last_result = result
            if schedule.mode == "interval" or row.next_at.replace(tzinfo=UTC) <= now:
                row.next_at = next_run(schedule, now, interval)
        releases = None
        due = row.next_at.replace(tzinfo=UTC) <= now
        if not activity.get("running") and (row.requested or due):
            row.requested = False
            releases, unknown = inventory(db, schedule.scope)
            if releases:
                activity.update(running=True, started=now.isoformat(), releases=releases,
                                current=releases[0], done=0)
            else:
                row.last_result = {"finished": now.isoformat(), "empty": True, "unknown": unknown}
                row.next_at = next_run(schedule, now, interval)
        row.heartbeat = now
        row.activity = dict(activity)
        return releases


async def _import(releases, activity):
    start = time.monotonic()

    def progress(release, done):
        activity.update(current=release, done=done)

    try:
        async with AsyncSessionLocal() as db:
            report = await sync_cve_definitions(db, releases=releases, progress=progress)
    except Exception:
        log.exception("CVE import interrupted")
        report = {"failed": releases}
    return dict(report, finished=datetime.now(UTC).isoformat(), seconds=round(time.monotonic()-start, 1))


async def run_scheduler(stop_event, initial_delay, interval):
    # A session lock avoids duplicate downloads during a rolling restart. Do
    # not leave the monitor connection in a transaction or return a locked
    # connection to the pool.
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import NullPool

    usage = Usage()
    task = leader = None
    activity = {}
    first = True
    try:
        if engine.dialect.name == "postgresql":
            pool = create_engine(engine.url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
            leader = await asyncio.to_thread(pool.connect)
            lock = text("SELECT pg_try_advisory_lock(1279479124)")
            while not (await asyncio.to_thread(leader.scalar, lock)):
                if stop_event.is_set():
                    return
                await asyncio.sleep(5)
        while not stop_event.is_set():
            if leader is not None:
                await asyncio.to_thread(leader.scalar, text("SELECT 1"))
            result = None
            if task and task.done():
                result = task.result()
                task = None
                activity.clear()
            activity["usage"] = usage.sample()
            releases = await asyncio.to_thread(_tick, activity, result, initial_delay, interval, first)
            first = False
            if releases:
                task = asyncio.create_task(_import(releases, activity))
            stop = asyncio.create_task(stop_event.wait())
            try:
                await asyncio.wait([stop, task] if task else [stop], timeout=5,
                                   return_when=asyncio.FIRST_COMPLETED)
            finally:
                stop.cancel()
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if leader is not None:
            await asyncio.to_thread(leader.close)
