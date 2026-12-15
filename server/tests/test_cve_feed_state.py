"""Regression tests for the persistent feed cache and incremental imports."""
import asyncio
import json

import pytest
from sqlalchemy import delete, event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.fixture
def database(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    from app.models import CVEDefinition, CVEFeedState, CVEPackage

    async def run(check):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        try:
            async with engine.begin() as conn:
                for model in (CVEDefinition, CVEPackage, CVEFeedState):
                    await conn.run_sync(model.__table__.create)
            await check(async_sessionmaker(engine, expire_on_commit=False), engine)
        finally:
            await engine.dispose()

    return lambda check: asyncio.run(run(check))


def test_tracker_reuses_only_complete_releases_across_sessions(database, monkeypatch):
    from app.models import CVEPackage
    from app.services import cve_sync

    parsed = []
    original = cve_sync._parse_debian_tracker

    def parse(encoded, releases):
        parsed.append(releases)
        return original(encoded, releases)

    class Client:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        def get(self, url):
            return self

        def raise_for_status(self):
            pass

        async def read(self):
            return json.dumps({"foo": {"CVE-2026-1234": {"releases": {
                "sid": {"status": "open"},
                "forky": {"status": "resolved", "fixed_version": "1.2"},
            }}}}).encode()

    monkeypatch.setattr(cve_sync.aiohttp, "ClientSession", Client)
    monkeypatch.setattr(cve_sync, "_parse_debian_tracker", parse)

    async def check(factory, engine):
        async def sync():
            async with factory() as db:
                await cve_sync.sync_cve_definitions(db, releases=["forky", "sid"])

        await sync()
        await sync()
        assert parsed == [("forky", "sid")]
        async with factory.begin() as db:
            await db.execute(delete(CVEPackage).where(CVEPackage.release == "sid"))
        await sync()
        assert parsed[-1] == ("sid",)
        async with factory() as db:
            assert sorted(await db.scalars(select(CVEPackage.release))) == ["forky", "sid"]
        monkeypatch.setattr(cve_sync, "FEED_FORMAT", b"new-parser")
        await sync()
        assert parsed == [("forky", "sid"), ("sid",), ("forky", "sid")]

    database(check)


def test_delta_preserves_other_suites_and_rolls_back_failed_import(database):
    from app.models import CVEFeedState, CVEPackage
    from app.services import cve_sync

    def record(release, names):
        return {release: {"packages": {name: {"fixed_version": "1", "status": "released"}
                                       for name in names}}, "severity": 7.5}

    async def check(factory, engine):
        async def store(release, records, digest):
            async with factory() as db:
                await cve_sync._store_release_cves(db, release, records, digest)

        async def packages():
            async with factory() as db:
                return {(r.release, r.package_name): (r.id, r.severity) for r in
                        await db.scalars(select(CVEPackage))}

        await store("jammy", {"CVE-1": record("jammy", ["same"])}, "a")
        await store("noble", {"CVE-1": record("noble", ["same"]),
                              "CVE-2": record("noble", ["removed", "updated"])}, "b")
        before = await packages()
        changed = {"CVE-1": record("noble", ["same"]), "CVE-2": record("noble", ["updated", "added"])}
        changed["CVE-2"]["noble"]["packages"]["updated"]["severity"] = "high"

        def fail(conn, cursor, statement, params, context, many):
            if statement.startswith("INSERT INTO cve_feed_state"):
                raise RuntimeError("interrupted import")

        event.listen(engine.sync_engine, "before_cursor_execute", fail)
        with pytest.raises(RuntimeError, match="interrupted import"):
            await store("noble", changed, "c")
        event.remove(engine.sync_engine, "before_cursor_execute", fail)
        assert await packages() == before
        async with factory() as db:
            assert (await db.get(CVEFeedState, "noble")).digest == "b"

        await store("noble", changed, "c")
        after = await packages()
        assert len(after) == 4
        for suite in ("jammy", "noble"):
            assert after[suite, "same"] == before[suite, "same"]
        assert ("noble", "removed") not in after
        assert after["noble", "updated"][1] == "high"
        assert after["noble", "added"][1] == "7.5"

    database(check)


def test_oval_skips_reparse_and_retries_partial_failure(database, monkeypatch):
    from app.models import CVEPackage
    from app.services import cve_sync

    parsed = []
    content = b"first"

    class Client:
        status = 200

        def __init__(self, **kwargs):
            self.content = self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        def get(self, url):
            return self

        async def iter_chunked(self, size):
            yield b"header"
            yield content

    def parse(path, release, data):
        parsed.append(content)
        data["CVE-1"] = {release: {"packages": {"foo": {"fixed_version": content.decode()}}}}
        if len(parsed) == 2:
            raise ValueError("partial feed")

    monkeypatch.setattr(cve_sync.aiohttp, "ClientSession", Client)
    monkeypatch.setattr(cve_sync, "parse_oval_bz2_file", parse)

    async def check(factory, engine):
        nonlocal content

        async def sync():
            async with factory() as db:
                await cve_sync.sync_cve_definitions(db, releases=["noble"])
                return (await db.scalars(select(CVEPackage.fixed_version))).one()

        assert await sync() == "first"
        assert await sync() == "first"
        content = b"updated"
        assert await sync() == "first"
        assert await sync() == "updated"
        assert await sync() == "updated"
        assert parsed == [b"first", b"updated", b"updated"]

    database(check)
