"""Integration check for the PostgreSQL bulk import on the disposable CI database."""
import asyncio
import os

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


def test_postgres_cve_import_and_delta(monkeypatch):
    url = os.getenv("FLEET_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("requires a migrated, disposable PostgreSQL database")
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    from app.models import CVEPackage
    from app.services.cve_sync import _feed_unchanged, _store_release_cves

    async def exercise():
        engine = create_async_engine(url)
        try:
            async with engine.connect() as conn:
                # The tables shadow the originals for this one connection only.
                for statement in (
                    "CREATE TEMP TABLE cve_definitions (LIKE public.cve_definitions INCLUDING ALL)",
                    "CREATE TEMP TABLE cve_packages (LIKE public.cve_packages INCLUDING ALL)",
                    "CREATE TEMP TABLE cve_feed_state (LIKE public.cve_feed_state INCLUDING ALL)",
                ):
                    await conn.execute(text(statement))
                await conn.commit()
                async with async_sessionmaker(conn)() as db:
                    packages = {f"foo-{i}": {"fixed_version": "1:2.0~rc1", "status": "released"}
                                for i in range(120)}
                    data = {"CVE-2026-1234": {"noble": {"packages": packages}}}
                    await _store_release_cves(db, "noble", data, "first")
                    assert await _feed_unchanged(db, "noble", "first")
                    query = select(CVEPackage.id).where(CVEPackage.package_name == "foo-1")
                    original = (await db.scalars(query)).one()
                    packages.pop("foo-0")
                    packages["foo-2"]["severity"] = "high"
                    await _store_release_cves(db, "noble", data, "second")
                    assert not await _feed_unchanged(db, "noble", "first")
                    assert await _feed_unchanged(db, "noble", "second")
                    rows = {r.package_name: r for r in await db.scalars(select(CVEPackage))}
                    assert len(rows) == 119 and "foo-0" not in rows
                    assert rows["foo-1"].id == original
                    assert rows["foo-1"].severity is None
                    assert rows["foo-1"].fixed_version == "1:2.0~rc1"
                    assert rows["foo-2"].severity == "high"
        finally:
            await engine.dispose()

    asyncio.run(exercise())
