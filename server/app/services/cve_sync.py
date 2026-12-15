import asyncio
import bz2
import gc
import hashlib
import json
import logging
import os
import re
import tempfile
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from typing import NamedTuple, TextIO

import aiohttp
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models import CVEDefinition, CVEFeedState, CVEPackage
from .background import run_blocking

logger = logging.getLogger(__name__)

UBUNTU_PRIORITY_SCORES = {
    "negligible": 0.1,
    "low": 3.9,
    "medium": 6.9,
    "high": 8.9,
    "critical": 10.0,
}


def parse_ubuntu_severity(value) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except Exception:
        return UBUNTU_PRIORITY_SCORES.get(str(value).strip().lower())


def _local_tag(tag: str) -> str:
    return tag.split('}')[-1] if '}' in tag else tag


# Official distribution OVAL definitions
DEBIAN_RELEASES = {"bookworm", "trixie"}
TRACKER_RELEASES = ("forky", "sid")
SUPPORTED_RELEASES = ["focal", "jammy", "noble", "resolute", *sorted(DEBIAN_RELEASES), *TRACKER_RELEASES]
DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
TRACKER_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
TRACKER_FIXED_VERSION = re.compile(r"[0-9][0-9A-Za-z.+:~-]*")
OVAL_URL_TEMPLATE = "https://security-metadata.canonical.com/oval/com.ubuntu.{}.cve.oval.xml.bz2"
DEBIAN_OVAL_URL_TEMPLATE = "https://www.debian.org/security/oval/oval-definitions-{}.xml.bz2"
CVE_SYNC_HTTP_TIMEOUT_SECONDS = 30
# Change this prefix when parser semantics change, even if the vendor file does not.
FEED_FORMAT = b"guardian-cve-feed-v1\0"


def _merge_definition_data(existing: dict | None, incoming: dict) -> dict:
    merged = dict(existing) if isinstance(existing, dict) else {}
    incoming_severity = parse_ubuntu_severity(incoming.get("severity"))
    existing_severity = parse_ubuntu_severity(merged.get("severity"))
    if incoming_severity is not None and (existing_severity is None or incoming_severity > existing_severity):
        merged["severity"] = incoming_severity

    for release in SUPPORTED_RELEASES:
        if release in incoming:
            merged[release] = incoming[release]
    return merged


async def _upsert_cve_definitions(db: AsyncSession, cve_map: dict):
    chunk_size = 200
    items = list(cve_map.items())

    for i in range(0, len(items), chunk_size):
        chunk = items[i:i + chunk_size]
        cve_ids = [cve_id for cve_id, _ in chunk]
        existing_rows = await db.execute(
            select(CVEDefinition.cve_id, CVEDefinition.definition_data, CVEDefinition.severity)
            .where(CVEDefinition.cve_id.in_(cve_ids))
        )
        existing = {row.cve_id: row for row in existing_rows}

        values = []
        for cve_id, data in chunk:
            previous = existing.get(cve_id)
            merged_data = _merge_definition_data(previous.definition_data if previous else None, data)
            score = merged_data.get("severity")
            severity = str(score) if score is not None else None
            if previous and previous.definition_data == merged_data and previous.severity == severity:
                continue
            values.append({
                "cve_id": cve_id,
                "definition_data": merged_data,
                "severity": severity,
                "last_updated_at": datetime.now(timezone.utc),
            })

        if not values:
            continue
        stmt = insert(CVEDefinition).values(values)
        stmt = stmt.on_conflict_do_update(
            index_elements=[CVEDefinition.cve_id],
            set_={
                "definition_data": stmt.excluded.definition_data,
                "severity": stmt.excluded.severity,
                "last_updated_at": stmt.excluded.last_updated_at,
            },
        )
        await db.execute(stmt)


def _package_fields(data, codename, info):
    release = data[codename]
    severity = info.get("severity", release.get("severity", data.get("severity")))
    return (info.get("fixed_version", "0"), info.get("status", "unknown"),
            str(severity) if severity is not None else None)


async def _replace_release_lookup(db: AsyncSession, codename: str, cve_map: dict):
    # Keep unchanged rows and their indexes. Stream the old release without
    # loading hundreds of thousands of ORM objects alongside the parsed feed.
    rows = await db.stream(
        select(CVEPackage.id, CVEPackage.cve_id, CVEPackage.package_name,
               CVEPackage.fixed_version, CVEPackage.status, CVEPackage.severity)
        .where(CVEPackage.release == codename).execution_options(yield_per=5000)
    )
    kept = set()
    obsolete = []
    async for row in rows:
        key = (row.cve_id, row.package_name)
        data = cve_map.get(row.cve_id, {})
        info = data.get(codename, {}).get("packages", {}).get(row.package_name)
        if info is not None and key not in kept and _package_fields(data, codename, info) == row[3:]:
            kept.add(key)
        else:
            obsolete.append(row.id)
    for i in range(0, len(obsolete), 5000):
        await db.execute(delete(CVEPackage).where(CVEPackage.id.in_(obsolete[i:i + 5000])))

    lookup_rows = []
    count = 0
    for cve_id, data in cve_map.items():
        rel_data = data.get(codename, {})
        packages = rel_data.get("packages", {})
        for pkg_name, pkg_info in packages.items():
            count += 1
            if (cve_id, pkg_name) in kept:
                continue
            fixed, status, severity = _package_fields(data, codename, pkg_info)
            lookup_rows.append({
                "cve_id": cve_id,
                "package_name": pkg_name,
                "release": codename,
                "fixed_version": fixed,
                "status": status,
                "severity": severity,
            })

            if len(lookup_rows) >= 5000:
                await _insert_packages(db, lookup_rows)
                lookup_rows = []

    if lookup_rows:
        await _insert_packages(db, lookup_rows)
    return count


async def _insert_packages(db: AsyncSession, rows: list[dict]):
    dialect = db.get_bind().dialect
    if dialect.name == "postgresql" and dialect.driver.startswith("psycopg") and len(rows) >= 100:
        # Use the session's transaction. COPY bypasses ORM defaults, so supply
        # UUIDs explicitly and let psycopg encode all values, including NULLs.
        connection = await db.connection()
        driver = (await connection.get_raw_connection()).driver_connection
        async with driver.cursor() as cursor:
            async with cursor.copy(
                "COPY cve_packages (id, cve_id, package_name, release, fixed_version, status, severity) "
                "FROM STDIN"
            ) as bulk:
                for row in rows:
                    await bulk.write_row((uuid.uuid4(), row["cve_id"], row["package_name"], row["release"],
                                          row["fixed_version"], row["status"], row["severity"]))
        return
    # Missing severities must remain explicit NULLs so mixed rows share a batch.
    await db.execute(insert(CVEPackage).execution_options(render_nulls=True), rows)


def _parse_debian_tracker(encoded: bytes, releases: tuple[str, ...]) -> dict:
    tracker = json.loads(encoded)
    result = {release: {} for release in releases}
    for package, entries in tracker.items():
        for cve, entry in entries.items():
            if not TRACKER_CVE_ID.fullmatch(cve):
                continue
            details = entry.get("releases", {})
            for release in releases:
                info = details.get(release)
                if not isinstance(info, dict):
                    continue
                fixed = info.get("fixed_version") or ""
                status = info.get("status")
                if status == "resolved":
                    if not isinstance(fixed, str) or not TRACKER_FIXED_VERSION.fullmatch(fixed):
                        continue
                    status = "not-affected" if fixed == "0" else "released"
                elif status in {"open", "undetermined"}:
                    fixed = "0"
                else:
                    continue
                cve_data = result[release].setdefault(cve, {release: {"packages": {}}})
                urgency = str(info.get("urgency") or "").strip().lower().removesuffix("**")
                package_data = {"fixed_version": fixed, "status": status}
                if urgency:
                    package_data["severity"] = urgency
                cve_data[release]["packages"][package] = package_data
                if severity := parse_ubuntu_severity(urgency):
                    cve_data["severity"] = max(severity, cve_data.get("severity", 0))
    return result


async def _feed_unchanged(db: AsyncSession, release: str, digest: str) -> bool:
    # A missing or partially cleared lookup must be rebuilt, even on a cache hit.
    state = await db.get(CVEFeedState, release)
    matches = False
    if state and state.digest == digest and state.package_count > 0:
        count = await db.scalar(select(func.count()).select_from(CVEPackage)
                                .where(CVEPackage.release == release))
        matches = count == state.package_count
    # Do not keep the read transaction open while parsing the file.
    await db.rollback()
    if matches:
        logger.info("CVE feed unchanged for %s, skipping import", release)
    return matches


async def _store_release_cves(db: AsyncSession, release: str, release_cve_map: dict, digest: str) -> int:
    if not release_cve_map:
        logger.warning("No CVE data collected for %s.", release)
        return 0
    # Multiple portal workers can receive the same feed. Serialize writes to
    # the shared definitions and lookup so two diffs cannot insert duplicates.
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(select(func.pg_advisory_xact_lock(1279479123)))
    logger.info("Upserting %s CVE definitions for %s...", len(release_cve_map), release)
    await _upsert_cve_definitions(db, release_cve_map)
    count = await _replace_release_lookup(db, release, release_cve_map)
    # Save the fingerprint atomically with the release, never on a failed import.
    stmt = insert(CVEFeedState).values(release=release, digest=digest, package_count=count)
    await db.execute(stmt.on_conflict_do_update(
        index_elements=[CVEFeedState.release], set_={"digest": digest, "package_count": count}
    ))
    await db.commit()
    return len(release_cve_map)


async def sync_cve_definitions(db: AsyncSession, *, releases=None, progress=None):
    completed = []
    total_cves = 0
    unchanged = 0
    releases = SUPPORTED_RELEASES if releases is None else releases

    timeout = aiohttp.ClientTimeout(total=CVE_SYNC_HTTP_TIMEOUT_SECONDS)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for codename in releases:
            if codename in TRACKER_RELEASES:
                continue
            if progress:
                progress(codename, len(completed))
            template = DEBIAN_OVAL_URL_TEMPLATE if codename in DEBIAN_RELEASES else OVAL_URL_TEMPLATE
            url = template.format(codename)
            logger.info(f"Downloading OVAL data for {codename} from {url}...")
            release_cve_map = {}
            
            try:
                fd, tmp_path = tempfile.mkstemp(prefix=f"cve-{codename}-", suffix=".oval.xml.bz2")
                try:
                    fingerprint = hashlib.sha256(FEED_FORMAT)
                    with os.fdopen(fd, "wb") as tmp:
                        async with session.get(url) as resp:
                            if resp.status != 200:
                                logger.error(f"Failed to fetch {url}: {resp.status}")
                                continue
                            async for chunk in resp.content.iter_chunked(1024 * 1024):
                                tmp.write(chunk)
                                fingerprint.update(chunk)

                    digest = fingerprint.hexdigest()
                    if await _feed_unchanged(db, codename, digest):
                        completed.append(codename)
                        unchanged += 1
                        continue
                    # Parsing must run outside the response context: its HTTP
                    # timeout applies to downloading, not CPU work on local data.
                    await run_blocking(parse_oval_bz2_file, tmp_path, codename, release_cve_map)
                finally:
                    try:
                        os.unlink(tmp_path)
                    except FileNotFoundError:
                        pass
                    
            except Exception as e:
                await db.rollback()
                logger.error(f"Error processing {codename}: {e}")
                continue

            total_cves += await _store_release_cves(db, codename, release_cve_map, digest)
            if release_cve_map:
                completed.append(codename)
            release_cve_map.clear()
            gc.collect()

        tracker_releases = tuple(release for release in releases if release in TRACKER_RELEASES)
        if tracker_releases:
            if progress:
                progress(", ".join(tracker_releases), len(completed))
            try:
                async with session.get(DEBIAN_TRACKER_URL) as response:
                    response.raise_for_status()
                    encoded = await response.read()
                fingerprint = hashlib.sha256(FEED_FORMAT)
                fingerprint.update(encoded)
                digest = fingerprint.hexdigest()
                pending = []
                for release in tracker_releases:
                    if await _feed_unchanged(db, release, digest):
                        completed.append(release)
                        unchanged += 1
                    else:
                        pending.append(release)
                tracker_maps = await run_blocking(_parse_debian_tracker, encoded, tuple(pending)) if pending else {}
            except Exception:
                await db.rollback()
                logger.exception("Unable to load Debian Security Tracker data")
            else:
                for release, records in tracker_maps.items():
                    total_cves += await _store_release_cves(db, release, records, digest)
                    if records:
                        completed.append(release)

    if not total_cves and not unchanged:
        logger.warning("No CVE data collected.")

    logger.info("CVE sync complete (%s release CVE rows processed, %s unchanged feeds).",
                total_cves, unchanged)
    return {"processed": total_cves, "unchanged": unchanged, "completed": completed,
            "failed": [name for name in releases if name not in completed]}


class _Definition(NamedTuple):
    cve_id: str
    severity: float | None
    vendor_rating: str | None
    refs: list[str]


def _collect_oval_indexes(path: str, definitions: TextIO) -> tuple[dict, dict, dict, dict]:
    # Definitions may precede the objects they reference. Keep only the
    # references and ratings so we never have to decompress the feed twice.
    in_definition = False
    objects = {}
    states = {}
    tests = {}
    variables = {}

    current_object = None
    current_state = None
    current_test = None
    current_variable = None

    with bz2.open(path, "rb") as fh:
        for event, elem in ET.iterparse(fh, events=("start", "end")):
            tag = _local_tag(elem.tag)

            if tag == "definition":
                in_definition = event == "start"
                if not in_definition:
                    definition = _parse_definition(elem)
                    if definition is not None:
                        definitions.write(json.dumps(definition) + "\n")
                    elem.clear()
                continue
            if in_definition:
                continue

            if event == "start":
                if tag == "dpkginfo_object":
                    current_object = {"id": elem.get("id"), "value": None}
                elif tag == "dpkginfo_state":
                    current_state = {"id": elem.get("id"), "value": None}
                elif tag == "dpkginfo_test":
                    current_test = {"id": elem.get("id"), "object_ref": None, "state_ref": None}
                elif tag == "constant_variable":
                    current_variable = {"id": elem.get("id"), "values": []}
                continue

            if tag == "name" and current_object is not None:
                if elem.get("var_ref"):
                    current_object["value"] = {"type": "var", "ref": elem.get("var_ref")}
                elif elem.text:
                    current_object["value"] = {"type": "text", "value": elem.text.strip()}
            elif tag == "evr" and current_state is not None and elem.text:
                current_state["value"] = (elem.text.strip(), elem.get("operation", "equals"))
            elif tag == "object" and current_test is not None:
                current_test["object_ref"] = elem.get("object_ref")
            elif tag == "state" and current_test is not None:
                current_test["state_ref"] = elem.get("state_ref")
            elif tag == "value" and current_variable is not None and elem.text:
                current_variable["values"].append(elem.text.strip())
            elif tag == "dpkginfo_object":
                if current_object and current_object["id"] and current_object["value"]:
                    objects[current_object["id"]] = current_object["value"]
                current_object = None
            elif tag == "dpkginfo_state":
                if current_state and current_state["id"] and current_state["value"]:
                    states[current_state["id"]] = current_state["value"]
                current_state = None
            elif tag == "dpkginfo_test":
                if (
                    current_test
                    and current_test["id"]
                    and current_test["object_ref"]
                    and current_test["state_ref"]
                ):
                    tests[current_test["id"]] = (current_test["object_ref"], current_test["state_ref"])
                current_test = None
            elif tag == "constant_variable":
                if current_variable and current_variable["id"]:
                    variables[current_variable["id"]] = current_variable["values"]
                current_variable = None

            elem.clear()

    return objects, states, tests, variables


def _parse_definition(elem) -> _Definition | None:
    if elem.get("class") != "vulnerability":
        return None

    title = ""
    criteria_node = None
    metadata_node = None

    for child in elem:
        ctag = _local_tag(child.tag)
        if ctag == "metadata":
            metadata_node = child
            for m in child:
                if _local_tag(m.tag) == "title":
                    title = m.text
        elif ctag == "criteria":
            criteria_node = child

    if not title:
        return None

    cve_id = title.strip().split(" ")[0]
    if not cve_id.startswith("CVE-"):
        return None

    severity = None
    vendor_rating = None
    if metadata_node is not None:
        for meta_child in metadata_node.iter():
            tag_name = _local_tag(meta_child.tag).lower()
            text = (meta_child.text or "").strip()
            if not text:
                continue
            if tag_name.endswith("severity") or ("cvss" in tag_name and "score" in tag_name):
                parsed_severity = parse_ubuntu_severity(text)
                if parsed_severity is not None:
                    if text.lower() in UBUNTU_PRIORITY_SCORES:
                        vendor_rating = text.lower()
                        if severity is None:
                            severity = parsed_severity
                    else:
                        severity = parsed_severity
                        vendor_rating = None
                        break

    refs = []
    nodes = deque([criteria_node]) if criteria_node is not None else deque()
    while nodes:
        for child in nodes.popleft():
            tag = _local_tag(child.tag)
            if tag == "criterion" and child.get("test_ref"):
                refs.append(child.get("test_ref"))
            elif tag == "criteria":
                nodes.append(child)
    return _Definition(cve_id, severity, vendor_rating, refs) if refs else None


def _resolve_definition(definition, codename, tests, objects, states, variables, master_cve_map):
    cve_id, severity, vendor_rating, refs = definition
    pkgs_for_cve = {}
    for ref in refs:
        if ref not in tests:
            continue
        oid, sid = tests[ref]
        obj = objects.get(oid)
        version = states.get(sid)
        if not obj or not version or version[1] != "less than":
            continue
        names = variables.get(obj["ref"], []) if obj["type"] == "var" else [obj["value"]]
        for name in names:
            pkgs_for_cve[name] = {"status": "released", "fixed_version": version[0]}

    if not pkgs_for_cve:
        return False

    if cve_id not in master_cve_map:
        master_cve_map[cve_id] = {}
    if codename not in master_cve_map[cve_id]:
        master_cve_map[cve_id][codename] = {}
    if severity is not None:
        master_cve_map[cve_id]["severity"] = severity
        master_cve_map[cve_id][codename]["severity"] = vendor_rating or severity

    if "packages" not in master_cve_map[cve_id][codename]:
        master_cve_map[cve_id][codename]["packages"] = {}

    master_cve_map[cve_id][codename]["packages"].update(pkgs_for_cve)
    return True


def parse_oval_bz2_file(path: str, codename: str, master_cve_map: dict):
    # Keep only one definition in memory at a time. TemporaryFile is private
    # and closed before the caller imports the result, even if parsing fails.
    count = 0
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as definitions:
        objects, states, tests, variables = _collect_oval_indexes(path, definitions)
        definitions.seek(0)
        for line in definitions:
            definition = _Definition(*json.loads(line))
            if _resolve_definition(definition, codename, tests, objects, states, variables, master_cve_map):
                count += 1
    logger.info("Parsed %s CVE definitions for %s", count, codename)


async def cve_sync_loop(stop_event: asyncio.Event):
    from .portal_worker import run_scheduler

    await run_scheduler(stop_event, initial_delay=settings.cve_sync_initial_delay_seconds,
                        interval=settings.cve_sync_interval_seconds)
