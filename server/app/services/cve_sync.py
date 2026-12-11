import bz2
import gc
import logging
import json
import re
import asyncio
import os
import tempfile
import xml.etree.ElementTree as ET
import aiohttp
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy import delete, select
from app.config import settings
from app.models import CVEDefinition, CVEPackage
from .background import run_blocking
from datetime import datetime, timezone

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
        existing_rows = (
            await db.execute(select(CVEDefinition).where(CVEDefinition.cve_id.in_(cve_ids)))
        ).scalars().all()
        existing = {row.cve_id: row for row in existing_rows}

        values = []
        for cve_id, data in chunk:
            merged_data = _merge_definition_data(
                existing.get(cve_id).definition_data if cve_id in existing else None,
                data,
            )
            values.append({
                "cve_id": cve_id,
                "definition_data": merged_data,
                "severity": merged_data.get("severity"),
                "last_updated_at": datetime.now(timezone.utc),
            })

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


async def _replace_release_lookup(db: AsyncSession, codename: str, cve_map: dict):
    await db.execute(delete(CVEPackage).where(CVEPackage.release == codename))
    # Missing severities must remain explicit NULLs so mixed rows share a batch.
    stmt = insert(CVEPackage).execution_options(render_nulls=True)

    lookup_rows = []
    for cve_id, data in cve_map.items():
        rel_data = data.get(codename, {})
        packages = rel_data.get("packages", {})
        for pkg_name, pkg_info in packages.items():
            lookup_rows.append({
                "cve_id": cve_id,
                "package_name": pkg_name,
                "release": codename,
                "fixed_version": pkg_info.get("fixed_version", "0"),
                "status": pkg_info.get("status", "unknown"),
                "severity": pkg_info.get("severity", rel_data.get("severity", data.get("severity"))),
            })

            if len(lookup_rows) >= 5000:
                await db.execute(stmt, lookup_rows)
                lookup_rows = []

    if lookup_rows:
        await db.execute(stmt, lookup_rows)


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


async def _store_release_cves(db: AsyncSession, release: str, release_cve_map: dict) -> int:
    if not release_cve_map:
        logger.warning("No CVE data collected for %s.", release)
        return 0
    logger.info("Upserting %s CVE definitions for %s...", len(release_cve_map), release)
    await _upsert_cve_definitions(db, release_cve_map)
    await _replace_release_lookup(db, release, release_cve_map)
    await db.commit()
    return len(release_cve_map)


async def sync_cve_definitions(db: AsyncSession, *, releases=None):
    total_cves = 0
    releases = SUPPORTED_RELEASES if releases is None else releases

    timeout = aiohttp.ClientTimeout(total=CVE_SYNC_HTTP_TIMEOUT_SECONDS)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for codename in releases:
            if codename in TRACKER_RELEASES:
                continue
            template = DEBIAN_OVAL_URL_TEMPLATE if codename in DEBIAN_RELEASES else OVAL_URL_TEMPLATE
            url = template.format(codename)
            logger.info(f"Downloading OVAL data for {codename} from {url}...")
            release_cve_map = {}
            
            try:
                fd, tmp_path = tempfile.mkstemp(prefix=f"cve-{codename}-", suffix=".oval.xml.bz2")
                try:
                    with os.fdopen(fd, "wb") as tmp:
                        async with session.get(url) as resp:
                            if resp.status != 200:
                                logger.error(f"Failed to fetch {url}: {resp.status}")
                                continue
                            async for chunk in resp.content.iter_chunked(1024 * 1024):
                                tmp.write(chunk)

                    # Parsing must run outside the response context: its HTTP
                    # timeout applies to downloading, not CPU work on local data.
                    await run_blocking(parse_oval_bz2_file, tmp_path, codename, release_cve_map)
                finally:
                    try:
                        os.unlink(tmp_path)
                    except FileNotFoundError:
                        pass
                    
            except Exception as e:
                logger.error(f"Error processing {codename}: {e}")
                continue

            total_cves += await _store_release_cves(db, codename, release_cve_map)
            release_cve_map.clear()
            gc.collect()

        tracker_releases = tuple(release for release in releases if release in TRACKER_RELEASES)
        if tracker_releases:
            try:
                async with session.get(DEBIAN_TRACKER_URL) as response:
                    response.raise_for_status()
                    encoded = await response.read()
                tracker_maps = await run_blocking(_parse_debian_tracker, encoded, tracker_releases)
            except Exception:
                logger.exception("Unable to load Debian Security Tracker data")
            else:
                for release, records in tracker_maps.items():
                    total_cves += await _store_release_cves(db, release, records)

    if not total_cves:
        logger.warning("No CVE data collected.")
        return

    logger.info(f"CVE sync complete ({total_cves} release CVE rows processed).")


def _collect_oval_indexes(path: str) -> tuple[dict, dict, dict, dict]:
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


def _parse_definition(elem, codename: str, tests: dict, objects: dict, states: dict, variables: dict, master_cve_map: dict) -> bool:
    if elem.get("class") != "vulnerability":
        return False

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
        return False

    cve_id = title.strip().split(" ")[0]
    if not cve_id.startswith("CVE-"):
        return False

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

    pkgs_for_cve = {}
    nodes_to_visit = [criteria_node]
    while nodes_to_visit:
        node = nodes_to_visit.pop(0)
        if node is None:
            continue

        for child in node:
            ctag = _local_tag(child.tag)
            if ctag == "criterion":
                t_ref = child.get("test_ref")
                if t_ref in tests:
                    oid, sid = tests[t_ref]
                    pkg_names = []
                    obj_info = objects.get(oid)
                    if obj_info:
                        if obj_info["type"] == "var":
                            pkg_names = variables.get(obj_info["ref"], [])
                        else:
                            pkg_names = [obj_info["value"]]

                    ver_info = states.get(sid)
                    if pkg_names and ver_info:
                        ver_str, op = ver_info
                        if op == "less than":
                            for pkg in pkg_names:
                                pkgs_for_cve[pkg] = {
                                    "status": "released",
                                    "fixed_version": ver_str,
                                }
            elif ctag == "criteria":
                nodes_to_visit.append(child)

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
    try:
        objects, states, tests, variables = _collect_oval_indexes(path)

        count = 0
        in_definition = 0
        with bz2.open(path, "rb") as fh:
            for event, elem in ET.iterparse(fh, events=("start", "end")):
                tag = _local_tag(elem.tag)

                if event == "start" and tag == "definition":
                    in_definition += 1
                    continue

                if event != "end":
                    continue

                if tag == "definition":
                    if _parse_definition(elem, codename, tests, objects, states, variables, master_cve_map):
                        count += 1
                    in_definition = max(0, in_definition - 1)
                    elem.clear()
                elif not in_definition:
                    elem.clear()

        logger.info(f"Parsed {count} CVE definitions for {codename}")

    except Exception:
        logger.exception(f"Error parsing OVAL for {codename}")


async def cve_sync_loop(stop_event: asyncio.Event):
    from app.db import AsyncSessionLocal

    initial_delay = max(0, int(settings.cve_sync_initial_delay_seconds or 0))
    if initial_delay:
        logger.info(f"Delaying initial CVE sync by {initial_delay}s...")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=initial_delay)
        except asyncio.TimeoutError:
            pass

        if stop_event.is_set():
            return
    
    logger.info("Starting initial CVE sync...")
    try:
        async with AsyncSessionLocal() as db:
            await sync_cve_definitions(db)
    except Exception:
        logger.exception("Initial CVE sync failed")
        
    while not stop_event.is_set():
        try:
            interval = max(300, int(settings.cve_sync_interval_seconds or 43200))
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass

        if stop_event.is_set():
            break

        logger.info("Starting scheduled CVE sync (12h interval)...")
        try:
            async with AsyncSessionLocal() as db:
                await sync_cve_definitions(db)
        except Exception:
            logger.exception("Scheduled CVE sync failed")
