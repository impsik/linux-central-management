"""Public data enrichment. Never send host identities, package inventory or account data."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone, timedelta
import json
import httpx
from sqlalchemy import select

from ..db import SessionLocal
from ..models import PolicyAdvisory, CVEPatchPolicy
from .cve_patch_history import CVE_ID
from .db_utils import transaction

logger = logging.getLogger(__name__)
REDHAT = "https://access.redhat.com/hydra/rest/securitydata/cve/"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def score(value, maximum=10):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
        return number if 0 <= number <= maximum else None
    except (ValueError, TypeError):
        return None


async def get_json(client, url, **params):
    async with client.stream("GET", url, params=params) as response:
        response.raise_for_status()
        data = bytearray()
        async for part in response.aiter_bytes():
            data.extend(part)
            if len(data) > 8_000_000:
                raise ValueError("Feed response too large")
        return json.loads(data)


def redhat_score(data, cve):
    if data.get("name") != cve:
        return None
    item = data.get("cvss3") or {}
    return score(item.get("cvss3_base_score")) if item.get("status") == "verified" else None


def nvd_score(data, cve):
    for item in data["vulnerabilities"]:
        record = item["cve"]
        if record["id"] != cve or record.get("vulnStatus") == "Rejected":
            continue
        for key in ("cvssMetricV31", "cvssMetricV30"):
            for metric in record["metrics"].get(key, []):
                if metric["type"] == "Primary":
                    return score(metric["cvssData"]["baseScore"])
    return None


def pending_ids(now):
    with SessionLocal() as db:
        policy = db.get(CVEPatchPolicy, 1)
        if not policy or policy.mode == "disabled":
            return []
        rows = (policy.report or {}).get("findings", [])
        ids = {row["cve"] for row in rows if len(row["cve"]) <= 64 and CVE_ID.fullmatch(row["cve"])}
        fresh = db.scalars(select(PolicyAdvisory.cve).where(PolicyAdvisory.checked_at > now - timedelta(hours=12)))
        selected = set(sorted(ids.difference(fresh))[:30])
        return {r["cve"]: r["source"] for r in rows if r["cve"] in selected}


def persist(results, now):
    with SessionLocal() as db, transaction(db):
        policy = db.scalar(select(CVEPatchPolicy).where(CVEPatchPolicy.id == 1).with_for_update())
        if not policy or policy.mode == "disabled":
            return
        for cve, data in results.items():
            db.merge(PolicyAdvisory(cve=cve, data=data, checked_at=now))
        if policy.next_scan_at:
            policy.next_scan_at = now


async def fetch_scores(client, ids, results):
    fallbacks = 0
    for cve in ids:
        value = None
        try:
            if ids[cve] == "RPM repository":
                value = redhat_score(await get_json(client, REDHAT + cve + ".json"), cve)
        except (httpx.HTTPError, AttributeError, ValueError, TypeError):
            pass
        if value is not None:
            results[cve]["redhat"] = value
        else:
            if fallbacks:
                await asyncio.sleep(6.5)
            fallbacks += 1
            try:
                value = nvd_score(await get_json(client, NVD, cveId=cve), cve)
                if value is not None:
                    results[cve]["nvd"] = value
            except (httpx.HTTPError, AttributeError, ValueError, KeyError, TypeError):
                pass
        await asyncio.sleep(0.25)


async def intelligence_loop(stop):
    while not stop.is_set():
        try:
            now = datetime.now(timezone.utc)
            ids = await asyncio.to_thread(pending_ids, now)
            if ids:
                results = {cve: {} for cve in ids}
                async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                    await fetch_risk(client, list(ids), results)
                    await fetch_scores(client, ids, results)
                await asyncio.to_thread(persist, results, now)
        except Exception:
            logger.exception("Policy intelligence update unavailable")
        try:
            await asyncio.wait_for(stop.wait(), timeout=90)
        except TimeoutError:
            pass


async def fetch_risk(client, ids, results):
    try:
        feed = await get_json(client, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        entries = feed["vulnerabilities"]
        if entries and len(entries) == feed["count"]:
            known = {item["cveID"] for item in entries}
            for cve in ids:
                results[cve].update(kev=cve in known, kev_date=feed["dateReleased"][:10])
    except (httpx.HTTPError, AttributeError, ValueError, KeyError, TypeError):
        logger.warning("KEV catalog unavailable")
    try:
        feed = await get_json(client, "https://api.first.org/data/v1/epss", cve=",".join(ids))
        for item in feed["data"]:
            value = score(item["epss"], 1)
            if value is not None and item["cve"] in results:
                results[item["cve"]].update(epss=value, epss_date=item["date"])
    except (httpx.HTTPError, AttributeError, ValueError, KeyError, TypeError):
        logger.warning("EPSS scores unavailable")
