"""Vendor evidence is fetched once per release, never from a user-supplied URL."""
import re
import time
from functools import lru_cache

import httpx

from .cve_patch_history import CVE_ID
from .deb_version import compare_versions
from .distro_release import release_key_for_host
from .package_manager import package_manager_for_os

VERSION = re.compile(r"[0-9][0-9a-zA-Z.+:~-]{0,150}")
SOURCE = re.compile(r"[a-z0-9][a-z0-9.+-]{1,120}")


def ubuntu_sources(record, cve, release):
    if record.get("id") != cve:
        raise ValueError("unexpected CVE")
    result = {}
    for package in record["packages"]:
        source = package["name"]
        if not SOURCE.fullmatch(source):
            continue
        for data in package["statuses"]:
            if data["release_codename"] != release or data["status"] in ("DNE", "not-affected"):
                continue
            fixed = data.get("description") or ""
            result[source] = fixed if data["status"] == "released" and VERSION.fullmatch(fixed) else "pending"
    return result


def release_notices(record, cve, release, sources):
    """Match only the same release and source, not a USN for another kernel track."""
    notices = set()
    for notice in record.get("notices") or []:
        if notice.get("is_hidden") or cve not in (notice.get("cves_ids") or []):
            continue
        name = notice.get("id", "")
        if not re.fullmatch(r"USN-[0-9]+-[0-9]+", name):
            continue
        for package in (notice.get("release_packages") or {}).get(release, []):
            source, version = package.get("name"), package.get("version") or ""
            if package.get("is_source") is not True or source not in sources or not VERSION.fullmatch(version):
                continue
            notices.add(name)
            if sources[source] == "pending" or compare_versions(version, sources[source]) > 0:
                sources[source] = version
    return sorted(notices)


@lru_cache(maxsize=1)
def debian_index(bucket):
    # Keep a compact index, shared across watches, rather than a full tracker per host.
    response = httpx.get("https://security-tracker.debian.org/tracker/data/json", timeout=60)
    response.raise_for_status()
    index = {}
    for source, entries in response.json().items():
        if not SOURCE.fullmatch(source):
            continue
        for cve, entry in entries.items():
            for release, data in entry.get("releases", {}).items():
                fixed = data.get("fixed_version") or ""
                if data["status"] == "resolved" and fixed == "0":
                    continue
                value = fixed if data["status"] == "resolved" and VERSION.fullmatch(fixed) else "pending"
                index.setdefault((cve, release), {})[source] = value
    return index


@lru_cache(maxsize=64)
def ubuntu_record(cve, release, bucket):
    if not CVE_ID.fullmatch(cve):
        raise ValueError("invalid CVE")
    response = httpx.get(f"https://ubuntu.com/security/cves/{cve}.json", timeout=15)
    if response.status_code == 404:
        return {"release": release, "sources": {}}
    response.raise_for_status()
    record = response.json()
    sources = ubuntu_sources(record, cve, release)
    notices = release_notices(record, cve, release, sources)
    assessment = [p["name"] for p in record["packages"] if sources.get(p["name"]) == "pending"
                  and any(s["release_codename"] == release and s["status"] in ("needs-triage", "undetermined")
                          for s in p["statuses"])]
    return {"release": release, "sources": sources, "notices": notices[:30],
            "assessment_sources": assessment, "critical": record.get("priority") == "critical"}


def evidence(cve, os_id, version):
    if package_manager_for_os(os_id) == "rpm":
        return {"release": "rpm", "sources": {}}
    release = release_key_for_host(os_id, version)
    if not release or os_id not in ("debian", "ubuntu"):
        raise ValueError("no verified vendor feed")
    if os_id == "ubuntu":
        return ubuntu_record(cve, release, int(time.time() // 60))
    sources = debian_index(int(time.time() // 300)).get((cve, release), {})
    return {"release": release, "sources": sources}
