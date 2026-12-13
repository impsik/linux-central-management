"""Vendor evidence is fetched once per release, never from a user-supplied URL."""
import re
import time
from functools import lru_cache

import httpx

from .cve_patch_history import CVE_ID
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


@lru_cache(maxsize=128)
def ubuntu_record(cve, bucket):
    if not CVE_ID.fullmatch(cve):
        raise ValueError("invalid CVE")
    response = httpx.get(f"https://ubuntu.com/security/cves/{cve}.json", timeout=15)
    if response.status_code == 404:
        return {"id": cve, "packages": []}
    response.raise_for_status()
    return response.json()


def evidence(cve, os_id, version):
    if package_manager_for_os(os_id) == "rpm":
        return {"release": "rpm", "sources": {}}
    release = release_key_for_host(os_id, version)
    if not release or os_id not in ("debian", "ubuntu"):
        raise ValueError("no verified vendor feed")
    if os_id == "ubuntu":
        sources = ubuntu_sources(ubuntu_record(cve, int(time.time() // 60)), cve, release)
    else:
        sources = debian_index(int(time.time() // 300)).get((cve, release), {})
    return {"release": release, "sources": sources}
