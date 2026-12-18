from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends
from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from ..services.cve_visibility import watch_findings
from ..db import get_db
from ..deps import require_ui_user
from ..models import Host, HostCVEStatus, HostPackage, CVEPackage, Job, JobRun
from ..services.user_scopes import filter_agent_ids_for_user
from ..services.distro_release import release_key_for_host
from ..services.package_manager import package_manager_for_os, package_version_is_vulnerable
from ..services.rbac import is_admin

router = APIRouter(prefix="/search", tags=["search"])


@router.get("/packages")
def search_packages(name: str, version: str | None = None, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    stmt = (
        select(Host.hostname, Host.agent_id, HostPackage.version, HostPackage.arch, Host.os_id, Host.os_version, HostPackage.manager,
               HostPackage.source_name, HostPackage.source_version)
        .join(HostPackage, Host.id == HostPackage.host_id)
        .where(HostPackage.name == name)
    )
    if version:
        if "*" in version or "?" in version:
            out = []
            for ch in version:
                if ch == "*":
                    out.append("%")
                elif ch == "?":
                    out.append("_")
                elif ch in ("%", "_", "\\"):
                    out.append("\\" + ch)
                else:
                    out.append(ch)
            like_pattern = "".join(out)
            stmt = stmt.where(HostPackage.version.like(like_pattern, escape="\\"))
        else:
            stmt = stmt.where(HostPackage.version == version)
    rows = db.execute(stmt).all()
    
    if not is_admin(user):
        allowed = set(filter_agent_ids_for_user(db, user, [r.agent_id for r in rows]))
        rows = [r for r in rows if r.agent_id in allowed]

    def advisory_key(row):
        if row.os_id == "debian" and row.source_name and row.source_version:
            return row.source_name, row.source_version
        return name, row.version

    # Debian records source packages, Ubuntu records binary packages.
    names = {advisory_key(row)[0] for row in rows}
    cve_map = {}
    if names:
        for record in db.scalars(select(CVEPackage).where(
            CVEPackage.package_name.in_(names), CVEPackage.status == "released"
        )):
            cve_map.setdefault((record.release, record.package_name), []).append(record)

    monitored = {}
    if rows:
        for item in watch_findings(db, user):
            if item["state"] == "resolved":
                continue
            for pkg, arch in item["packages"]:
                if pkg == name:
                    monitored.setdefault((item["agent_id"], arch), []).append(
                        dict(id=item["cve"], state=item["state"], label=item["label"]))
    results = []
    for row in rows:
        package, installed = advisory_key(row)
        release = release_key_for_host(row.os_id, row.os_version)
        manager = package_manager_for_os(row.os_id) or row.manager
        cves = sorted({c.cve_id for c in cve_map.get((release, package), [])
                       if package_version_is_vulnerable(manager, installed, c.fixed_version)})
        results.append({
            "hostname": row.hostname,
            "agent_id": row.agent_id,
            "version": row.version,
            "arch": row.arch,
            "cves": cves,
            **({"watch_matches": monitored[row.agent_id, row.arch]} if (row.agent_id, row.arch) in monitored else {}),
        })

    return results


def _checked_packages(stdout: str, cve: str) -> list[str]:
    try:
        data = json.loads(stdout)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict) or data.get("cve") != cve or data.get("affected") is not True:
        return []
    packages = data.get("packages")
    if not isinstance(packages, list):
        return []
    # APT can append candidate/fix annotations. Return only package tokens.
    names = {p.partition(" (")[0].strip() for p in packages if isinstance(p, str)}
    return sorted(name for name in names if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+._:~-]*", name))


@router.get("/cve")
def search_cve(cve: str, affected: bool = True, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    cve_norm = (cve or "").strip().upper()
    if not cve_norm.startswith("CVE-"):
        return []

    # job_event sets finished_at and checked_at from the same timestamp.
    # Join only that check, never an older result after a new scan or inventory.
    checks = (
        select(JobRun.agent_id, JobRun.finished_at, JobRun.stdout)
        .join(Job, Job.id == JobRun.job_id)
        .where(Job.job_type == "cve-check", Job.payload["cve"].as_string() == cve_norm,
               JobRun.status == "success")
        .subquery()
    )
    stmt = (
        select(Host.hostname, Host.agent_id, HostCVEStatus.affected, HostCVEStatus.checked_at, checks.c.stdout)
        .join(HostCVEStatus, Host.id == HostCVEStatus.host_id)
        .outerjoin(checks, and_(HostCVEStatus.affected.is_(True), checks.c.agent_id == Host.agent_id,
                                checks.c.finished_at == HostCVEStatus.checked_at))
        .where(HostCVEStatus.cve == cve_norm)
    )
    if affected:
        stmt = stmt.where(HostCVEStatus.affected == True)  # noqa: E712

    rows = db.execute(stmt).all()
    allowed = None
    if not is_admin(user):
        matched_agent_ids = [r[1] for r in rows]
        allowed = set(filter_agent_ids_for_user(db, user, matched_agent_ids))
    results = []
    for hostname, agent_id, affected_flag, checked_at, stdout in rows:
        if allowed is not None and agent_id not in allowed:
            continue
        row = {"hostname": hostname, "agent_id": agent_id, "affected": bool(affected_flag), "checked_at": checked_at}
        if stdout and (packages := _checked_packages(stdout, cve_norm)):
            row["packages"] = packages
        results.append(row)
    if not affected:
        # Watch evidence is informational. Never promote a source match to a live patch target.
        indexed = {r["agent_id"]: r for r in results}
        for item in watch_findings(db, user, cve=cve_norm):
            if item["state"] == "resolved":
                continue
            aid = item["agent_id"]
            if aid not in indexed:
                indexed[aid] = dict(agent_id=aid, hostname=item["hostname"], affected=False,
                                    checked_at=item["checked_at"])
                results.append(indexed[aid])
            indexed[aid]["watch"] = dict(label=item["label"], state=item["state"],
                                         packages=sorted({n for n, _ in item["packages"]}))
    return results
