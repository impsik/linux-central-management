"""Read-only CVE presentation. A source match is never authorization to patch."""
from collections import defaultdict

from sqlalchemy import select

from ..models import CVEWatch, Host, HostPackage
from .package_manager import package_version_comparator, package_version_is_vulnerable
from .user_scopes import filter_agent_ids_for_user

LABELS = {
    "available": "Fix available",
    "awaiting_vendor": "Awaiting vendor fix",
    "awaiting_assessment": "Awaiting assessment",
    "awaiting_repository": "Awaiting repository",
    "scheduled": "Scheduled for patching",
    "reboot_required": "Reboot required",
    "resolved": "Patched",
}
PENDING = {"awaiting_vendor", "awaiting_assessment"}


def watch_status(row):
    state = row.get("state")
    if state == "awaiting_vendor" and row.get("assessment_sources"):
        return "awaiting_assessment"
    return state


def display_row(row):
    state = watch_status(row)
    if state not in LABELS:
        return row
    result = {**row, "label": LABELS[state]}
    if state in PENDING:
        result["detail"] = ("Source package match only · exposure not confirmed · "
                            + ("vendor assessment pending" if state == "awaiting_assessment" else "no vendor fix yet"))
    return result


def current_update(pkg, update):
    if not (update and update.update_available and update.candidate_version):
        return False
    if update.installed_version and update.installed_version != pkg.version:
        return False
    return package_version_comparator(pkg.manager)(pkg.version, update.candidate_version) < 0


def watch_findings(db, user, *, agent=None, cve=None):
    """Match enabled watch evidence to current, visible inventory in a single batch."""
    query = select(CVEWatch).where(CVEWatch.enabled.is_(True))
    if cve:
        query = query.where(CVEWatch.cve == cve)
    by_agent = defaultdict(list)
    names = set()
    for watch in db.scalars(query):
        for aid in watch.config.get("agent_ids", []):
            if agent and agent != aid:
                continue
            row = watch.states.get(aid, {})
            state = watch_status(row)
            if state not in LABELS:
                continue
            tokens = {p.partition("=")[0] for p in row.get("packages") or []}
            by_agent[aid].append((watch.cve, state, tokens, row))
            for token in tokens:
                names.add(token.partition(":")[0])
                if "." in token:
                    names.add(token.rpartition(".")[0])
    if not by_agent:
        return []
    ids = filter_agent_ids_for_user(db, user, list(by_agent))
    packages = defaultdict(list)
    if names and ids:
        for aid, pkg in db.execute(select(Host.agent_id, HostPackage).join(
                HostPackage, HostPackage.host_id == Host.id
        ).where(Host.agent_id.in_(ids), HostPackage.name.in_(names))):
            packages[aid].append(pkg)
    findings = []
    for host in db.scalars(select(Host).where(Host.agent_id.in_(ids))):
        for cid, state, tokens, row in by_agent[host.agent_id]:
            matched = []
            for p in packages[host.agent_id]:
                qualified = p.name + ("." if p.manager == "rpm" else ":") + p.arch
                if p.name not in tokens and qualified not in tokens:
                    continue
                source = p.source_name or p.name
                sources = row.get("sources") or {}
                fixed = sources.get(source)
                if sources and state in PENDING and fixed != "pending":
                    continue
                if fixed and fixed != "pending" and state not in ("resolved", "reboot_required"):
                    if not package_version_is_vulnerable(p.manager, p.source_version or p.version, fixed):
                        continue
                matched.append((p.name, p.arch))
            # Historical package names may have disappeared after a kernel upgrade.
            if not matched and state not in ("resolved", "reboot_required"):
                continue
            findings.append(dict(agent_id=host.agent_id, hostname=host.hostname, cve=cid,
                                 state=state, label=LABELS[state], packages=matched,
                                 checked_at=row.get("checked_at"), sources=row.get("sources", {}),
                                 critical=row.get("critical", False)))
    return findings


def watch_overview(db, user):
    counts = dict.fromkeys(LABELS, 0)
    items = []
    for finding in watch_findings(db, user):
        state = finding["state"]
        counts[state] += 1
        items.append({key: finding[key] for key in ("agent_id", "hostname", "cve", "state", "label", "critical")})
    return {"counts": counts, "items": sorted(items, key=lambda x: (x["cve"], x["hostname"]))}
