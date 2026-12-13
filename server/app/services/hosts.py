from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import and_

from ..config import settings
from ..models import Host, HostPackage, HostPackageUpdate
from ..schemas import RebootCheck


UPDATE_CHECK_MAX_AGE = timedelta(hours=24)


def join_pending_package_updates(stmt):
    return stmt.join(
        HostPackageUpdate,
        and_(HostPackageUpdate.host_id == HostPackage.host_id, HostPackageUpdate.name == HostPackage.name),
    ).where(
        HostPackageUpdate.update_available.is_(True),
        HostPackageUpdate.candidate_version != HostPackage.version,
    )


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def package_update_check_state(checked_at: datetime | None, now: datetime) -> str:
    if checked_at is None:
        return "not_checked"
    return "stale" if now - _utc(checked_at) >= UPDATE_CHECK_MAX_AGE else "fresh"


def _record_reboot_flag(host: Host, required: bool, checked_at: datetime) -> None:
    host.reboot_required = required
    host.reboot_required_since = (host.reboot_required_since or checked_at) if required else None


def record_reboot_check(host: Host, check: RebootCheck) -> None:
    if host.reboot_checked_at and check.checked_at < _utc(host.reboot_checked_at):
        return
    host.reboot_checked_at = check.checked_at
    host.reboot_status_known = check.reboot_required is not None
    if check.reboot_required is not None:
        _record_reboot_flag(host, check.reboot_required, check.checked_at)


def reboot_state(host: Host) -> str:
    if host.reboot_checked_at and not host.reboot_status_known:
        return "unknown"
    if host.reboot_required:
        return "required"
    return "not_required" if host.reboot_status_known else "unknown"


def record_package_update_check(
    host: Host, checked_at: datetime, reboot_required: bool | None, reboot_check: RebootCheck | None = None,
) -> bool:
    if reboot_check is not None:
        record_reboot_check(host, reboot_check)
    checked_at = _utc(checked_at)
    previous_check = host.package_updates_checked_at
    if previous_check is not None:
        if checked_at < _utc(previous_check):
            return False

    host.package_updates_checked_at = checked_at
    # Legacy package snapshots carry no reliable timestamp for the reboot probe.
    if reboot_required is not None and host.reboot_checked_at is None:
        _record_reboot_flag(host, reboot_required, checked_at)
    return True


def is_host_online(host: Host, now: datetime | None = None) -> bool:
    if not host or not host.last_seen:
        return False
    if now is None:
        now = datetime.now(timezone.utc)
    try:
        last_seen = host.last_seen
        if getattr(last_seen, "tzinfo", None) is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        return (now - last_seen).total_seconds() <= settings.agent_online_grace_seconds
    except Exception:
        return False


def seconds_since_seen(host: Host, now: datetime | None = None) -> float | None:
    if not host or not host.last_seen:
        return None
    if now is None:
        now = datetime.now(timezone.utc)
    try:
        last_seen = host.last_seen
        if getattr(last_seen, "tzinfo", None) is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        return (now - last_seen).total_seconds()
    except Exception:
        return None


def resolve_host_target(host: Host) -> str | None:
    # Prefer IP address for connection (most reliable), then fqdn, then hostname
    ip_address = getattr(host, "ip_address", None)
    if ip_address:
        return ip_address
    if host.fqdn:
        return host.fqdn
    if host.hostname:
        return host.hostname
    return host.agent_id


def repository_result(error: str) -> str:
    text = error.lower()
    for status, terms in (
        ("signature_error", ("gpg", "signature", "no_pubkey", "not signed", "expkeysig")),
        ("subscription_error", ("not registered", "entitlement", "subscription expired", "status code: 403")),
        ("no_repositories", ("no enabled repositories", "no enabled repos", "no apt repositories")),
        ("stale", ("release file is expired", "metadata expired")),
        ("unavailable", ("could not resolve", "metadata", "failed to fetch", "mirror", "timeout", "connection")),
    ):
        if any(term in text for term in terms):
            return status
    return "check_failed"


def repository_health(host, now: datetime) -> dict:
    check = getattr(host, "repository_check", None) or {}
    status = check.get("state", "unknown")
    if status == "current" and now.timestamp() - check["time"] >= UPDATE_CHECK_MAX_AGE.total_seconds():
        status = "stale"
    return {"state": status, "checked_at": check.get("time")}
