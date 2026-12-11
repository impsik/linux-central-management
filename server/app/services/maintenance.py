from __future__ import annotations

from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from ..config import settings


def _parse_hhmm(s: str, default: time) -> time:
    raw = (s or "").strip()
    if ":" not in raw:
        return default
    try:
        hh, mm = raw.split(":", 1)
        h = max(0, min(23, int(hh)))
        m = max(0, min(59, int(mm)))
        return time(hour=h, minute=m)
    except Exception:
        return default


def is_action_guarded(action: str) -> bool:
    guarded_csv = (getattr(settings, "maintenance_window_guarded_actions", "") or "").strip().lower()
    guarded = {x.strip() for x in guarded_csv.split(",") if x.strip()}
    return (action or "").strip().lower() in guarded


def _window_timezone():
    tz_name = (getattr(settings, "maintenance_window_timezone", "UTC") or "UTC").strip() or "UTC"
    try:
        return ZoneInfo(tz_name)
    except Exception:
        return timezone.utc


def _window_start() -> time:
    return _parse_hhmm(settings.maintenance_window_start_hhmm, time(1, 0))


def is_within_maintenance_window(now_utc: datetime | None = None) -> bool:
    if not settings.maintenance_window_enabled:
        return True

    now = (now_utc or datetime.now(timezone.utc)).astimezone(_window_timezone())
    start_t = _window_start()
    end_t = _parse_hhmm(settings.maintenance_window_end_hhmm, time(5, 0))

    cur = now.time()
    if start_t <= end_t:
        return start_t <= cur <= end_t

    # overnight windows (e.g. 23:00-03:00)
    return cur >= start_t or cur <= end_t


def maintenance_window_end(now: datetime) -> datetime | None:
    if not settings.maintenance_window_enabled or not is_within_maintenance_window(now):
        return None
    local = now.astimezone(_window_timezone())
    start = _window_start()
    end = _parse_hhmm(settings.maintenance_window_end_hhmm, time(5, 0))
    day = local.date() + timedelta(days=1) if start > end and local.time() >= start else local.date()
    return datetime.combine(day, end, tzinfo=local.tzinfo).astimezone(timezone.utc)


def next_maintenance_window_start(now: datetime) -> datetime | None:
    if not settings.maintenance_window_enabled or is_within_maintenance_window(now):
        return None

    local_now = now.astimezone(_window_timezone())
    start = _window_start()
    day = local_now.date()
    if local_now.time() >= start:
        day += timedelta(days=1)
    return datetime.combine(day, start, tzinfo=local_now.tzinfo)


def assert_action_allowed_now(action: str) -> None:
    if not bool(getattr(settings, "maintenance_window_enabled", False)):
        return

    action_norm = (action or "").strip().lower()
    if not is_action_guarded(action_norm):
        return

    if is_within_maintenance_window():
        return

    tz_name = (getattr(settings, "maintenance_window_timezone", "UTC") or "UTC").strip() or "UTC"
    start = str(getattr(settings, "maintenance_window_start_hhmm", "01:00") or "01:00")
    end = str(getattr(settings, "maintenance_window_end_hhmm", "05:00") or "05:00")
    raise PermissionError(
        f"Action '{action_norm}' is blocked outside maintenance window ({start}-{end} {tz_name})"
    )
