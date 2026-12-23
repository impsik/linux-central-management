"""Shared calculation for the UI, dispatcher and agent claim. All boundaries are UTC."""
from datetime import datetime, time, timedelta, timezone
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, StringConstraints, StrictBool, model_validator
from sqlalchemy import select

from ..config import settings
from ..models import CVEPackage, PolicyAdvisory
from .cve_patch_policy import PICKUP_WINDOW, utc
from .distro_release import release_key_for_host
from .maintenance import maintenance_window_end, next_maintenance_window_start
from .policy_rules import Name, StrictModel

MIN_REBOOT_TIME = timedelta(seconds=90)
IMMEDIATE_LIMIT = timedelta(minutes=15)
Clock = Annotated[str, Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")]
Unit = Annotated[str, StringConstraints(max_length=128, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:@-]*\.service$")]


class Plan(StrictModel):
    mode: Literal["inherit", "custom", "paused"] = "inherit"
    zone: str = Field(default="Europe/Tallinn", min_length=1, max_length=64)
    days: list[Annotated[int, Field(ge=0, le=6, strict=True)]] = Field(default_factory=lambda: list(range(7)), max_length=7)
    start: Clock = "02:00"
    end: Clock = "04:00"
    hosts: list[Name] = Field(default_factory=list, max_length=1000)
    parallel: int = Field(default=1, ge=1, le=100, strict=True)
    services: list[Unit] = Field(default_factory=list, max_length=20)
    critical: StrictBool = False

    @model_validator(mode="after")
    def validate_scope(self):
        try:
            ZoneInfo(self.zone)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("Invalid IANA time zone") from exc
        if self.mode == "custom":
            if not self.hosts or not self.days:
                raise ValueError("Choose at least one host and weekday")
            length = (datetime.strptime(self.end, "%H:%M") - datetime.strptime(self.start, "%H:%M")).seconds
            if length < 300:
                raise ValueError("Choose a window of at least five minutes")
        elif self.critical:
            raise ValueError("Immediate permission requires a custom host selection")
        return self


def critical_evidence(db, host, cve, now):
    """Only explicit scores or Critical count. Watch mode and expedited priority are not severity."""
    release = release_key_for_host(host.os_id, host.os_version)
    values = db.scalars(select(CVEPackage.severity).where(
        CVEPackage.cve_id == cve, CVEPackage.release == release, CVEPackage.status == "released"
    )).all() if release else []
    scores = []
    for value in values:
        try:
            if 0 <= float(value) <= 10:
                scores.append(float(value))
        except (ValueError, TypeError):
            pass
    if not scores:
        advisory = db.get(PolicyAdvisory, cve)
        if advisory and utc(advisory.checked_at) >= now - timedelta(hours=36):
            for source in (("nvd",) if host.os_id in ("ubuntu", "debian") else ("redhat", "nvd")):
                score = advisory.data.get(source)
                if isinstance(score, (float, int)) and 0 <= score <= 10:
                    scores.append(score)
                    break
    if scores:
        return max(scores) >= 9
    return any(str(v).lower() == "critical" for v in values)


def _windows(config, now):
    zone = ZoneInfo(config["zone"])
    today = now.astimezone(zone).date()
    start, end = time.fromisoformat(config["start"]), time.fromisoformat(config["end"])
    for delta in range(-8, 15):
        day = today + timedelta(days=delta)
        if day.weekday() not in config["days"]:
            continue
        begin = datetime.combine(day, start, zone)
        finish = datetime.combine(day + timedelta(days=int(end <= start)), end, zone)
        # Skip nonexistent local times during the spring clock change.
        if any(utc(t).astimezone(zone) != t for t in (begin, finish)):
            continue
        yield utc(begin), utc(finish)


def _guard(begin, end):
    """An installation-wide maintenance restriction always takes precedence."""
    if settings.maintenance_window_enabled:
        begin = utc(next_maintenance_window_start(begin) or begin)
        limit = maintenance_window_end(begin)
        if not limit:
            return None
        end = min(end, limit)
    return (begin, end) if end - begin >= MIN_REBOOT_TIME else None


def _inherited(policy, job, now):
    if job is not None and not job.payload.get("watch_id") and job.payload.get("policy_revision") is None:
        end = datetime.fromtimestamp(job.payload["run_before_unix"], timezone.utc)
        yield end - PICKUP_WINDOW, end
    elif settings.maintenance_window_enabled:
        for delta in range(-2, 3):
            at = now + timedelta(days=delta)
            begin = utc(next_maintenance_window_start(at) or at)
            end = maintenance_window_end(begin)
            if end:
                yield begin, end
    elif policy:
        zone = ZoneInfo(policy.timezone)
        for delta in range(-2, 3):
            day = now.astimezone(zone).date() + timedelta(days=delta)
            begin = utc(datetime.combine(day, time.fromisoformat(policy.night_time), zone))
            yield begin, begin + PICKUP_WINDOW


def next_reboot_window(policy, now):
    """First future opening, never the remainder of an already open window."""
    plan = policy.reboot_plan or {}
    if plan.get("mode") == "paused":
        return None
    if plan.get("mode") == "custom":
        windows = _windows(plan, now)
    elif settings.maintenance_window_enabled:
        # Step out of the current guard before asking for the next opening.
        after = (maintenance_window_end(now) or now) + timedelta(seconds=1)
        begin = next_maintenance_window_start(after)
        if not begin:
            return None
        windows = [(utc(begin), maintenance_window_end(begin))]
    else:
        windows = _inherited(policy, None, now)
    for begin, end in windows:
        span = _guard(begin, end)
        if span and span[0] > now:
            return {"start": span[0], "end": span[1]}
    return None


def one_time_slot(override, now):
    start = datetime.fromisoformat(override["at"])
    end = datetime.fromisoformat(override["end"]) if override.get("end") else start + IMMEDIATE_LIMIT
    span = _guard(start, end)
    if not span or span[0] != start or span[1] < now + MIN_REBOOT_TIME:
        return {"reason": "One-time window missed", "missed": True}
    reason = {"now": "Reboot now", "window": "Next maintenance window", "at": "Rescheduled"}
    return {"start": start, "end": span[1], "reason": reason[override["kind"]], "missed": False}


def appointment(policy, job, run, now):
    if job.job_type == "check-reboot":
        # Explicit admin action. A paused automatic policy does not disable manual control.
        return one_time_slot(run.result["maintenance_reboot"]["override"], now)
    slot = _appointment(policy, job, run, now)
    if slot.get("end") and not job.payload.get("watch_id") and job.payload.get("policy_revision") is None:
        # A standalone cron has a hard end time even under a custom schedule.
        cutoff = datetime.fromtimestamp(job.payload["run_before_unix"], timezone.utc)
        slot["end"] = min(slot["end"], cutoff)
        if slot["end"] < max(slot["start"], now) + MIN_REBOOT_TIME:
            return {"reason": "Outside original job window", "missed": True}
    return slot


def _appointment(policy, job, run, now):
    plan = (policy.reboot_plan if policy else None) or {}
    mode = plan.get("mode", "inherit")
    detail = run.result["maintenance_reboot"]
    override = detail.get("override")
    if mode == "paused" or (mode == "custom" and run.agent_id not in plan["hosts"]):
        return {"reason": "Paused" if mode == "paused" else "Host not selected", "missed": False}
    finished = utc(run.finished_at or now)
    since = max(finished, datetime.fromisoformat(plan["saved"]) if plan.get("saved") else finished)
    missed = False
    if override and override["kind"] in ("now", "at", "window"):
        return one_time_slot(override, now)
    if override:
        since = max(since, datetime.fromisoformat(override["at"]))
    elif (mode == "custom" and plan["critical"] and job.job_type == "cve-auto-patch"
          and run.result.get("outcome") == "applied" and run.status == "success"
          and finished >= datetime.fromisoformat(plan["saved"])
          and run.agent_id in job.payload.get("critical_hosts", [])):
        span = _guard(now, finished + IMMEDIATE_LIMIT)
        if span and span[0] <= now:
            return {"start": finished, "end": span[1], "reason": "Critical · immediate", "missed": False}
    windows = _windows(plan, now) if mode == "custom" else _inherited(policy, job, now)
    for begin, end in windows:
        span = _guard(begin, end)
        if not span or span[1] < since + MIN_REBOOT_TIME:
            continue
        if span[1] < now + MIN_REBOOT_TIME:
            missed = True
            continue
        return {"start": max(span[0], since), "end": span[1], "missed": missed,
                "reason": "Postponed" if override else "Reboot window" if mode == "custom" else "Patch window"}
    return {"reason": "No eligible window", "missed": missed}
