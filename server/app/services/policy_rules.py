"""Validated, scoped rules. An exception cannot grant access to an unapproved host."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from zoneinfo import ZoneInfo
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

Action = Literal["immediate", "nightly", "weekly", "review", "report"]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Band(StrictModel):
    minimum: float = Field(ge=0, le=10, multiple_of=0.1)
    action: Action
    hours: int = Field(ge=1, le=8760)


class Profile(StrictModel):
    name: Name
    agents: list[Name] = Field(max_length=1000)
    weekday: int = Field(ge=0, le=6)
    bands: list[Band] = Field(min_length=1, max_length=10)
    unknown: Literal["review", "report"] = "review"

    @model_validator(mode="after")
    def check_ranges(self):
        points = [band.minimum for band in self.bands]
        if points != sorted(set(points), reverse=True) or points[-1] != 0:
            raise ValueError("CVSS thresholds must descend to 0 without duplicates")
        return self


class ExceptionRule(StrictModel):
    cve: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=64)
    agent: Name
    until: AwareDatetime
    reason: Name
    actor: str = ""


class Rollout(StrictModel):
    canary: int = Field(ge=1, le=500)
    size: int = Field(ge=1, le=1000)
    soak: int = Field(ge=0, le=90)
    failure_percent: int = Field(ge=0, le=99)

    @model_validator(mode="after")
    def check_size(self):
        if self.canary > self.size:
            raise ValueError("Canary count exceeds concurrency limit")
        return self


class Options(StrictModel):
    minimum_score: float = Field(default=0, ge=0, le=10, multiple_of=0.1, strict=True)
    prioritize_kev: bool = False
    epss_threshold: int | None = Field(default=None, ge=1, le=100)
    rollout: Rollout | None = None
    profiles: list[Profile] = Field(default_factory=list, max_length=50)
    exceptions: list[ExceptionRule] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def distinct(self):
        hosts = [aid for p in self.profiles for aid in p.agents]
        pairs = [(r.agent, r.cve) for r in self.exceptions]
        if len(set(hosts)) != len(hosts) or sum(not p.agents for p in self.profiles) > 1:
            raise ValueError("Use one profile per host and at most one default profile")
        if len(set(pairs)) != len(pairs):
            raise ValueError("Duplicate exception for host and CVE")
        return self


def exception_for(options, aid, cve, now):
    return next((e for e in options.get("exceptions", [])
                 if e["agent"] == aid and e["cve"] == cve and datetime.fromisoformat(e["until"]) > now), None)


def evaluate(options, entry, score, threshold, now):
    profiles = options.get("profiles", [])
    profile = next((p for p in profiles if entry.agent_id in p["agents"]),
                   next((p for p in profiles if not p["agents"]), None))
    exception = exception_for(options, entry.agent_id, entry.cve, now)
    if exception:
        return "excluded", None, None, f"Excluded by {exception['actor']} until {exception['until']} · {exception['reason']}"
    # Apply the floor before a profile or optional threat signal can promote a fix.
    minimum = options.get("minimum_score", 0)
    if score is not None and score < minimum:
        return "below_minimum", None, None, f"Below minimum CVSS {minimum:g}"
    if score is None and minimum > 0:
        return (profile.get("unknown", "review") if profile else "review",
                None, None, f"No numeric score to compare with minimum CVSS {minimum:g}")
    if profile:
        if score is not None:
            band = next(b for b in profile["bands"] if score >= b["minimum"])
            return band["action"], profile["weekday"], band["hours"], profile["name"]
        if not entry.vendor_severity:
            return profile["unknown"], None, None, profile["name"]
    # Preserve the configured fallback when a distribution publishes only a word.
    if score is None and not entry.vendor_severity:
        return "review", None, None, "No risk rating"
    urgent = score >= threshold if score is not None else entry.vendor_severity == "critical"
    return ("immediate" if urgent else "nightly"), None, None, (
        f"Immediate threshold {threshold}" if score is not None else "Vendor fallback · Critical only is immediate")


def weekday_start(night, weekday, zone):
    local = night.astimezone(ZoneInfo(zone))
    return (local + timedelta(days=(weekday - local.weekday()) % 7)).astimezone(timezone.utc)
