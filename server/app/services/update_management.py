"""The portal owns the preference. Agents can only report observations."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select

from ..config import settings
from ..models import AppUser, CVEPatchPolicy, CVEWatch, Host
from .hosts import is_host_online, repository_health
from .rbac import is_admin

Mode = Literal["guardian", "os", "monitor", "restore"]
NATIVE = ("os", "monitor")


class Timer(BaseModel):
    timer: Literal["apt-daily.timer", "dnf-makecache.timer", "apt-daily-upgrade.timer", "dnf-automatic-install.timer",
                   "dnf-automatic.timer", "dnf5-automatic.timer",
                   "dnf-automatic-download.timer", "dnf-automatic-notifyonly.timer"]
    active: bool
    enabled: bool
    installs: bool
    held: bool


class Observation(BaseModel):
    agent_id: str = Field(min_length=1, max_length=160)
    backend: Literal["apt", "dnf", "dnf5", "unknown"]
    sources: list[Timer] = Field(max_length=8)
    can_manage: bool
    error: str = Field(default="", max_length=512)


def automatic_blocked(host):
    return getattr(host, "update_mode", None) in NATIVE


def blocked_job(host, job):
    payload = job.payload or {}
    automatic = (job.job_type in ("cve-auto-patch", "cve-maintenance-reboot")
                 or payload.get("cronjob_id") or payload.get("scheduled_campaign"))
    return host is not None and (host.update_mode == "monitor" or (host.update_mode == "os" and automatic))


def utc(d):
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class Coverage:
    """Verify the saved Apply policy, not the editor selection or a single watch."""
    def __init__(self, db, now):
        self.now = now
        policy = self.policy = db.get(CVEPatchPolicy, 1)
        self.approved = set()
        self.ready = set()
        self.block = "Enable the CVE scanner and save an Apply policy first."
        if not policy or settings.cve_patch_policy_scan_seconds <= 0 or policy.mode != "apply":
            return
        self.approved = set(policy.apply_agent_ids) - set(policy.excluded_agent_ids)
        owner = db.get(AppUser, policy.owner_id) if policy.owner_id else None
        if not owner or not owner.is_active or not is_admin(owner):
            self.block = "The policy needs an active administrator."
            return
        report = policy.report or {}
        self.block = "Waiting for a recent, successful Apply scan."
        if report.get("mode") != "apply" or not report.get("generated_at") or not policy.next_scan_at:
            return
        age = now - utc(datetime.fromisoformat(report["generated_at"]))
        if (age < timedelta(0) or age > timedelta(seconds=2*settings.cve_patch_policy_scan_seconds + 120)
                or utc(policy.next_scan_at) < now - timedelta(minutes=2)):
            return
        self.ready = {r["agent_id"] for r in report.get("hosts", []) if r.get("state") == "ready"}
        self.block = ""

    def reason(self, host):
        aid = host.agent_id
        if self.block:
            return self.block
        if aid not in self.approved:
            return "Approve this host in the Apply policy first."
        if aid not in self.ready or repository_health(host, self.now)["state"] != "current":
            return "A successful repository scan is required."
        profiles = (self.policy.options or {}).get("profiles", [])
        profile = next((p for p in profiles if aid in p["agents"]),
                       next((p for p in profiles if not p["agents"]), None))
        if profile and not any(b["action"] in ("immediate", "nightly", "weekly") for b in profile["bands"]):
            return "The selected risk profile only monitors or reviews fixes."
        return ""


def describe(host, coverage, watches=()):
    info = host.update_evidence or {}
    now = coverage.now
    sources = info.get("sources", [])
    fresh = is_host_online(host, now) and 0 <= now.timestamp() - info.get("checked", 0) <= 180
    running = [s for s in sources if s["active"] and s["installs"]]
    held = any(s["held"] for s in sources)
    enabled = any(not s["held"] for s in running)
    expected = any(s["installs"] and (s["enabled"] or s["active"]) for s in sources)
    coverage_gap = coverage.reason(host)
    block = coverage_gap
    if not fresh or info.get("error"):
        block = info.get("error") or "Waiting for a fresh agent report (2.9.3 or later)."
    elif not info.get("can_manage"):
        block = "This agent cannot manage native systemd installers."
    mode = host.update_mode or "restore"
    overlap = host.agent_id in coverage.approved or host.agent_id in watches
    warning = ""
    if not fresh or info.get("error"):
        native = "Unknown"
        if mode == "guardian" or overlap:
            warning = block
    else:
        automatic = any(s["timer"] not in ("apt-daily.timer", "dnf-makecache.timer") for s in sources)
        native = ("On" if enabled else "Paused by Guardian" if held else
                  "Off" if automatic else "No automatic timer")
        if mode == "guardian" and block:
            warning = block + " Guardian will not suppress OS updates."
        elif enabled and mode not in NATIVE and (overlap or mode == "guardian"):
            warning = "The OS can install updates outside Guardian maintenance windows."
        elif mode == "os" and not enabled and not held:
            warning = "OS managed, but no native installer is active."
        elif not enabled and not held and (coverage_gap or mode == "monitor"):
            warning = "No active OS installer or general Apply policy. Check coverage."
    return dict(agent_id=host.agent_id, hostname=host.hostname, ip=host.ip_address,
                mode=mode, backend=info.get("backend"), checked=info.get("checked"),
                sources=sources, native=native, fresh=fresh, warning=warning,
                blocked=block, error=info.get("error", ""),
                pending=(held != (mode == "guardian" and not block and expected)))


def active_watch_hosts(db):
    return {aid for cfg in db.scalars(select(CVEWatch.config).where(CVEWatch.enabled.is_(True)))
            if cfg.get("mode") != "notify" for aid in cfg.get("agent_ids", [])}


def observe(db, host: Host, report: Observation, now):
    host.update_evidence = dict(report.model_dump(exclude={"agent_id"}), checked=int(now.timestamp()))
    hold = host.update_mode == "guardian" and not describe(host, Coverage(db, now))["blocked"]
    db.commit()
    return {"hold": hold}
