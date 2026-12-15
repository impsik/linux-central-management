"""One local-day report per portal. Delivery channels are opt-in server settings."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from io import BytesIO
import json
import logging
import smtplib
from zoneinfo import ZoneInfo
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, select
from ..config import settings
from ..db import SessionLocal
from ..models import Job, JobRun, CVEPatchPolicy, PolicySummary
from .cve_patch_policy import lock_policy, utc
from .jobs import CVE_AUTO_PATCH
from .teams import post_teams_message

logger = logging.getLogger(__name__)


def summary(db, policy, now):
    report = policy.report or {}
    findings = report.get("findings", [])
    runs = db.execute(select(JobRun, Job.payload).join(Job, Job.id == JobRun.job_id).where(
        Job.job_type == CVE_AUTO_PATCH, Job.payload["policy_revision"].as_integer().is_not(None),
        JobRun.finished_at > now - timedelta(hours=24), JobRun.finished_at <= now))
    patched, fixes, reboots, errors, services = set(), set(), set(), [], set()
    count = 0
    durations = []
    for run, payload in runs:
        count += 1
        data = run.result or {}
        reboot = (data.get("maintenance_reboot") or {}).get("status")
        if data.get("outcome") == "applied":
            patched.add(run.agent_id)
            fixes.add((run.agent_id, payload["cve"]))
            for cve in set(data.get("verified_cves", [])) & set(payload.get("related_cves", [])):
                fixes.add((run.agent_id, cve))
            services.update((run.agent_id, unit) for unit in data.get("restarted_services", []))
            if run.started_at:
                durations.append(max(0, (utc(run.finished_at) - utc(run.started_at)).total_seconds()))
        if reboot == "verified":
            reboots.add(run.agent_id)
        if ((run.status == "failed" and reboot != "verified") or data.get("health_ok") is False
                or reboot in {"failed", "expired", "agent_update_required"}):
            errors.append({"agent":run.agent_id, "cve":payload["cve"], "error":(run.error or reboot or "Health check failed")[:180]})
    ready = {s["agent_id"] for s in report.get("hosts", []) if s["state"] == "ready"}
    if policy.mode == "apply":
        ready &= set(policy.apply_agent_ids)
    names = {s["agent_id"]:s.get("hostname") for s in report.get("hosts", [])}
    for item in errors:
        item["host"] = names.get(item["agent"]) or item["agent"]
    complete = report.get("total") == len(findings) and not report.get("discovery_pending")
    critical = sum((r["severity"] >= 9 if r.get("severity") is not None
                    else r.get("vendor_severity") == "critical") for r in findings)
    actionable = {r["agent_id"] for r in findings if r["decision"] not in
                  {"excluded", "report", "below_minimum", "outside_apply_scope", "awaiting_fix"}}
    scanned = sum(h["state"] == "ready" for h in report.get("hosts", []))
    return dict(at=now.isoformat(), scanned=report.get("generated_at"), timezone=policy.timezone,
                mode=policy.mode, ready=scanned, total=len(report.get("hosts", [])), complete=complete,
                compliance=round(100*len(ready-actionable)/len(ready), 1) if complete and ready else None,
                findings=report.get("total"), critical=critical if complete else None, patched=len(patched),
                resolved=len(fixes), verified=len(reboots), services=len(services), runs=count,
                failed=len(errors), issues=errors[:10],
                success_rate=round(100*(count-len(errors))/count, 1) if count else None,
                mean_seconds=round(sum(durations)/len(durations)) if durations else None,
                overdue=sum(bool(r.get("deadline") and datetime.fromisoformat(r["deadline"]) < now)
                            for r in findings if r["decision"] not in {"excluded","report","below_minimum","outside_apply_scope"}))


def overview(db, now):
    policy = db.get(CVEPatchPolicy, 1)
    if not policy:
        return None
    data = summary(db, policy, now)
    days = db.scalars(select(PolicySummary).order_by(PolicySummary.day.desc()).limit(30))
    data["days"] = [{"day":d.day, "delivery":d.delivery, **{k:d.data.get(k) for k in
                     ("findings","resolved","success_rate","compliance","mean_seconds")}} for d in days][::-1]
    return data


def lines(data):
    return [f"Generated {data['at']} · previous 24 hours",
            f"Policy mode: {data['mode']} · Last scan: {data['scanned'] or 'unavailable'}",
            f"Scan coverage: {data['ready']} of {data['total']} hosts",
            f"Hosts patched: {data['patched']}", f"Verified CVE fixes by host: {data['resolved']}",
            f"Services restarted: {data['services']}", f"Reboots verified: {data['verified']}",
            f"Runs requiring attention: {data['failed']} of {data['runs']}"]


def pdf(data):
    from reportlab.pdfgen.canvas import Canvas
    output = BytesIO()
    canvas = Canvas(output, pagesize=(595,842))
    canvas.setTitle("Linux Guardian daily patch report")
    canvas.setFont("Helvetica-Bold", 18)
    canvas.drawString(40, 790, "Linux Guardian   /   Daily patch report")
    canvas.setFont("Helvetica", 11)
    y = 748
    for line in lines(data):
        canvas.drawString(40, y, line)
        y -= 23
    canvas.setFont("Helvetica-Bold", 12)
    canvas.drawString(40, y-15, "Recent issues (up to ten)")
    canvas.setFont("Helvetica", 10)
    for issue in data["issues"]:
        y -= 46
        canvas.drawString(40, y, f"{issue['host']}   {issue['cve']}"[:90])
        canvas.drawString(40, y-15, " ".join(issue["error"].split())[:96])
    canvas.save()
    return output.getvalue()


def email_report(data):
    msg = EmailMessage()
    msg["Subject"] = "Linux Guardian daily patch report"
    msg["From"] = "linux-guardian@localhost"
    msg["To"] = settings.policy_digest_recipient
    msg.set_content("\n".join(lines(data)))
    msg.add_attachment(pdf(data), maintype="application", subtype="pdf", filename="patches.pdf")
    with smtplib.SMTP(settings.policy_digest_smtp, timeout=10) as smtp:
        if settings.policy_digest_smtp not in {"localhost", "127.0.0.1"}:
            import ssl
            smtp.starttls(context=ssl.create_default_context())
        smtp.send_message(msg)


def deliver(data):
    # External webhooks receive aggregate counts only, never hostnames or error logs.
    totals = {k:v for k,v in data.items() if k != "issues"}
    def post(secret, payload):
        url = secret.get_secret_value()
        if urlsplit(url).scheme != "https":
            raise ValueError("HTTPS required")
        httpx.post(url, json=payload, timeout=10, follow_redirects=False).raise_for_status()
    def teams():
        if urlsplit(settings.teams_webhook_url).scheme != "https":
            raise ValueError("HTTPS required")
        post_teams_message(settings.teams_webhook_url, "Daily patch report", lines(data))

    channels = {
        "email": (settings.policy_digest_recipient, lambda: email_report(data)),
        "webhook": (settings.policy_digest_webhook, lambda: post(settings.policy_digest_webhook, totals)),
        "slack": (settings.policy_digest_slack, lambda: post(settings.policy_digest_slack, {"text":"\n".join(lines(data))})),
        "teams": (settings.policy_digest_teams and settings.teams_webhook_url,
                  teams),
        "syslog": (settings.policy_digest_syslog, lambda: syslog_totals(totals)),
    }
    states = {}
    for channel, (enabled, send) in channels.items():
        if enabled:
            try:
                send()
                states[channel] = "sent"
            except Exception:
                logger.warning("Policy digest delivery failed (%s)", channel)
                states[channel] = "failed"
    return states


def syslog_totals(totals):
    import syslog
    syslog.syslog(syslog.LOG_INFO, "guardian.patch " + json.dumps(totals))


def tick(now):
    with SessionLocal() as db:
        policy = lock_policy(db)
        if not policy:
            return
        local = now.astimezone(ZoneInfo(policy.timezone))
        day = local.date().isoformat()
        if local.hour < 7 or db.get(PolicySummary, day):
            return
        data = summary(db, policy, now)
        db.add(PolicySummary(day=day, data=data, delivery={"digest":"pending"}))
        db.execute(delete(PolicySummary).where(PolicySummary.day < (local.date()-timedelta(days=30)).isoformat()))
        db.commit()
        states = deliver(data)
        db.get(PolicySummary, day).delivery = states
        db.commit()


async def digest_loop(stop):
    while not stop.is_set():
        try:
            await asyncio.to_thread(tick, datetime.now(timezone.utc))
        except Exception:
            logger.exception("Daily patch digest unavailable")
        try:
            await asyncio.wait_for(stop.wait(), timeout=300)
        except TimeoutError:
            pass
