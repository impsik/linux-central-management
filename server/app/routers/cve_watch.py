from datetime import datetime, timezone
from html import escape
from io import BytesIO
from textwrap import wrap
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import CVEWatch, Host, Job, JobRun
from ..services.cve_visibility import display_row
from ..services.audit import log_event
from ..services.cve_patch_policy import utc
from ..services.jobs import CVE_AUTO_PATCH, fail_queued_cve_patches
from ..services.watch_alerts import configured
from .cve_patch_policy import _require_policy_admin

router = APIRouter(prefix="/cve-watches", tags=["cve-watches"])


class WatchRequest(BaseModel):
    cve: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,30}$")
    agent_ids: list[str] = Field(min_length=1, max_length=1000)
    minutes: int = Field(default=15, ge=5, le=1440)
    mode: Literal["notify", "immediate", "window"] = "notify"
    channels: list[Literal["email", "slack", "teams"]] = Field(default_factory=list, max_length=3)


@router.get("")
def watches(db: Session = Depends(get_db), user=Depends(_require_policy_admin)):
    return {"channels": configured(), "enabled": settings.cve_patch_policy_scan_seconds > 0,
            "items": [dict(id=str(w.id), **w.config, states={aid: display_row(r) for aid, r in w.states.items()}, enabled=w.enabled,
                           created_at=utc(w.created_at), next_at=utc(w.next_at))
                      for w in db.scalars(select(CVEWatch).order_by(CVEWatch.created_at.desc()))]}


@router.post("")
def add_watch(body: WatchRequest, request: Request, db: Session = Depends(get_db), user=Depends(_require_policy_admin)):
    if set(body.channels) - set(configured()):
        raise HTTPException(422, "Notification channel unavailable")
    ids = set(db.scalars(select(Host.agent_id).where(Host.agent_id.in_(body.agent_ids))))
    if len(ids) != len(body.agent_ids):
        raise HTTPException(422, "Check selected hosts")
    body.channels = sorted(set(body.channels))
    watch = CVEWatch(cve=body.cve, config=body.model_dump(), owner_id=user.id, next_at=datetime.now(timezone.utc))
    db.add(watch)
    try:
        db.flush()
        log_event(db, action="cve_watch.create", actor=user, target_type="watch", target_id=str(watch.id),
                  meta=watch.config, request=request)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This CVE is already being watched")
    return {"id": str(watch.id)}


@router.post("/{key}/{action}")
def manage(key: UUID, action: Literal["pause", "resume", "check", "delete"], request: Request,
           db: Session = Depends(get_db), user=Depends(_require_policy_admin)):
    watch = db.get(CVEWatch, key, with_for_update=True)
    if not watch:
        raise HTTPException(404, "Watch not found")
    now = datetime.now(timezone.utc)
    if action in ("pause", "delete"):
        watch.enabled = False
        installs = select(Job.id).where(Job.job_type == CVE_AUTO_PATCH,
                                        Job.payload["watch_id"].as_string() == str(key))
        fail_queued_cve_patches(db, installs, "Watch paused", now)
        # Older installs lack the durable owner ID. Preserve only running
        # installations and outstanding follow-ups, never canceled history.
        if watch.owner_id and watch.config["mode"] in ("window", "immediate"):
            legacy = select(Job).join(JobRun, JobRun.job_id == Job.id).where(
                Job.id.in_(installs), Job.payload["watch_reboot_owner_id"].as_string().is_(None),
                Job.payload["reboot_if_needed"].as_boolean().is_(True),
                Job.payload["cve"].as_string() == watch.cve,
                JobRun.agent_id.in_(watch.config["agent_ids"]),
                (JobRun.status == "running") |
                JobRun.result["maintenance_reboot"]["status"].as_string().in_(("pending", "queued")))
            for job in db.scalars(legacy):
                job.payload = {**job.payload, "watch_reboot_owner_id": str(watch.owner_id)}
        if action == "delete":
            db.delete(watch)
    else:
        if action == "resume":
            watch.enabled, watch.owner_id = True, user.id
        if not watch.enabled:
            raise HTTPException(409, "Resume this watch first")
        watch.next_at = now
        watch.states = {k: {**v, "next": now.isoformat()} for k, v in watch.states.items()}
    log_event(db, action="cve_watch." + action, actor=user, target_type="watch", target_id=str(key),
              meta={"cve": watch.cve}, request=request)
    db.commit()
    return {"ok": True}


@router.get("/{key}/report")
def report(key: UUID, fmt: Literal["html", "pdf"] = "html", db: Session = Depends(get_db),
           user=Depends(_require_policy_admin)):
    watch = db.get(CVEWatch, key)
    if not watch:
        raise HTTPException(404, "Watch not found")
    lines = [f"Linux Guardian | {watch.cve}", f"Generated {datetime.now(timezone.utc).isoformat()}",
             f"{watch.config['mode']} | every {watch.config['minutes']} minutes | {'active' if watch.enabled else 'paused'}"]
    for aid in watch.config["agent_ids"]:
        row = display_row(watch.states.get(aid, {}))
        lines.extend(["", f"{row.get('hostname', aid)} | {row.get('os', '')} | {row.get('source', '')}",
                      f"{row.get('label', row.get('state', 'pending'))} | {row.get('detail', '')}",
                      "Packages: " + ", ".join(row.get("packages", []))])
        for k in ("kernel", "notices", "oval", "checked_at", "installed_at", "installed_packages", "patch_job", "services", "health_ok"):
            if k in row:
                value = ", ".join(row[k]) or "–" if isinstance(row[k], list) else str(row[k])
                lines.append(k.replace("_", " ").capitalize() + ": " + value)
        lines.extend(f"{e['time']}  {e['state']}  {e['detail']}" for e in row.get("history", []))
    if fmt == "html":
        return HTMLResponse("<!doctype html><meta charset=utf-8><title>CVE watch report</title>"
                            "<pre style='white-space:pre-wrap'>" + escape("\n".join(lines)) + "</pre>")
    from reportlab.pdfgen.canvas import Canvas
    output = BytesIO()
    canvas = Canvas(output)
    y = 800
    for line in lines:
        for part in wrap(line, width=85) or [""]:
            if y < 45:
                canvas.showPage()
                y = 800
            canvas.setFont("Helvetica", 10)
            canvas.drawString(35, y, part)
            y -= 14
    canvas.save()
    return Response(output.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{watch.cve}-watch.pdf"'})
