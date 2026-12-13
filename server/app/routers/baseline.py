from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import require_admin_user, require_ui_user
from ..services import baseline
from ..services.jobs import push_job_to_agents

router = APIRouter(prefix="/baseline", tags=["security baseline"])


@router.get("")
def report(db: Session = Depends(get_db), user=Depends(require_ui_user)):
    return baseline.overview(db, user, datetime.now(timezone.utc))


@router.post("/scan")
async def scan(request: Request, agent: str | None = None, db: Session = Depends(get_db),
               user=Depends(require_admin_user)):
    key, targets = baseline.queue(db, datetime.now(timezone.utc), agent, user, request)
    db.commit()
    if targets:
        await push_job_to_agents(agent_ids=targets, job_payload_builder=lambda aid: {"job_id": key})
    return {"job_id": key, "queued": len(targets)}


class ExceptionEdit(BaseModel):
    agent: str = Field(min_length=1, max_length=160)
    control: str
    reason: str = Field(min_length=1, max_length=240)
    days: int = Field(ge=0, le=90, strict=True)


@router.post("/exceptions")
def edit_exception(body: ExceptionEdit, request: Request, db: Session = Depends(get_db),
                   user=Depends(require_admin_user)):
    from ..models import BaselineException, BaselineSample, Host
    from ..services.audit import log_event
    now = datetime.now(timezone.utc)
    if body.control not in baseline.CHECKS or not body.reason.strip():
        raise HTTPException(422, "Select a check and supply a reason")
    host = db.scalar(select(Host).where(Host.agent_id == body.agent).with_for_update())
    if not host:
        raise HTTPException(404, "Host not found")
    exc = db.get(BaselineException, (host.id, body.control))
    if body.days:
        latest = db.scalar(select(BaselineSample).where(BaselineSample.host_id == host.id,
                           BaselineSample.observed_at > now - timedelta(hours=36))
                           .order_by(BaselineSample.observed_at.desc()).limit(1))
        failure = baseline.last_failures(db, [body.agent]).get(body.agent)
        if (not latest or latest.checks.get(body.control) != "fail" or
                (failure and baseline.utc(failure) > baseline.utc(latest.observed_at))):
            raise HTTPException(409, "A fresh failed check is required")
        if exc and baseline.utc(exc.until) > now:
            raise HTTPException(409, "Exception already active")
        until = now + timedelta(days=body.days)
        db.merge(BaselineException(host_id=host.id, control=body.control, actor=user.username,
                                   reason=body.reason.strip(), until=until))
    else:
        if not exc:
            raise HTTPException(404, "Exception not found")
        db.delete(exc)
        until = None
    log_event(db, action="baseline.exception.grant" if until else "baseline.exception.revoke",
              actor=user, request=request, target_type="host", target_id=host.agent_id, target_name=host.hostname,
              meta={"control": body.control, "reason": body.reason.strip(), "until": until.isoformat() if until else None})
    db.commit()
    return {"until": until}


@router.get("/evidence")
def export(request: Request, start: datetime, end: datetime, signed: bool = True,
           db: Session = Depends(get_db), user=Depends(require_admin_user)):
    from fastapi.responses import Response
    from ..services import evidence
    from ..services.audit import log_event
    now = datetime.now(timezone.utc)
    if not start.tzinfo or not end.tzinfo or not timedelta(0) < end-start <= timedelta(days=32) or start >= now:
        raise HTTPException(422, "Select a period of up to 32 days with a time zone")
    end = min(end, now)
    data = evidence.events(db, start, end)
    if signed:
        data = evidence.bundle(db, user, start, end, now, data)
    filename = "guardian-evidence.zip" if signed else "guardian-audit.jsonl"
    log_event(db, action="baseline.export", actor=user, request=request, target_type="report",
              target_name=filename, meta={"from": start.isoformat(), "until": end.isoformat()})
    db.commit()
    return Response(data, media_type="application/zip" if signed else "application/x-ndjson",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control":"no-store"})


class Interval(BaseModel):
    hours: int = Field(strict=True)


@router.post("/schedule")
def schedule(body: Interval, request: Request, db: Session = Depends(get_db), user=Depends(require_admin_user)):
    from ..models import BaselineSchedule
    from ..services.audit import log_event
    if body.hours not in (0, 1, 6, 12, 24):
        raise HTTPException(422, "Unsupported interval")
    row = db.scalar(select(BaselineSchedule).where(BaselineSchedule.id == 1).with_for_update())
    if not row:
        row = BaselineSchedule(id=1)
        db.add(row)
    row.hours = body.hours
    row.next_at = datetime.now(timezone.utc) if body.hours else None
    log_event(db, action="baseline.schedule", actor=user, request=request, target_type="schedule",
              target_name="Security baseline", meta={"hours": body.hours})
    db.commit()
    return baseline.schedule_info(db)
