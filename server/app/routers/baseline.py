from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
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
