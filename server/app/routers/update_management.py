from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import require_ui_user
from ..models import Host
from ..services.audit import log_event
from ..services.baseline import visible_hosts
from ..services.rbac import is_admin, require_admin
from ..services.update_management import Coverage, Mode, active_watch_hosts, describe

router = APIRouter(prefix="/update-management", tags=["update management"])


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Mode
    agent_ids: list[str] = Field(min_length=1, max_length=1000)
    confirm: bool = Field(strict=True)


@router.get("")
def overview(db: Session = Depends(get_db), user=Depends(require_ui_user)):
    coverage = Coverage(db, datetime.now(timezone.utc))
    watches = active_watch_hosts(db)
    return {"can_manage": is_admin(user),
            "hosts": [describe(h, coverage, watches) for h in visible_hosts(db, user)]}


@router.put("")
def change(body: Change, request: Request, db: Session = Depends(get_db), user=Depends(require_ui_user)):
    require_admin(user)
    if not body.confirm or len(set(body.agent_ids)) != len(body.agent_ids):
        raise HTTPException(400, "Confirm a unique list of targets.")
    hosts = list(db.scalars(select(Host).where(Host.agent_id.in_(body.agent_ids))
                           .order_by(Host.agent_id).with_for_update()))
    if len(hosts) != len(body.agent_ids):
        raise HTTPException(404, "Selection contains an unknown host.")
    coverage = Coverage(db, datetime.now(timezone.utc))
    if body.mode == "guardian":
        for host in hosts:
            reason = describe(host, coverage)["blocked"]
            if reason:
                raise HTTPException(409, f"{host.hostname}: {reason}")
    for host in hosts:
        previous = host.update_mode or "restore"
        host.update_mode = None if body.mode == "restore" else body.mode
        log_event(db, action="updates.mode", actor=user, request=request,
                  target_type="agent", target_id=host.agent_id, target_name=host.hostname,
                  meta={"previous": previous, "mode": body.mode})
    db.commit()
    return {"updated": len(hosts), "mode": body.mode}
