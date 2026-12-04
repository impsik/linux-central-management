import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import require_admin_user
from ..models import Host
from ..services.agent_auth import require_agent_token_dep
from ..services.agent_releases import migration_helper_path, queue_agent_update, signed_release
from ..services.enrollment import artifact_metadata, artifact_path

router = APIRouter(tags=['agent updates'])


class UpdateTargets(BaseModel):
    agent_ids: list[str] = Field(min_length=1, max_length=500)


@router.post('/agent-updates')
def schedule_update(payload: UpdateTargets, request: Request, db: Session = Depends(get_db), user=Depends(require_admin_user)):
    try:
        return queue_agent_update(db, payload.agent_ids, actor=user, request=request)
    except (OSError, ValueError) as exc:
        raise HTTPException(503, 'Signed agent release is unavailable on the Master') from exc


def require_signed_https_agent(request: Request, _=Depends(require_agent_token_dep)) -> str:
    if (request.url.scheme != 'https' or getattr(request.state, 'agent_auth_kind', '') != 'per_agent'
            or not getattr(request.state, 'agent_hmac_verified', False)):
        raise HTTPException(403, 'Release downloads require a signed HTTPS request from an individual agent')
    return request.state.agent_auth_agent_id


@router.get('/agent/releases/migrate.py')
def download_migration_helper(request: Request):
    if request.url.scheme != 'https':
        raise HTTPException(403, 'The migration helper requires HTTPS')
    path = migration_helper_path()
    if not path.is_file():
        raise HTTPException(503, 'Agent migration helper is unavailable on the Master')
    return FileResponse(path, media_type='text/plain', headers={'Cache-Control': 'no-store'})


@router.get('/agent/releases/migration')
def migration_release(agent_id: str = Depends(require_signed_https_agent), db: Session = Depends(get_db)):
    row = db.execute(select(Host.agent_update_key).where(Host.agent_id == agent_id)).one_or_none()
    if row is None:
        raise HTTPException(404, 'Unknown agent')
    try:
        release, _, public_key = signed_release()
    except (OSError, ValueError) as exc:
        raise HTTPException(503, 'Signed agent release is unavailable on the Master') from exc
    return JSONResponse({'agent_id': agent_id, 'active_key': row.agent_update_key,
                         'release': release, 'public_key': public_key}, headers={'Cache-Control': 'no-store'})


@router.get('/agent/releases/{arch}/{digest}', dependencies=[Depends(require_signed_https_agent)])
def download_release(arch: str, digest: str):
    if not re.fullmatch('[0-9a-f]{64}', digest):
        raise HTTPException(404, 'Unknown agent artifact')
    try:
        path = artifact_path(arch)
        if artifact_metadata(path)['sha256'] != digest:
            raise ValueError('release is no longer served')
    except (ValueError, OSError) as exc:
        raise HTTPException(404, 'Unknown agent artifact') from exc
    return FileResponse(path, media_type='application/octet-stream', headers={'Cache-Control': 'no-store'})
