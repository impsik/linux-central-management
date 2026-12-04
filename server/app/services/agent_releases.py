"""Build signed manifests for the agent binaries in this Master image."""
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from ..models import Host, Job, JobRun
from ..version import APP_VERSION
from .audit import log_event
from .enrollment import artifact_metadata, artifact_path, enrollment_path
from .jobs import create_job_with_runs


def signed_release() -> tuple[dict, str, str]:
    key = serialization.load_pem_private_key(enrollment_path('update-signing.key').read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Expected an Ed25519 agent update signing key')
    public_key = key.public_key()
    public_der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    public_pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    fingerprint = hashlib.sha256(public_der).hexdigest()
    manifest = json.dumps({
        'schema': 1,
        'version': APP_VERSION,
        'artifacts': {arch: artifact_metadata(artifact_path(arch)) for arch in ('amd64', 'arm64')},
    }, sort_keys=True, separators=(',', ':'))
    return {'manifest': manifest, 'signature': key.sign(manifest.encode()).hex()}, fingerprint, public_pem


def migration_helper_path() -> Path:
    parents = Path(__file__).resolve().parents
    image_helper = parents[2] / 'scripts/update-agent-remote.py'
    return image_helper if image_helper.is_file() else parents[3] / 'scripts/update-agent-remote.py'


def queue_agent_update(db, agent_ids=None, *, actor=None, request=None):
    release, fingerprint, _ = signed_release()
    query = select(Host.agent_id, Host.agent_update_key).order_by(Host.agent_id).with_for_update()
    if agent_ids is not None:
        query = query.where(Host.agent_id.in_(agent_ids))
    hosts = dict(db.execute(query).all())
    missing = sorted(set(agent_ids or ()) - hosts.keys())
    unsupported = [agent_id for agent_id, key in hosts.items() if key != fingerprint]
    supported = [agent_id for agent_id, key in hosts.items() if key == fingerprint]
    active = set(db.scalars(select(JobRun.agent_id).join(Job, JobRun.job_id == Job.id).where(
        Job.job_type == 'agent-update', JobRun.status.in_(('queued', 'running')), JobRun.agent_id.in_(supported),
    )))
    queued = [agent_id for agent_id in supported if agent_id not in active]
    job_id = None
    if queued:
        job_id = create_job_with_runs(db=db, job_type='agent-update', payload={'release': release},
                                      agent_ids=queued, created_by=actor.username if actor else 'installer',
                                      commit=False).job_key
        log_event(db, action='agent.update.queued', actor=actor, request=request, target_type='job', target_id=job_id,
                  meta={'agent_count': len(queued), 'version': APP_VERSION})
    db.commit()
    return {'job_id': job_id, 'version': APP_VERSION, 'queued': queued, 'already_pending': sorted(active),
            'unsupported': unsupported, 'unknown': missing}
