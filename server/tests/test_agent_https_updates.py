import hashlib
import hmac
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import select

from test_onboarding_api import setup_api


@pytest.fixture
def release_api(setup_api, monkeypatch, tmp_path):
    from app.models import Host
    from app.routers import agent_releases
    from app.services import agent_auth

    client, db = setup_api
    client.app.include_router(agent_releases.router)
    client.base_url = 'https://fleet.example.test'
    private = Ed25519PrivateKey.generate()
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()
    (tmp_path / 'update-signing.key').write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    for arch in ('amd64', 'arm64'):
        (tmp_path / ('fleet-agent-' + arch)).write_bytes(arch.encode())
    monkeypatch.setenv('FLEET_ENROLLMENT_CERT_DIR', str(tmp_path))
    monkeypatch.setenv('FLEET_ENROLLMENT_AGENT_DIR', str(tmp_path))
    token_hash = hashlib.sha256(b'host-secret').hexdigest()
    monkeypatch.setattr(agent_auth, '_agent_token_hash', lambda agent_id: token_hash if agent_id == 'ready' else None)
    monkeypatch.setattr(agent_auth, '_log_agent_auth_failure', lambda *args: None)
    monkeypatch.setattr(agent_auth.settings, 'agent_shared_token', 'shared-secret')
    monkeypatch.setattr(agent_auth.settings, 'agent_shared_token_allow_runtime', True)
    monkeypatch.setattr(agent_auth.settings, 'agent_hmac_required', True)
    db.add_all([
        Host(agent_id='ready', hostname='ready', agent_update_key=fingerprint),
        Host(agent_id='legacy', hostname='legacy'),
        Host(agent_id='other-signer', hostname='other-signer', agent_update_key='0' * 64),
    ])
    db.commit()
    return client, db, private.public_key(), tmp_path


def test_only_admin_schedules_signed_release_and_duplicate_stays_pending(release_api):
    from app.models import Job, JobRun
    from app.services.jobs import build_agent_job_payload

    client, db, key, _ = release_api
    targets = {'agent_ids': ['ready', 'legacy', 'other-signer', 'missing']}
    assert client.post('/agent-updates', json=targets).status_code == 401
    client.cookies.set('fleet_session', 'operator')
    assert client.post('/agent-updates', json=targets).status_code == 403
    client.cookies.set('fleet_session', 'admin')
    response = client.post('/agent-updates', json=targets)
    assert response.status_code == 200, response.text
    report = response.json()
    assert report['queued'] == ['ready']
    assert report['unsupported'] == ['legacy', 'other-signer'] and report['unknown'] == ['missing']
    job = db.scalar(select(Job))
    assert db.scalar(select(JobRun)).agent_id == 'ready'
    release = build_agent_job_payload(job, 'ready')['release']
    key.verify(bytes.fromhex(release['signature']), release['manifest'].encode())
    manifest = json.loads(release['manifest'])
    assert manifest['schema'] == 1 and manifest['version'] == report['version']
    assert manifest['artifacts']['arm64']['sha256'] == hashlib.sha256(b'arm64').hexdigest()
    retry = client.post('/agent-updates', json=targets).json()
    assert retry['already_pending'] == ['ready'] and retry['job_id'] is None


def signed_headers(path):
    ts = str(int(time.time()))
    key = hashlib.sha256(b'host-secret').hexdigest().encode()
    message = '\n'.join(['GET', path, ts, hashlib.sha256(b'').hexdigest()]).encode()
    return {'X-Fleet-Agent-Token': 'host-secret', 'X-Fleet-Agent-ID': 'ready',
            'X-Fleet-Agent-Timestamp': ts, 'X-Fleet-Agent-Signature': hmac.new(key, message, 'sha256').hexdigest()}


def test_download_requires_signed_individual_https_and_serves_only_pinned_hash(release_api):
    client, _, _, directory = release_api
    path = '/agent/releases/amd64/' + hashlib.sha256(b'amd64').hexdigest()
    assert client.get(path).status_code == 401
    assert client.get(path, headers={'X-Fleet-Agent-Token': 'shared-secret'}).status_code == 403
    assert client.get(path, headers={'X-Fleet-Agent-Token': 'host-secret', 'X-Fleet-Agent-ID': 'ready'}).status_code == 401
    assert client.get('http://fleet.example.test' + path, headers=signed_headers(path)).status_code == 403
    response = client.get(path, headers=signed_headers(path))
    assert response.status_code == 200 and response.content == b'amd64'
    (directory / 'fleet-agent-amd64').write_bytes(b'new build')
    assert client.get(path, headers=signed_headers(path)).status_code == 404


def test_migration_serves_a_public_helper_and_scoped_signed_metadata(release_api):
    from app.models import Host

    client, db, key, _ = release_api
    helper_path = '/agent/releases/migrate.py'
    assert client.get('http://fleet.example.test' + helper_path).status_code == 403
    helper = client.get(helper_path)
    assert helper.status_code == 200 and 'def migrate_https' in helper.text
    assert helper.headers['cache-control'] == 'no-store'
    metadata = '/agent/releases/migration'
    assert client.get(metadata).status_code == 401
    assert client.get(metadata, headers={'X-Fleet-Agent-Token': 'shared-secret'}).status_code == 403
    assert client.get('http://fleet.example.test' + metadata, headers=signed_headers(metadata)).status_code == 403

    response = client.get(metadata, headers=signed_headers(metadata))
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    bundle = response.json()
    assert bundle['agent_id'] == 'ready'
    assert bundle['active_key'] == db.scalar(select(Host.agent_update_key).where(Host.agent_id == 'ready'))
    release = bundle['release']
    key.verify(bytes.fromhex(release['signature']), release['manifest'].encode())
    assert bundle['public_key'].encode() == key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert set(bundle) == {'agent_id', 'active_key', 'release', 'public_key'}
