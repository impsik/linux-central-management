import json
import shutil
import subprocess
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from test_agent_updater import load


@pytest.fixture
def migration(tmp_path, monkeypatch):
    if not shutil.which('openssl') or not subprocess.check_output(['openssl', 'version']).startswith(b'OpenSSL 3.'):
        pytest.skip('OpenSSL 3 is required to verify the release in this test')
    remote = load('update-agent-remote')
    remote.BINARY = tmp_path / 'agent'
    remote.BINARY.write_bytes(b'legacy binary on disk and running')
    config = tmp_path / 'config'
    config.mkdir()
    remote.UPDATE_KEY = config / 'update-signing.pub'
    settings = {
        'agent-token': b'current-individual-token\n',
        'fleet-agent.env': b'FLEET_AGENT_ID=original-node\nFLEET_LABELS=role=production\n',
        'fleet-agent.service': b'Environment=FLEET_AGENT_ID=original-node\n',
        'terminal.crt': b'original console certificate',
        'terminal.key': b'original console key',
        'master-ca.crt': b'original Master CA',
    }
    for name, content in settings.items():
        (config / name).write_bytes(content)
    new = b'new agent binary'
    digest = remote.sha256(new)
    private = Ed25519PrivateKey.generate()
    key = private.public_key()
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = remote.sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    manifest = json.dumps({'schema': 1, 'version': 'dev', 'artifacts': {'amd64': {'sha256': digest, 'size': len(new)}}})
    state = SimpleNamespace(startups=[], identity='original-node', active=False, binary=new, bundle={
        'agent_id': 'original-node', 'public_key': pem.decode(),
        'release': {'manifest': manifest, 'signature': private.sign(manifest.encode()).hex()},
    })
    original = remote.BINARY.read_bytes()
    monkeypatch.setattr(remote, 'verify_identity', lambda expected=None: '123' if expected in (None, state.identity) else pytest.fail('agent ID changed'))
    monkeypatch.setattr(remote, 'running_binary', lambda pid: original)
    monkeypatch.setattr(remote, 'verify_running', lambda expected: pytest.fail('wrong executable')
                        if remote.sha256(remote.BINARY.read_bytes()) != expected else None)
    monkeypatch.setattr(remote, 'running_environment', lambda _: {
        'FLEET_AGENT_ID': state.identity, 'FLEET_SERVER_URL': 'https://master.example.test',
        'FLEET_AGENT_TOKEN_FILE': str(config / 'agent-token'), 'SSL_CERT_FILE': str(config / 'master-ca.crt'),
    })
    monkeypatch.setattr(remote, 'command', lambda *args: 'root')
    monkeypatch.setattr(remote.platform, 'machine', lambda: 'x86_64')
    monkeypatch.setattr(remote, 'configuration_hashes', lambda: {p.name: remote.sha256(p.read_bytes()) for p in config.iterdir()})
    real_run = subprocess.run

    def run(args, **kwargs):
        if args[0] == 'systemctl':
            assert args[1:] == ['restart', 'fleet-agent.service']
            state.startups.append((remote.BINARY.read_bytes(), remote.UPDATE_KEY.exists()))
        else:
            return real_run(args, **kwargs)

    monkeypatch.setattr(remote.subprocess, 'run', run)

    def open_client(env, agent_id, token):
        assert env['FLEET_SERVER_URL'] == 'https://master.example.test'
        assert agent_id == 'original-node' and token == 'current-individual-token'

        def get(path, limit, timeout=30):
            if path == '/agent/releases/migration':
                return json.dumps(dict(state.bundle, active_key=fingerprint if state.active else None)).encode()
            assert path == f'/agent/releases/amd64/{digest}' and limit == len(new)
            return state.binary
        return get

    monkeypatch.setattr(remote, 'migration_client', open_client)
    return remote, state, config, settings, new


def test_migration_keeps_identity_and_configuration_and_is_repeatable(migration):
    remote, state, config, settings, new = migration
    state.active = True
    assert remote.migrate_https() == {'status': 'updated', 'agent_id': 'original-node', 'sha256': remote.sha256(new)}
    assert state.startups == [(new, True)]
    assert remote.UPDATE_KEY.read_text() == state.bundle['public_key']
    assert {name: (config / name).read_bytes() for name in settings} == settings
    assert remote.migrate_https()['status'] == 'already_enabled'
    assert state.startups == [(new, True)]


@pytest.mark.parametrize(('change', 'expected'), [
    ('digest', 'checksum mismatch'), ('signature', 'signature verification failed'), ('identity', 'different agent'),
])
def test_migration_rejects_bad_release_before_writing(migration, change, expected):
    remote, state, config, settings, new = migration
    if change == 'digest':
        state.binary = b'x' * len(new)
    elif change == 'signature':
        state.bundle['release']['signature'] = '00' * 64
    else:
        state.bundle['agent_id'] = 'other-node'
    with pytest.raises(RuntimeError, match=expected):
        remote.migrate_https()
    assert not state.startups and not remote.UPDATE_KEY.exists()
    assert {name: (config / name).read_bytes() for name in settings} == settings


def test_migration_restores_binary_and_removes_new_pin_if_registration_fails(migration, monkeypatch):
    remote, state, config, settings, new = migration
    original = remote.BINARY.read_bytes()
    times = iter([0, 36])
    monkeypatch.setattr(remote, 'time', SimpleNamespace(monotonic=lambda: next(times)))
    with pytest.raises(RuntimeError, match='previous binary restored and running'):
        remote.migrate_https()
    assert remote.BINARY.read_bytes() == original
    assert state.startups == [(new, True), (original, False)]
    assert not remote.UPDATE_KEY.exists()
    assert {name: (config / name).read_bytes() for name in settings} == settings


def test_migration_preserves_a_conflicting_existing_signing_pin(migration):
    remote, state, _, _, _ = migration
    key = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    remote.UPDATE_KEY.write_bytes(key)
    with pytest.raises(RuntimeError, match='differs from the existing pin'):
        remote.migrate_https()
    assert remote.UPDATE_KEY.read_bytes() == key
    assert not state.startups
