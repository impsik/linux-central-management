from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from test_onboarding_api import setup_api  # noqa: F401
import pytest


def public_key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def test_console_profile_limits_and_isolation(setup_api):
    from app.routers.sshkeys import router
    client, _ = setup_api
    client.app.include_router(router)
    path = '/sshkeys/console'
    assert client.get(path).status_code == 401

    first, second = public_key(), public_key()
    client.cookies.set('fleet_session', 'operator')
    assert client.put(path + '/1', json={'public_key': first}).status_code == 200
    assert client.put(path + '/2', json={'public_key': second}).status_code == 404
    assert client.put(path + '/1', json={'public_key': 'ssh-ed25519 YWE='}).status_code == 400
    assert client.put(path + '/1', json={'public_key': second}).status_code == 200
    profile = client.get(path).json()
    assert profile['limit'] == 1 and profile['keys']['1']['public_key'] == second

    client.cookies.set('fleet_session', 'admin')
    assert client.get(path).json() == {'limit': 2, 'keys': {}}
    assert client.put(path + '/1', json={'public_key': first}).status_code == 200
    assert client.put(path + '/2', json={'public_key': first + ' same key'}).status_code == 409
    assert client.put(path + '/2', json={'public_key': second}).status_code == 200
    assert client.delete(path + '/1').status_code == 200
    assert set(client.get(path).json()['keys']) == {'2'}

    client.cookies.set('fleet_session', 'operator')
    assert client.get(path).json() == profile


def test_delegation_accepts_only_ssh_user_authentication():
    from app.terminal_ssh import authentication_algorithm, ssh_string
    key = ssh_string(b'ssh-ed25519') + ssh_string(b'a' * 32)
    data = (ssh_string(b'a' * 32) + b'\x32' + ssh_string(b'operator-a') + ssh_string(b'ssh-connection')
            + ssh_string(b'publickey') + b'\x01' + ssh_string(b'ssh-ed25519') + ssh_string(key))
    assert authentication_algorithm(data, 'operator-a', key) == b'ssh-ed25519'
    for altered in (data[:-1], data + b'extra', data.replace(b'publickey', b'passwordX')):
        with pytest.raises(ValueError):
            authentication_algorithm(altered, 'operator-a', key)
    with pytest.raises(ValueError):
        authentication_algorithm(data, 'other-user', key)


def test_terminal_uses_only_saved_console_key(monkeypatch):
    import importlib
    from fastapi.testclient import TestClient
    from test_terminal_audit import _boot_app, _create_session

    app = _boot_app(monkeypatch)
    terminal = importlib.import_module('app.routers.terminal_ws')
    key = public_key()

    async def fake_console(ws, hostname, agent_id, username, keys):
        assert (hostname, agent_id, username) == ('192.0.2.55', 'srv-terminal', 'operator-a')
        assert [item['public_key'] for item in keys] == [key]
        await ws.send_text('SSH verified')

    monkeypatch.setattr(terminal, 'ssh_console', fake_console)
    with TestClient(app) as client:
        token = _create_session('operator-ssh', 'operator')
        client.cookies.set('fleet_session', token)
        client.cookies.set('fleet_csrf', 'fake-csrf')
        saved = client.put('/sshkeys/console/1', json={'public_key': key}, headers={'X-CSRF-Token': 'fake-csrf'})
        assert saved.status_code == 200, saved.text
        with client.websocket_connect('/ws/terminal/srv-terminal?ssh_user=operator-a&ssh_keys=1') as session:
            assert session.receive_text() == 'SSH verified'
        with client.websocket_connect('/ws/terminal/srv-terminal?ssh_user=operator-a&ssh_keys=2') as session:
            assert 'saved Console SSH keys' in session.receive_text()
