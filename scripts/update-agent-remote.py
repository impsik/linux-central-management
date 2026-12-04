#!/usr/bin/env python3
"""Replace an existing agent in place or enable its HTTPS update capability.

Never writes agent identity, tokens, environment, certificates or systemd units.
All helpers are importable so tests can replace OS interaction.
"""
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

BINARY = Path('/opt/fleet-agent/fleet-agent')
SERVICE = 'fleet-agent.service'
LOCK = Path('/run/fleet-agent-update.lock')
UPDATE_KEY = Path('/etc/fleet-agent/update-signing.pub')
MASTER_CA = Path('/etc/fleet-agent/master-ca.crt')
MAX_ARTIFACT_SIZE = 64 * 1024 * 1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True, timeout=20).strip()


def running_pid():
    pid = command('systemctl', 'show', SERVICE, '--property=MainPID', '--value')
    if not pid.isdigit() or int(pid) <= 0:
        raise RuntimeError('Agent service has no running process')
    return pid


def running_environment(pid):
    return dict(os.fsdecode(entry).split('=', 1)
                for entry in Path('/proc', pid, 'environ').read_bytes().split(b'\0') if b'=' in entry)


def verify_identity(expected_id=None):
    if os.geteuid() != 0:
        raise RuntimeError('Passwordless sudo/root access is required')
    start = command('systemctl', 'show', SERVICE, '--property=ExecStart', '--value')
    if 'path=/opt/fleet-agent/fleet-agent ' not in start:
        raise RuntimeError('Unexpected agent executable; custom installation left unchanged')
    if command('systemctl', 'is-active', SERVICE) != 'active':
        raise RuntimeError('Agent service is inactive; left unchanged')
    pid = running_pid()
    if expected_id is not None and (running_environment(pid).get('FLEET_AGENT_ID') or 'srv-001') != expected_id:
        raise RuntimeError('Agent identity does not match the Master inventory; left unchanged')
    if BINARY.is_symlink() or not BINARY.is_file():
        raise RuntimeError('Agent binary must be a regular file')
    return pid


def configuration_hashes():
    paths = [Path('/etc/fleet-agent.env'), Path('/etc/systemd/system/fleet-agent.service'),
             Path('/var/lib/fleet-agent/agent-token')]
    for folder in ('/etc/fleet-agent', '/etc/systemd/system/fleet-agent.service.d'):
        paths.extend(sorted(Path(folder).rglob('*')))
    return {str(path): sha256(path.read_bytes()) for path in paths if path.is_file()}


def running_binary(pid):
    return Path('/proc', pid, 'exe').read_bytes()


def replace_file(data, destination, mode):
    fd, name = tempfile.mkstemp(prefix='.fleet-agent-update-', dir=destination.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def replace_binary(data, destination=None):
    replace_file(data, destination or BINARY, 0o755)


def verify_running(expected_hash):
    # A process appearing for an instant is not sufficient: reject restart loops.
    stable_pid = None
    stable = 0
    for _ in range(15):
        try:
            pid = running_pid()
            active = command('systemctl', 'is-active', SERVICE) == 'active'
            matches = sha256(Path('/proc', pid, 'exe').read_bytes()) == expected_hash
            stable = stable + 1 if active and matches and pid == stable_pid else 0
            stable_pid = pid
            if stable >= 3:
                return
        except (OSError, RuntimeError, subprocess.SubprocessError):
            stable = 0
        time.sleep(1)
    raise RuntimeError('Updated agent did not remain active with the expected binary')


def update(expected_id, data, expected_hash, *, confirm=None, undo=None):
    pid = verify_identity(expected_id)
    if not data or sha256(data) != expected_hash:
        raise RuntimeError('Agent artifact checksum mismatch')
    # The file on disk may already be a failed replacement while /proc still
    # refers to the last working executable. Roll back to the running image.
    old = running_binary(pid)
    before = configuration_hashes()
    backup = BINARY.with_name('fleet-agent.previous')
    # Keep one previous binary, avoiding unbounded accumulation across releases.
    if backup.is_symlink():
        raise RuntimeError('Unexpected backup symlink; left unchanged')
    replace_binary(old, backup)
    try:
        replace_binary(data)
        subprocess.run(['systemctl', 'restart', SERVICE], check=True, timeout=30)
        verify_running(expected_hash)
        if confirm:
            confirm()
        if configuration_hashes() != before:
            raise RuntimeError('Agent configuration changed during the update')
    except BaseException as exc:
        try:
            replace_binary(old)
            try:
                if undo:
                    undo()
            finally:
                subprocess.run(['systemctl', 'restart', SERVICE], check=True, timeout=30)
                verify_running(sha256(old))
        except BaseException as rollback_error:
            raise RuntimeError('Update failed and rollback could not be verified; inspect the node') from rollback_error
        raise RuntimeError(f'Update failed ({exc}); previous binary restored and running') from exc
    return {'status': 'updated', 'sha256': expected_hash}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def migration_client(env, agent_id, token):
    origin = (env.get('FLEET_SERVER_URL') or '').rstrip('/')
    parsed = urlsplit(origin)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or parsed.query or parsed.fragment:
        raise RuntimeError('The existing agent must have a valid HTTPS Master URL')
    ca = env.get('SSL_CERT_FILE') or (str(MASTER_CA) if MASTER_CA.is_file() else None)
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=ca)), NoRedirect())
    token_hash = sha256(token.encode()).encode()

    def get(path, limit, timeout=30):
        url = origin + path
        full_path = urlsplit(url).path
        timestamp = str(int(time.time()))
        message = '\n'.join(('GET', full_path, timestamp, sha256(b''))).encode()
        signature = hmac.new(token_hash, message, hashlib.sha256).hexdigest()
        request = Request(url, headers={
            'X-Fleet-Agent-ID': agent_id, 'X-Fleet-Agent-Token': token,
            'X-Fleet-Agent-Timestamp': timestamp, 'X-Fleet-Agent-Signature': signature,
        })
        with opener.open(request, timeout=timeout) as response:
            data = response.read(limit + 1)
        if len(data) > limit:
            raise RuntimeError('Master release response exceeds the expected size')
        return data

    return get


def signing_key_fingerprint(public_key):
    try:
        der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=public_key,
                                      stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('OpenSSL could not read the Master release signing key') from exc
    if len(der) != 44 or not der.startswith(bytes.fromhex('302a300506032b6570032100')):
        raise RuntimeError('Expected an Ed25519 release signing key')
    return sha256(der)


def verify_release(bundle, arch, public_key):
    release = bundle['release']
    manifest = release['manifest'].encode()
    signature = bytes.fromhex(release['signature'])
    if not 0 < len(manifest) <= 8192 or len(signature) != 64:
        raise RuntimeError('Invalid agent release manifest or signature')
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        for name, data in (('public.pem', public_key), ('manifest', manifest), ('signature', signature)):
            (directory / name).write_bytes(data)
        try:
            subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', 'public.pem', '-rawin',
                            '-in', 'manifest', '-sigfile', 'signature'], cwd=directory, check=True,
                           capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError('Agent release signature verification failed (requires OpenSSL 3)') from exc
    document = json.loads(manifest)
    if document.get('schema') != 1 or not document.get('version'):
        raise RuntimeError('Unsupported agent release manifest')
    artifact = document.get('artifacts', {}).get(arch, {})
    digest, size = artifact.get('sha256', ''), artifact.get('size')
    if not re.fullmatch('[0-9a-f]{64}', digest) or type(size) is not int or not 0 < size <= MAX_ARTIFACT_SIZE:
        raise RuntimeError('Invalid release artifact for this architecture')
    return digest, size


def migrate_https():
    pid = verify_identity()
    if command('systemctl', 'show', SERVICE, '--property=User', '--value') not in ('', 'root', '0'):
        raise RuntimeError('Migration requires the standard root agent service')
    if BINARY.with_name('.update-state.json').exists():
        raise RuntimeError('An HTTPS update is already staged; let it finish first')
    env = running_environment(pid)
    agent_id = env.get('FLEET_AGENT_ID') or 'srv-001'
    token_path = Path(env.get('FLEET_AGENT_TOKEN_FILE') or '/var/lib/fleet-agent/agent-token')
    token_bytes = token_path.read_bytes()
    token = token_bytes.decode().strip()
    if not token or token == env.get('FLEET_AGENT_TOKEN', '').strip():
        raise RuntimeError('Migration requires the current individual agent token')
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if arch is None:
        raise RuntimeError('Unsupported architecture; only amd64 and arm64 are built')
    get = migration_client(env, agent_id, token)
    endpoint = '/agent/releases/migration'

    def metadata(timeout=30):
        result = json.loads(get(endpoint, 16384, timeout))
        if result.get('agent_id') != agent_id:
            raise RuntimeError('Master replied for a different agent; left unchanged')
        return result

    bundle = metadata()
    public_key = bundle['public_key'].encode()
    fingerprint = signing_key_fingerprint(public_key)
    if UPDATE_KEY.is_symlink() or (UPDATE_KEY.exists() and not UPDATE_KEY.is_file()):
        raise RuntimeError('Unexpected release signing key path; left unchanged')
    add_key = not UPDATE_KEY.exists()
    if not add_key:
        if signing_key_fingerprint(UPDATE_KEY.read_bytes()) != fingerprint:
            raise RuntimeError('Master release signing key differs from the existing pin; left unchanged')
        if bundle['active_key'] == fingerprint:
            return {'status': 'already_enabled', 'agent_id': agent_id}

    digest, size = verify_release(bundle, arch, public_key)
    binary = get(f'/agent/releases/{arch}/{digest}', size)
    if len(binary) != size or sha256(binary) != digest:
        raise RuntimeError('Agent release size or checksum mismatch; left unchanged')

    def confirm():
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            try:
                if metadata(timeout=5)['active_key'] == fingerprint:
                    verify_identity(agent_id)
                    if token_path.read_bytes() != token_bytes:
                        raise RuntimeError('The individual agent token changed during migration')
                    return
            except (OSError, URLError):
                pass
            time.sleep(1)
        raise RuntimeError('Updated agent did not register its pinned signing key on the Master')

    def undo():
        if add_key:
            UPDATE_KEY.unlink(missing_ok=True)

    if add_key:
        UPDATE_KEY.parent.mkdir(parents=True, exist_ok=True)
        replace_file(public_key, UPDATE_KEY, 0o644)
    try:
        return {**update(agent_id, binary, digest, confirm=confirm, undo=undo), 'agent_id': agent_id}
    except BaseException:
        undo()
        raise


def dispatch():
    def interrupted(signum, frame):
        raise RuntimeError('Update interrupted')
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, interrupted)
    if sys.argv[1:] == ['migrate-https']:
        print(json.dumps(migrate_https()))
        return
    mode, expected_id = sys.argv[1:3]
    if mode == 'probe':
        pid = verify_identity(expected_id)
        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            raise RuntimeError('Unsupported architecture; only amd64 and arm64 are built')
        result = {'arch': arch, 'sha256': sha256(BINARY.read_bytes()),
                  'running_sha256': sha256(Path('/proc', pid, 'exe').read_bytes())}
    elif mode == 'update':
        result = update(expected_id, sys.stdin.buffer.read(100 * 1024 * 1024), sys.argv[3])
    else:
        raise RuntimeError('Invalid update mode')
    print(json.dumps(result))


def main():
    # Avoid two installer runs replacing/rolling back the same node at once.
    if os.geteuid() != 0:
        raise RuntimeError('Run the updater as root')
    with os.fdopen(os.open(LOCK, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('Another agent update is running; retry later') from exc
        dispatch()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
