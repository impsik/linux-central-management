"""Enrollment artifacts and per-node Console credentials."""
from functools import lru_cache
import hashlib
import hmac
import json
import os
import shlex
from pathlib import Path

from sqlalchemy import select
from ..config import settings
from ..models import HostEnrollment


def enrollment_path(name):
    return Path(os.environ.get('FLEET_ENROLLMENT_CERT_DIR', '/run/fleet-enrollment')) / name


def artifact_path(arch):
    if arch not in ('amd64', 'arm64'):
        raise ValueError('unsupported architecture')
    return Path(os.environ.get('FLEET_ENROLLMENT_AGENT_DIR', '/app/enrollment-agents')) / f'fleet-agent-{arch}'


@lru_cache(maxsize=8)
def _artifact_digest(path: Path, stat_key: tuple) -> str:
    # Image artifacts are immutable. The stat key also invalidates the cache
    # when a local development build replaces one in place.
    with path.open('rb') as artifact:
        return hashlib.file_digest(artifact, 'sha256').hexdigest()


def artifact_metadata(path: Path) -> dict:
    info = path.stat()
    if not 0 < info.st_size <= 64 * 1024 * 1024:
        raise ValueError('Invalid agent artifact size')
    stat_key = (info.st_size, info.st_mtime_ns, info.st_ino, info.st_dev)
    return {'size': info.st_size, 'sha256': _artifact_digest(path, stat_key)}


def node_terminal_token(agent_id):
    secret = settings.agent_terminal_token or ''
    if not secret:
        return ''
    return hmac.new(secret.encode(), ('enrollment-console:' + agent_id).encode(), hashlib.sha256).hexdigest()


def terminal_token_for_host(db, host):
    enrolled = db.scalar(select(HostEnrollment.id).where(
        HostEnrollment.agent_id == host.agent_id, HostEnrollment.used_at.is_not(None)))
    return node_terminal_token(host.agent_id) if enrolled else settings.agent_terminal_token


def bootstrap_source(base_url):
    ca = enrollment_path('master-ca.crt').read_text()
    hashes = {arch: artifact_metadata(artifact_path(arch))['sha256']
              for arch in ('amd64', 'arm64')}
    config = {'url': base_url, 'ca': ca, 'hashes': hashes,
              'master_ip': os.environ.get('FLEET_ENROLLMENT_MASTER_IP', '')}
    update_key = enrollment_path('update-signing.pub')
    if update_key.is_file():
        config['update_key'] = update_key.read_text()
    template = Path(__file__).resolve().parents[1] / 'templates/join-node.py'
    hosts_helper = template.with_name('master-hosts.py').read_text()
    return ('CONFIG = ' + repr(config) + '\n' + hosts_helper + '\n' + template.read_text()).encode()


def cloud_init_source(url, token, digest, resolve):
    directory = '/run/fleet-join'
    ca = f'{directory}/master-ca.crt'
    token_path = f'{directory}/token'
    script = f'{directory}/bootstrap.py'
    command = (
        f'umask 077; trap \'rm -f {token_path} {script}\' EXIT; '
        f'curl --proto "=https" --cacert {ca} --fail --silent --show-error '
        f'--retry 4 --connect-timeout 10 --max-time 60 {resolve}'
        f'{shlex.quote(url + "/agent/enroll/bootstrap.py")} -o {script} && '
        f'printf \'%s  %s\\n\' {shlex.quote(digest)} {script} | sha256sum --check --status && '
        f'python3 {script} < {token_path}'
    )
    config = {
        'packages': ['curl', 'python3', 'openssl'],
        'write_files': [
            {'path': ca, 'owner': 'root:root', 'permissions': '0600',
             'content': enrollment_path('master-ca.crt').read_text()},
            {'path': token_path, 'owner': 'root:root', 'permissions': '0600', 'content': token},
        ],
        'runcmd': [['sh', '-ec', command]],
    }
    return '#cloud-config\n' + json.dumps(config, indent=2) + '\n'
