"""The enrollment fallback must survive cloud-init's next hosts rendering."""
from pathlib import Path
import runpy

import pytest


HELPER = Path(__file__).resolve().parents[1] / 'app/templates/master-hosts.py'
ensure_master_hosts = runpy.run_path(str(HELPER))['ensure_master_hosts']


def test_cloud_init_reboot_and_repeat_install(tmp_path):
    etc = tmp_path / 'etc'
    templates = etc / 'cloud/templates'
    templates.mkdir(parents=True)
    hosts = etc / 'hosts'
    hosts.write_text('127.0.0.1 localhost\n192.0.2.1 fleet.local other # keep alias\n')
    template = templates / 'hosts.debian.tmpl'
    template.write_text('## template:jinja\n127.0.1.1 {{fqdn}} {{hostname}}\n127.0.0.1 localhost\n')
    ensure_master_hosts('fleet.local', '192.0.2.10', tmp_path)
    assert '192.0.2.1 other # keep alias' in hosts.read_text()
    before = template.read_text()
    ensure_master_hosts('fleet.local', '192.0.2.10', tmp_path)
    assert template.read_text() == before
    # Simulate cloud-init overwriting /etc/hosts from its distro template.
    hosts.write_text(template.read_text().replace('{{fqdn}}', 'slave').replace('{{hostname}}', 'slave'))
    assert '192.0.2.10 fleet.local # fleet-enrollment-master' in hosts.read_text()
    ensure_master_hosts('fleet.local', '192.0.2.20', tmp_path)
    for path in [hosts, template]:
        assert '192.0.2.10' not in path.read_text()
        assert path.read_text().count('192.0.2.20 fleet.local') == 1


def test_without_cloud_init(tmp_path):
    (tmp_path / 'etc').mkdir()
    hosts = tmp_path / 'etc/hosts'
    hosts.write_text('127.0.0.1 localhost\n')
    ensure_master_hosts('fleet.local', '192.0.2.10', tmp_path)
    first = hosts.read_text()
    ensure_master_hosts('fleet.local', '192.0.2.10', tmp_path)
    assert hosts.read_text() == first
    assert '127.0.0.1 localhost' in first


@pytest.mark.parametrize('hostname,address', [('bad\nhost', '192.0.2.10'), ('fleet.local', 'bad-ip')])
def test_invalid_mapping_cannot_modify_files(tmp_path, hostname, address):
    with pytest.raises(ValueError):
        ensure_master_hosts(hostname, address, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_generated_bootstrap_includes_hosts_helper(tmp_path, monkeypatch):
    from app.services.enrollment import bootstrap_source
    monkeypatch.setenv('FLEET_ENROLLMENT_CERT_DIR', str(tmp_path))
    monkeypatch.setenv('FLEET_ENROLLMENT_AGENT_DIR', str(tmp_path))
    (tmp_path / 'master-ca.crt').write_text('test-ca')
    for arch in ['amd64', 'arm64']:
        (tmp_path / ('fleet-agent-' + arch)).write_bytes(b'test-agent')
    source = bootstrap_source('https://fleet.local').decode()
    namespace = {'__name__': 'bootstrap_test'}
    exec(compile(source, 'bootstrap.py', 'exec'), namespace)
    assert callable(namespace['ensure_master_hosts'])
