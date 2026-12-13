"""Install/upgrade invariants exercised without network, sudo or Docker."""
from pathlib import Path
import importlib.util
import subprocess
import sys

import pytest
from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def vault(tmp_path):
    spec = importlib.util.spec_from_file_location('guardian_vault', ROOT / 'installer/vault.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.KEY = tmp_path / 'recovery/key'
    return module


def test_private_recovery_point_rejects_tampering(tmp_path, vault):
    src = tmp_path / 'source'
    src.mkdir()
    (src / 'manifest.json').write_text('{"schema":"abc"}')
    secret = b'sensitive private configuration' * 48000
    (src / 'portal.env').write_bytes(secret)
    encrypted = tmp_path / 'snapshot.gdb'
    vault.seal(src, encrypted)
    assert vault.KEY.stat().st_mode & 0o777 == 0o600
    assert b'sensitive private configuration' not in encrypted.read_bytes()
    check = tmp_path / 'check'
    assert vault.unseal(encrypted, check) == {'schema': 'abc'}
    assert (check / 'portal.env').read_bytes() == secret
    data = bytearray(encrypted.read_bytes())
    data[-100] ^= 1
    encrypted.write_bytes(data)
    with pytest.raises(InvalidTag):
        vault.unseal(encrypted, tmp_path / 'bad')
    assert not list((tmp_path / 'bad').iterdir())


def test_vault_rejects_shared_key_and_link(tmp_path, vault):
    vault.key(True)
    vault.KEY.chmod(0o644)
    with pytest.raises(PermissionError):
        vault.key()
    link = tmp_path / 'recovery/link'
    link.symlink_to(vault.KEY)
    vault.KEY = link
    with pytest.raises(PermissionError):
        vault.key()


def run(body, tmp_path):
    functions = (ROOT / 'install.sh').read_text().rsplit('\nmain "$@"', 1)[0]
    return subprocess.run(['sh', '-s'], input=functions + '\n' + body, timeout=15, cwd=tmp_path,
                          capture_output=True, text=True)


@pytest.mark.parametrize('sha,verified,ok', [('abc', 'true', True), ('def', 'true', False), ('abc', 'false', False)])
def test_release_hash_and_signature_required(tmp_path, sha, verified, ok):
    result = run('''
APP_DIR=.
INSTALL_REF=v2.5.0-rc.1
unset FLEET_SIGNER_FINGERPRINT
git() { echo abc; }
curl() { echo '{"sha":"%s","commit":{"verification":{"verified":%s}}}'; }
verify_release
''' % (sha, verified), tmp_path)
    assert (result.returncode == 0) is ok


@pytest.mark.parametrize('os_id,version,target', [
    ('rhel', '9.9', 'rhel/9'), ('rocky', '9.9', 'rhel/9'), ('ol', '9.8', 'rhel/9'),
    ('almalinux', '10.1', 'rhel/10'), ('centos', '9', 'centos/9'), ('amzn', '2023', 'amazon'),
    ('fedora', '45', 'fedora/45'), ('ubuntu', '24.04', ''), ('unknown', '42', ''),
])
def test_native_rpm_path(os_id, version, target, tmp_path):
    (tmp_path / 'os-release').write_text(f'ID={os_id}\nVERSION_ID={version}\n')
    module = (ROOT / 'installer/rpm.sh').read_text().replace('/etc/os-release', './os-release')
    result = run(module + '\nrpm_target', tmp_path)
    assert result.stdout.strip() == target
    assert result.returncode == (0 if target else 1)


@pytest.mark.parametrize('options', ['--restore x --yes --check', '--check --uninstall --yes',
                                     '--check --repair', '--support-bundle --backup', '--rollback --restore x'])
def test_maintenance_conflicts_never_write(tmp_path, options):
    result = run('INSTALL_DIR=$PWD\nmain ' + options, tmp_path)
    assert result.returncode != 0
    assert not list(tmp_path.iterdir())


def test_downloadable_entrypoint_current():
    subprocess.run([sys.executable, 'scripts/build-installer.py', '--check'], cwd=ROOT, check=True)


def test_support_bundle_is_allowlisted(tmp_path):
    body = (ROOT / 'installer/doctor.sh').read_text() + '''
portal_doctor() {
  echo "[OK]   Docker Engine"
  echo "[FAIL] Portal HTTPS health"
  echo "Secret=never-export"
  echo "Agents seen in the last 120 seconds: 2/3"
  echo "https://private.example" >&2
  return 1
}
support_bundle
tar -xOzf guardian-support.*.tar.gz
'''
    result = run(body, tmp_path)
    assert result.returncode == 0
    assert 'Portal HTTPS health' in result.stdout
    assert all(v not in result.stdout + result.stderr for v in ['never-export', '2/3', 'private.example'])
    assert next(tmp_path.glob('*.tar.gz')).stat().st_mode & 0o077 == 0


@pytest.mark.parametrize('existing,choice,opens', [
    ('false', '', True), ('true', '', False), ('false', 'false', False), ('true', 'true', True),
])
def test_firewall_respects_existing_access_and_opt_out(tmp_path, existing, choice, opens):
    result = run(f'''
uses_apt() {{ return 0; }}
systemctl() {{ return 0; }}
sudo_cmd() {{ echo "$*"; }}
docker_env_existing={existing}
FLEET_OPEN_HTTPS={choice}
configure_proxy_access
''', tmp_path)
    assert result.returncode == 0
    assert result.stdout.splitlines() == (['firewall-cmd --add-service=https',
                                           'firewall-cmd --permanent --add-service=https'] if opens else [])


def test_preview_is_explicit_and_never_uses_a_draft(tmp_path):
    result = run('''
curl() { echo '[{"tag_name":"v3.0.0-rc","prerelease":true,"draft":true},
                {"tag_name":"v2.0.0","prerelease":false,"draft":false},
                {"tag_name":"v2.5.0-rc.2","prerelease":true,"draft":false}]'; }
preview_release
''', tmp_path)
    assert result.returncode == 0
    assert result.stdout == 'v2.5.0-rc.2'


def test_text_menu_exit_is_side_effect_free(tmp_path):
    import shutil
    if not shutil.which("script"):
        pytest.skip("needs util-linux script")
    result = subprocess.run(['script', '-qec', f'INSTALL_MENU=text sh "{ROOT}/install.sh" --wizard',
                             '/dev/null'], cwd=tmp_path, input='exit\n', text=True,
                            capture_output=True, timeout=10)
    assert result.returncode == 0
    assert 'Express installation' in result.stdout
    assert 'Preflight:' not in result.stdout
    assert not list(tmp_path.iterdir())
