"""Exercise the real shell entry point with read-only probes and mutation stubs."""
from pathlib import Path
import subprocess
import shutil

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def installer(tmp_path):
    source = (ROOT / 'install.sh').read_text().rsplit('\nmain "$@"', 1)[0]
    script = tmp_path / 'installer-functions.sh'
    script.write_text(source)
    return script


def run_installer(installer, tmp_path, *, family='apt', port='', dns='192.0.2.10',
                  git_ok=True, nginx=False, check=True, advanced=False, missing='', systemd='running', attach=''):
    trace = tmp_path / 'calls'
    harness = r'''
. "$1"
INSTALL_DIR="$2/app"
APP_DIR="$INSTALL_DIR"
REPO_URL=https://example.test/repo.git
FLEET_HOSTNAME=fleet.example.test
FLEET_SERVER_IP=192.0.2.10
INSTALL_NGINX="$3"
family="$4"
occupied="$5"
dns="$6"
git_ok="$7"
missing="$8"
systemd_state="$9"
trace="${10}"
mode="${11}"
advanced="${12}"
ATTACH_HOSTS="${13}"
unset UPDATE_AGENTS
INSTALL_ADVANCED="$advanced"
have() { [ "$1" != "$missing" ] || return 1; case "$1" in apt-get) [ "$family" = apt ] ;; *) return 0 ;; esac; }
uname() { printf Linux; }
id() { printf 0; }
systemctl() { case "$1" in show) printf '%s' "$systemd_state";; *) return 1;; esac; }
ss() { [ -z "$occupied" ] || printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:*\n' "$occupied"; }
timeout() { shift; "$@"; }
getent() { [ -z "$dns" ] || printf '%s STREAM fleet.example.test\n' "$dns"; }
git() { [ "$git_ok" = true ]; }
curl() { printf 401; }
sudo_cmd() { case "$1" in docker) return 0;; *) "$@";; esac; }
prompt() { printf 'prompt:%s\n' "$1" >> "$trace"; printf '%s' "$2"; }
install_packages() { printf mutation >> "$trace"; exit 0; }
ensure_repo() { printf mutation >> "$trace"; exit 0; }
if [ "$mode" = check ]; then main --check; else main; fi
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer), str(tmp_path),
        'yes' if nginx else 'no', family, port, dns, str(git_ok).lower(), missing, systemd,
        str(trace), 'check' if check else 'install', str(advanced).lower(), attach],
        cwd=tmp_path, capture_output=True, text=True, timeout=10)
    return result, trace.read_text() if trace.exists() else ''


def test_check_only_does_not_mutate_or_ask_for_secrets(installer, tmp_path):
    result, trace = run_installer(installer, tmp_path)
    assert result.returncode == 0, result.stderr
    assert 'Preflight passed' in result.stdout
    assert trace == ''
    assert not (tmp_path / 'app').exists()


@pytest.mark.parametrize(("release", "uses_apt"), [
    ('ID=ubuntu\nID_LIKE=debian\n', True),
    ('ID=rhel\nID_LIKE=fedora\n', False),
])
def test_installer_chooses_native_family_with_both_tools(installer, tmp_path, release, uses_apt):
    os_release = tmp_path / "os-release"
    os_release.write_text(release)
    installer.write_text(installer.read_text().replace("/etc/os-release", str(os_release)))
    result = subprocess.run(
        ["sh", "-c", '. "$1"; have() { return 0; }; uses_apt', "sh", str(installer)],
        capture_output=True, text=True, timeout=10,
    )
    assert (result.returncode == 0) is uses_apt, result.stderr


def test_local_checkout_uses_invoked_script_directory_and_preserves_local_files(installer, tmp_path):
    app = tmp_path / 'portal checkout'
    for path in ('server/app/main.py', 'deploy/docker/docker-compose.yml'):
        source = app / path
        source.parent.mkdir(parents=True, exist_ok=True)
        source.touch()
    shutil.copyfile(ROOT / 'install.sh', app / 'install.sh')
    subprocess.run(['git', 'init', '-q', str(app)], check=True)
    subprocess.run(['git', '-C', str(app), 'add', '.'], check=True)
    subprocess.run(['git', '-C', str(app), '-c', 'user.name=Test', '-c', 'user.email=test@example.test',
                    'commit', '-qm', 'Initial checkout'], check=True)
    modified = app / 'server/app/main.py'
    modified.write_text('# local deployment source\n')
    progress = tmp_path / 'portal checkout.install-progress'
    saved = 'STAGE=server-start\nLOCAL_CHECKOUT=true\n'
    progress.write_text(saved)
    harness = r'''
. "$1"
INSTALL_REF_WAS_SET=true
FLEET_HOSTNAME=192.0.2.10
FLEET_SERVER_IP=192.0.2.10
INSTALL_NGINX=yes
id() { printf 0; }
systemd_running() { return 0; }
ss() { :; }
curl() { printf 401; }
timeout() { shift; "$@"; }
git() {
  if [ "$1" = -C ]; then
    case "$3" in
      ls-remote) [ "$local_checkout" = true ] || return 0 ;;
      fetch|checkout|pull) ;;
      *) command git "$@"; return ;;
    esac
    printf 'Unexpected Git operation: %s\n' "$3" >&2
    exit 97
  fi
  command git "$@"
}
main "$2" --check
if [ "$local_checkout" = true ]; then ensure_repo; fi
'''
    for option in ('--local-checkout', '--resume', '--advanced'):
        result = subprocess.run(['sh', '-c', harness, str(app / 'install.sh'), str(installer), option],
                                cwd=tmp_path, capture_output=True, text=True, timeout=10)
        if option == '--advanced':
            assert result.returncode != 0
            assert 'Tracked changes exist' in result.stderr
        else:
            assert result.returncode == 0, result.stderr
            assert f'Using the existing checkout at {app} without Git network access' in result.stdout
        assert modified.read_text() == '# local deployment source\n'
        assert progress.read_text() == saved


@pytest.mark.parametrize(('kwargs', 'message'), [
    ({'port': '443', 'nginx': True}, 'Port 443'),
    ({'port': '80', 'nginx': True}, 'Port 80'),
    ({'port': '18000'}, 'Port 18000'),
    ({'dns': '192.0.2.99'}, 'not 192.0.2.10'),
    ({'git_ok': False}, 'Cannot reach repository'),
    ({'family': 'rpm', 'missing': 'go', 'attach': 'node.example.test'}, 'Missing go'),
    ({'family': 'rpm', 'missing': 'nginx', 'nginx': True}, 'nginx is missing'),
    ({'systemd': 'offline'}, 'running systemd'),
])
def test_failed_preflight_blocks_installation(installer, tmp_path, kwargs, message):
    result, trace = run_installer(installer, tmp_path, check=False, **kwargs)
    assert result.returncode != 0
    assert message in result.stderr
    assert 'mutation' not in trace
    assert not (tmp_path / 'app').exists()


def test_external_proxy_may_own_https_port(installer, tmp_path):
    result, trace = run_installer(installer, tmp_path, port='443')
    assert result.returncode == 0, result.stderr
    assert 'mutation' not in trace


def test_missing_dns_explains_local_fallback(installer, tmp_path):
    result, _ = run_installer(installer, tmp_path, dns='')
    assert result.returncode == 0, result.stderr
    assert 'browser machine' in result.stderr


def test_preflight_runs_before_first_install_mutation(installer, tmp_path):
    result, trace = run_installer(installer, tmp_path, check=False)
    assert result.returncode == 0, result.stderr
    assert 'Preflight passed' in result.stdout
    assert trace == 'mutation'


def test_rpm_prepared_node_can_pass(installer, tmp_path):
    result, _ = run_installer(installer, tmp_path, family='rpm')
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('tool', ['go', 'ansible', 'ansible-inventory'])
def test_https_install_does_not_require_ssh_deployment_tools(installer, tmp_path, tool):
    result, _ = run_installer(installer, tmp_path, family='rpm', missing=tool)
    assert result.returncode == 0, result.stderr


def test_standard_mode_does_not_prompt_for_rotation(installer, tmp_path):
    result = subprocess.run(['sh', '-c', '. "$1"; advanced=false; confirm() { echo unexpected; }; advanced_confirm rotate || :',
                              'sh', str(installer)], capture_output=True, text=True)
    assert result.stdout == ''


def test_installer_preserves_release_signing_key(installer, tmp_path):
    if not shutil.which('openssl'):
        pytest.skip('openssl is unavailable')
    command = r'''
. "$1"
sudo_cmd() { "$@"; }
prepare_agent_signing_key "$2"
'''
    args = ['sh', '-ec', command, 'sh', str(installer), str(tmp_path)]
    subprocess.run(args, check=True, capture_output=True, timeout=10)
    key = tmp_path / 'update-signing.key'
    public = tmp_path / 'update-signing.pub'
    previous = key.read_bytes(), public.read_bytes()
    assert key.stat().st_mode & 0o777 == 0o600
    assert public.stat().st_mode & 0o777 == 0o644
    evidence = tmp_path / 'evidence-signing.key'
    evidence_public = tmp_path / 'evidence-signing.pub'
    signing_material = evidence.read_bytes(), evidence_public.read_bytes()
    assert signing_material[1] != previous[1]
    assert evidence.stat().st_mode & 0o777 == 0o600
    assert evidence_public.stat().st_mode & 0o777 == 0o644
    public.unlink()
    evidence_public.unlink()
    subprocess.run(args, check=True, capture_output=True, timeout=10)
    assert (key.read_bytes(), public.read_bytes()) == previous
    assert (evidence.read_bytes(), evidence_public.read_bytes()) == signing_material


@pytest.mark.parametrize('existing', [False, True, 'console-disabled'])
@pytest.mark.parametrize('console_answer', ['yes', 'no'])
@pytest.mark.parametrize('attach', [False, True])
@pytest.mark.parametrize('agent_update_ok', [None, False, True])
def test_standard_install_questions_and_secret_preservation(installer, tmp_path, existing, attach, agent_update_ok, console_answer):
    app = tmp_path / 'app'
    (app / 'deploy/docker').mkdir(parents=True)
    (app / 'env.example').write_text('SERVER_URL=\n')
    config = ('BOOTSTRAP_USERNAME=admin\nBOOTSTRAP_PASSWORD=change-me\n'
              'AGENT_SHARED_TOKEN=change-me\nMFA_ENCRYPTION_KEY=\nPOSTGRES_PASSWORD=change-me\nAGENT_TERMINAL_TOKEN=\n')
    (app / 'deploy/docker/env.example').write_text(config)
    if existing:
        (app / 'deploy/docker/.env').write_text(
            'HIGH_RISK_APPROVAL_ENABLED=false\nHIGH_RISK_APPROVAL_ACTIONS=reboot,dist-upgrade\n'
            'BOOTSTRAP_USERNAME=existing-admin\nBOOTSTRAP_PASSWORD=existing-password\n'
            'AGENT_SHARED_TOKEN=existing-token\nMFA_ENCRYPTION_KEY=existing-key\n'
            'POSTGRES_PASSWORD=existing-postgres\nAGENT_TERMINAL_TOKEN='
            + ('existing-terminal' if existing is True else '') + '\n')
        (app / '.env').write_text('SERVER_URL=https://fleet.example.test\nFLEET_SERVER_IP=192.0.2.10\nINSTALL_NGINX=true\n')
    helper = app / 'add-host.sh'
    helper.write_text('#!/bin/sh\nprintf "%s|%s\\n" "$ATTACH_HOSTS" "$ANSIBLE_USER" > attached\n')
    helper.chmod(0o755)
    trace = tmp_path / 'prompts'
    harness = r'''
. "$1"
INSTALL_DIR="$2"
INSTALL_REF_WAS_SET=true
backup_portal() { printf "backup\n" >> "$trace"; }
trace="$3"
ATTACH_HOSTS="$4"
agent_update_ok="$5"
unset UPDATE_AGENTS
[ "$agent_update_ok" = none ] || UPDATE_AGENTS=true
console_answer="$6"
ANSIBLE_USER=operator
unset FLEET_HOSTNAME INSTALL_NGINX
FLEET_SERVER_IP=192.0.2.10
primary_ip() { printf 192.0.2.10; }
prompt() {
  printf 'prompt:%s\n' "$1" >> "$trace"
  case "$1" in 'Enable browser Console now?'*) printf '%s' "$console_answer";; *) printf '%s' "$2";; esac
}
prompt_secret_or_generate() { printf 'secret:%s\n' "$1" >> "$trace"; printf new-password; }
random_password() { printf new-password; }
random_hex() { printf generated-token; }
fernet_key() { printf generated-key; }
preflight() { printf 'checked\n' >> "$trace"; }
install_packages() { printf 'installed\n' >> "$trace"; }
ensure_repo() { :; }
prepare_https() { :; }
sudo_cmd() { case "$1" in base64) printf certificate;; *) return 0;; esac; }
docker_compose() { :; }
progress_step() { echo "step-$1" >> "$trace"; }
prepare_server_image() { echo image-check >> "$trace"; }
installation_fingerprint() { printf test-fingerprint; }
sync_postgres_password() { :; }
wait_for_health() { return 0; }
write_inventory() { printf 'ssh-inventory\n' >> "$trace"; }
update_existing_agents() { printf 'ssh-update\n' >> "$trace"; return 95; }
queue_https_agent_updates() { printf 'https-update\n' >> "$trace"; [ "$agent_update_ok" = true ]; }
main
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer), str(app), str(trace), 'first-node' if attach else '', str(agent_update_ok).lower(), console_answer],
                            cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert result.returncode == (1 if agent_update_ok is False else 0), result.stderr
    progress = Path(str(app) + '.install-progress').read_text()
    if agent_update_ok is False:
        assert 'Status: Master ready; agent updates pending' in result.stdout
        assert 'STAGE=agent-update-pending' in progress
        assert 'UPDATE_AGENTS=https' in progress
    else:
        assert 'UPDATE_AGENTS=false' in progress
    prompts = trace.read_text()
    assert prompts.index('checked') < prompts.index('installed')
    assert prompts.count('image-check') == 1
    assert prompts.index('image-check') < prompts.index('step-db')
    assert 'Internal CA certificate path' not in prompts
    assert 'Fleet server IPv4 address' not in prompts
    assert 'First managed host' not in prompts
    assert 'SSH username' not in prompts
    assert ('ssh-inventory' in prompts) == attach
    assert ('https-update' in prompts) == (agent_update_ok is not None)
    assert 'ssh-update' not in prompts
    assert 'Rotate' not in prompts
    env = (app / 'deploy/docker/.env').read_text()
    if existing:
        assert prompts.index('backup') < prompts.index('image-check') < prompts.index('step-config')
        assert 'HIGH_RISK_APPROVAL_ENABLED=false\n' in env
        assert 'HIGH_RISK_APPROVAL_ACTIONS=reboot,dist-upgrade\n' in env
        assert 'Admin username' not in prompts
        for secret in ('existing-password', 'existing-token', 'existing-key', 'existing-postgres'):
            assert secret in env
    else:
        assert 'Admin username' in prompts
        assert 'secret:Bootstrap admin password' in prompts
    if existing is True:
        assert 'Enable browser Console now?' not in prompts
        assert 'AGENT_TERMINAL_TOKEN=existing-terminal\n' in env
        assert 'Console: enabled on Master' in result.stdout
    else:
        assert prompts.count('Enable browser Console now?') == 1
        expected_token = 'generated-token' if console_answer == 'yes' else ''
        assert f'AGENT_TERMINAL_TOKEN={expected_token}\n' in env
        assert f'TERM_TOKEN={expected_token}\n' in (app / '.env').read_text()
        assert ('Console: enabled on Master' if expected_token else 'Console: disabled') in result.stdout
    assert 'INSTALL_NGINX=true' in (app / '.env').read_text()
    assert 'open Connect a Linux host and create a join command' in result.stdout
    assert (app / 'attached').exists() == attach
    if attach:
        assert (app / 'attached').read_text() == 'first-node|operator\n'
    if existing is False and not attach and agent_update_ok is None:
        # Resume must preserve both opt-in and opt-out without asking again,
        # even if a later answer would have changed the original choice.
        resumed = subprocess.run(
            ['sh', '-c', harness.replace('\nmain\n', '\nmain --resume\n'), 'sh',
             str(installer), str(app), str(trace), '', 'none',
             'no' if console_answer == 'yes' else 'yes'],
            cwd=tmp_path, capture_output=True, text=True, timeout=10,
        )
        assert resumed.returncode == 0, resumed.stderr
        assert trace.read_text().count('Enable browser Console now?') == 1
        assert (app / 'deploy/docker/.env').read_text() == env


@pytest.mark.parametrize('family', ['apt', 'rpm'])
@pytest.mark.parametrize('host', ['fleet.example.test', '192.0.2.10'])
def test_https_uses_distribution_specific_trust_and_nginx_paths(installer, tmp_path, family, host):
    trace = tmp_path / 'https-calls'
    harness = r'''
. "$1"
trace="$2"
family="$3"
have() { case "$1" in apt-get|update-ca-certificates) [ "$family" = apt ];; ss) return 1;; *) return 0;; esac; }
sudo_cmd() {
  printf '%s\n' "$*" >> "$trace"
  case "${4:-}" in */nginx-fleet) cat "$4" > "$trace.site";; esac
  return 0
}
getent() { printf '192.0.2.10 fleet.example.test\n'; }
prepare_https "https://$4" 192.0.2.10 /test-ca/fleet-ca.crt true
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer), str(trace), family, host],
                            cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    site = (tmp_path / 'https-calls.site').read_text()
    expected = [host] if host == '192.0.2.10' else [host, '192.0.2.10']
    if family == 'apt':
        expected.append('_')
    names = [line.strip().rstrip(';').split()[1:] for line in site.splitlines()
             if line.strip().startswith('server_name ')]
    assert names == [expected, expected]
    assert f'return 301 https://{host}$request_uri;' in site
    assert 'proxy_set_header X-Forwarded-Host $host;' in site
    assert 'proxy_set_header X-Forwarded-For $remote_addr;' in site
    assert site.count('access_log /var/log/nginx/access.log fleet_portal;') == 2
    log_format = next(line for line in site.splitlines() if line.startswith("log_format "))
    assert '$uri ' in log_format and '$request_uri' not in log_format and '$http_referer' not in log_format
    commands = trace.read_text()
    if family == 'apt':
        assert 'update-ca-certificates' in commands
        assert '/etc/nginx/sites-available/fleet' in commands
    else:
        assert 'update-ca-trust extract' in commands
        assert '/etc/nginx/conf.d/fleet.conf' in commands
        assert 'sites-available' not in commands
    assert 'nginx -t' in commands


@pytest.mark.parametrize(('owner', 'allowed'), [('nginx', True), ('apache2', False), ('', False)])
def test_nginx_port_exception_checks_socket_owner(installer, owner, allowed):
    harness = r'''
. "$1"
owner="$2"
sudo_cmd() { printf 'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("%s",pid=1,fd=4))\n' "$owner"; }
port_owned_by_nginx 443
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer), owner], capture_output=True, text=True)
    assert (result.returncode == 0) is allowed


@pytest.mark.parametrize('advanced', ['false', 'true'])
@pytest.mark.parametrize('nginx', ['true', 'false'])
def test_update_restart_preserves_endpoint_answers(installer, tmp_path, advanced, nginx):
    app = tmp_path / 'app'
    app.mkdir()
    child = app / 'install.sh'
    child.write_text('''#!/bin/sh
printf 'resumed:%s|%s|%s|%s|%s|%s\\n' "$FLEET_HOSTNAME" "$FLEET_SERVER_IP" "$FLEET_CA_CERT" "$INSTALL_NGINX" "$INSTALL_ADVANCED" "$FLEET_INSTALL_REEXEC"
''')
    child.chmod(0o755)
    harness = r'''
. "$1"
INSTALL_DIR="$2/app"
INSTALL_REF_WAS_SET=true
INSTALL_ADVANCED="$3"
nginx_answer="$4"
unset FLEET_HOSTNAME FLEET_SERVER_IP FLEET_CA_CERT INSTALL_NGINX FLEET_INSTALL_REEXEC
primary_ip() { printf 192.0.2.10; }
prompt() {
  case "$1" in
    Application*) printf chosen.example.test ;;
    'Fleet server IPv4'*) printf 192.0.2.20 ;;
    'Internal CA'*) printf '/etc/custom pki/ca.crt' ;;
    *) exit 91 ;;
  esac
}
confirm() { [ "$nginx_answer" = true ]; }
preflight() { :; }
install_packages() { :; }
ensure_repo() { update_existing_checkout; }
git() {
  case "$*" in
    *'rev-parse HEAD')
      if [ -f "$INSTALL_DIR/fetched" ]; then printf new; else printf old; fi ;;
    *'fetch origin --prune') touch "$INSTALL_DIR/fetched" ;;
  esac
}
main
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer),
                             str(tmp_path), advanced, nginx],
                            cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    ip = '192.0.2.20' if advanced == 'true' else '192.0.2.10'
    ca = '/etc/custom pki/ca.crt' if advanced == 'true' else '/etc/fleet-pki/fleet-ca.crt'
    assert f'resumed:chosen.example.test|{ip}|{ca}|{nginx}|{advanced}|1' in result.stdout


@pytest.mark.parametrize('resume,unchanged,healthy,skip', [
    ('true', True, True, True),
    ('true', False, True, False),
    ('true', True, False, False),
    ('false', True, True, False),
])
def test_resume_skips_only_unchanged_healthy_master(installer, tmp_path, resume, unchanged, healthy, skip):
    (tmp_path / 'deploy/docker').mkdir(parents=True)
    progress = tmp_path / 'progress'
    progress.write_text('STACK_FINGERPRINT=old\n')
    harness = r'''
. "$1"
APP_DIR="$2"
resume_file="$APP_DIR/progress"
resume="$3"
new_fingerprint="$4"
health="$5"
server_url=https://fleet.example.test
fleet_ca_cert=/etc/fleet-pki/ca.crt
postgres_password=secret
installation_fingerprint() { printf '%s' "$new_fingerprint"; }
wait_for_health() { [ "$health" = true ]; }
prepare_server_image() { echo DOCKER:checked; }
docker_compose() { printf 'DOCKER:%s\n' "$*"; }
sync_postgres_password() { :; }
start_server_stack
'''
    result = subprocess.run(['sh', '-c', harness, 'sh', str(installer), str(tmp_path),
                             resume, 'old' if unchanged else 'new', str(healthy).lower()],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert ('DOCKER:' not in result.stdout) == skip


def test_failed_server_start_does_not_mark_stage_complete(installer, tmp_path):
    (tmp_path / 'deploy/docker').mkdir(parents=True)
    result = subprocess.run(['sh', '-c', r'''
. "$1"
APP_DIR="$2"
resume_file="$APP_DIR/progress"
resume=false
installation_fingerprint() { printf new; }
prepare_server_image() { :; }
docker_compose() { return 42; }
start_server_stack
''', 'sh', str(installer), str(tmp_path)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 42
    saved = (tmp_path / 'progress').read_text()
    assert 'STAGE=server-start' in saved
    assert 'STACK_FINGERPRINT=' not in saved


@pytest.mark.parametrize('stage', ['node-attach', 'complete'])
def test_resume_restores_pending_answers_without_prompts_or_check_writes(installer, tmp_path, stage):
    app = tmp_path / 'app'
    progress = tmp_path / 'app.install-progress'
    original = (f'STAGE={stage}\nINSTALL_REF=cleanup\nFLEET_HOSTNAME=chosen.example.test\n'
                'FLEET_SERVER_IP=192.0.2.20\nFLEET_CA_CERT=/custom/ca.crt\n'
                'INSTALL_NGINX=false\nATTACH_HOSTS=node.example.test\nANSIBLE_USER=operator\nUPDATE_AGENTS=true\n')
    progress.write_text(original)
    result = subprocess.run(['sh', '-c', r'''
. "$1"
INSTALL_DIR="$2"
unset ATTACH_HOSTS ANSIBLE_USER UPDATE_AGENTS
primary_ip() { printf 192.0.2.10; }
prompt() { echo UNEXPECTED_PROMPT >&2; exit 91; }
preflight() {
  printf 'REF:%s\n' "$INSTALL_REF"
  printf 'RESTORED:%s|%s|%s|%s|%s|%s|%s\n' "$application_host" "$fleet_server_ip" "$fleet_ca_cert" "$install_nginx" "$deploy_hosts" "$ANSIBLE_USER" "$update_agents"
}
main --resume --check
''', 'sh', str(installer), str(app)], cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert 'UNEXPECTED_PROMPT' not in result.stderr
    host, update = ('node.example.test', 'https') if stage == 'node-attach' else ('', 'false')
    assert f'RESTORED:chosen.example.test|192.0.2.20|/custom/ca.crt|false|{host}|operator|{update}' in result.stdout
    assert 'REF:cleanup' in result.stdout
    assert progress.read_text() == original
    assert not app.exists()


@pytest.mark.parametrize('status', [0, 7])
def test_stage_logging_keeps_output_quiet_and_preserves_errors(installer, tmp_path, status):
    log = tmp_path / 'stage.log'
    log.write_text('earlier-stage-output\n')
    result = subprocess.run(['sh', '-c', r'''
. "$1"
FLEET_INSTALL_LOG="$2"
stage_command() { printf 'command detail\n'; printf 'stderr detail\n' >&2; return "$3"; }
run_logged 'Test stage' stage_command unused unused "$3"
printf 'CONTINUED\n'
''', 'sh', str(installer), str(log), str(status)], capture_output=True, text=True, timeout=10)
    assert result.returncode == status
    assert 'command detail' in log.read_text()
    assert 'stderr detail' in log.read_text()
    if status:
        assert 'command detail' in result.stderr
        assert 'stderr detail' in result.stderr
        assert 'earlier-stage-output' not in result.stderr
        assert 'CONTINUED' not in result.stdout
    else:
        assert 'command detail' not in result.stdout
        assert 'stderr detail' not in result.stderr
        assert 'Test stage: done' in result.stdout


def test_logging_does_not_mask_failure_inside_function(installer, tmp_path):
    log = tmp_path / 'stage.log'
    log.touch()
    result = subprocess.run(['sh', '-c', r'''
. "$1"
FLEET_INSTALL_LOG="$2"
fail_midway() { false; printf 'MUST_NOT_RUN\n'; }
run_logged 'Failing stage' fail_midway
''', 'sh', str(installer), str(log)], capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert 'MUST_NOT_RUN' not in log.read_text()


def test_install_log_is_private_and_reused_after_restart(installer, tmp_path):
    result = subprocess.run(['sh', '-c', r'''
. "$1"
APP_DIR="$2/app"
init_install_log
first_log="$FLEET_INSTALL_LOG"
printf 'before restart\n' >> "$FLEET_INSTALL_LOG"
init_install_log
[ "$first_log" = "$FLEET_INSTALL_LOG" ]
''', 'sh', str(installer), str(tmp_path)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    logs = list((tmp_path / 'app.install-logs').glob('*.log'))
    assert len(logs) == 1
    assert logs[0].read_text() == 'before restart\n'
    assert logs[0].stat().st_mode & 0o077 == 0


@pytest.mark.parametrize('choice', ['1', '2', '3', 'unattended'])
def test_node_attachment_recovery(installer, tmp_path, choice):
    child = tmp_path / 'add-host.sh'
    child.write_text('''#!/bin/sh
set -eu
printf '%s|%s\\n' "$ATTACH_HOSTS" "$ANSIBLE_USER" >> attempts
if [ ! -f attempted ]; then touch attempted; exit 7; fi
''')
    child.chmod(0o755)
    result = subprocess.run(['sh', '-c', r'''
. "$1"
APP_DIR="$2"
resume_file="$APP_DIR/progress"
deploy_hosts=old-node
ansible_user=old-user
fleet_server_ip=192.0.2.10
fleet_ca_cert=/test/ca.crt
choice="$3"
is_tty() { [ "$choice" != unattended ]; }
prompt() {
  case "$1" in
    'Next action') printf '%s' "$choice" ;;
    'Managed host(s)'*) printf new-node ;;
    'SSH username') printf new-user ;;
  esac
}
attach_hosts_with_recovery
printf 'DEFERRED:%s\n' "$node_attach_deferred"
''', 'sh', str(installer), str(tmp_path), choice],
        cwd=tmp_path, capture_output=True, text=True, timeout=10)
    attempts = (tmp_path / 'attempts').read_text().splitlines()
    if choice == 'unattended':
        assert result.returncode == 7
        assert len(attempts) == 1
    elif choice == '3':
        assert result.returncode == 0
        assert len(attempts) == 1
        assert 'DEFERRED:true' in result.stdout
        assert 'STAGE=node-attach-deferred' in (tmp_path / 'progress').read_text()
    else:
        assert result.returncode == 0, result.stderr
        assert len(attempts) == 2
        assert attempts[1] == ('new-node|new-user' if choice == '2' else 'old-node|old-user')
        assert 'DEFERRED:false' in result.stdout
        if choice == '2':
            assert 'ATTACH_HOSTS=new-node' in (tmp_path / 'progress').read_text()


def test_inventory_preserves_existing_hosts_and_is_repeatable(installer, tmp_path):
    (tmp_path / 'ansible').mkdir()
    hosts = tmp_path / 'hosts'
    inventory = tmp_path / 'ansible/inventory.yml'
    hosts.write_text('existing ansible_user=original\n')
    inventory.write_text('all:\n  hosts:\n    existing:\n      ansible_user: original\n')
    result = subprocess.run(['sh', '-c', r'''
. "$1"
APP_DIR="$2"
write_inventory 'existing,new-node' operator
write_inventory 'existing,new-node' operator
''', 'sh', str(installer), str(tmp_path)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert hosts.read_text() == 'existing ansible_user=original\nnew-node ansible_user=operator\n'
    assert inventory.read_text().count('    new-node:') == 1
    assert 'ansible_user: original' in inventory.read_text()


def test_https_setup_does_not_replace_install_exit_handler(installer, tmp_path):
    # Run certificate setup with system changes stubbed to exercise its cleanup trap.
    result = subprocess.run(['sh', '-c', r'''
. "$1"
trap 'printf "OUTER_EXIT\n"' EXIT
sudo_cmd() { :; }
prepare_https https://example.test 192.0.2.1 /tmp/unused-lcm-test-ca.crt false
false
''', 'sh', str(installer)], capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert 'OUTER_EXIT' in result.stdout


def shell(installer, work, body, *args):
    return subprocess.run(['sh', '-ec', '. "$1"; shift; ' + body, 'sh', str(installer), *args],
                          cwd=work, text=True, capture_output=True, timeout=30)


@pytest.mark.parametrize('reply, status, ready', [
    ('{"service":"fleet-server","ok":true}', 0, True),
    ('<html>default proxy page</html>', 0, False),
    ('{"service":"fleet-server","ok":false}', 0, False),
    ('{"service":"fleet-server","ok":1}', 0, False),
    ('{"service":"other","ok":true}', 0, False),
    ('{"service":"fleet-server","ok":true}', 18, False),
])
def test_health_checks_response_identity(installer, tmp_path, reply, status, ready):
    result = shell(installer, tmp_path, '''
APP_DIR=$PWD
reply=$1
status=$2
curl() { printf '%s' "$reply"; return "$status"; }
wait_for_health https://example.test ca.crt 1
''', reply, str(status))
    assert (result.returncode == 0) == ready, result.stderr


@pytest.mark.parametrize('destination, expected', [
    ('db:5432/fleet', 'updated'),
    ('db.example.test:5432/fleet', 'original'),
    ('db:5432/custom', 'original'),
    ('db:5432/fleet?sslmode=require', 'original'),
])
def test_rotate_only_installer_managed_database(installer, tmp_path, destination, expected):
    url = f'postgresql+psycopg://fleet:original@{destination}'
    (tmp_path / 'settings').write_text(f'POSTGRES_PASSWORD=original\nDATABASE_URL={url}\n')
    result = shell(installer, tmp_path, '''
docker_env=settings
advanced=true
confirm() { return 0; }
random_hex() { printf updated; }
configure_database
printf '%s|%s' "$postgres_password" "$database_url"
''')
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith(f'{expected}|{url.replace("original", expected)}')


def test_private_env_replacement_is_literal_and_deduplicated(installer, tmp_path):
    settings = tmp_path / 'settings'
    settings.write_text('BEFORE=ok\nSECRET=first\nSECRET=last\n')
    value = r'hello\nworld=4&5'
    result = shell(installer, tmp_path, 'umask 022; set_env_value settings SECRET "$1"', value)
    assert result.returncode == 0, result.stderr
    assert settings.read_text() == f'BEFORE=ok\nSECRET={value}\n'
    assert settings.stat().st_mode & 0o777 == 0o600
    assert not result.stdout and not result.stderr


@pytest.mark.parametrize('legacy', [False, True])
def test_console_ca_is_separate_and_stable(installer, tmp_path, legacy):
    ca = tmp_path / 'master.crt'
    key = ca.with_suffix('.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(ca), '-subj', '/CN=Test CA'],
                   check=True, capture_output=True, timeout=15)
    (tmp_path / 'settings').write_text(f'FLEET_TERMINAL_CA_CERT={ca}\n' if legacy else '')
    (tmp_path / 'docker').write_text('AGENT_TERMINAL_TOKEN=enabled\n')
    harness = '''
root_env=settings
docker_env=docker
docker_env_existing=$1
fleet_ca_cert=$PWD/master.crt
sudo_cmd() { "$@"; }
select_terminal_ca
prepare_terminal_ca
printf 'legacy=%s' "$legacy_terminal_ca"
'''
    result = shell(installer, tmp_path, harness, str(legacy).lower())
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith('legacy=' + (str(ca) if legacy else ''))
    issuer = tmp_path / 'terminal-ca.key'
    original = issuer.read_bytes()
    assert original != key.read_bytes()
    assert issuer.stat().st_mode & 0o777 == 0o600
    assert shell(installer, tmp_path, harness, str(legacy).lower()).returncode == 0
    assert issuer.read_bytes() == original
    issuer.write_bytes(key.read_bytes())
    (tmp_path / 'terminal-ca.crt').write_bytes(ca.read_bytes())
    assert shell(installer, tmp_path, harness, str(legacy).lower()).returncode != 0


def test_failed_backup_is_retried_on_resume_before_mutation(installer, tmp_path):
    app = tmp_path / 'portal'
    (app / 'installer').mkdir(parents=True)
    (app / 'installer/backup.py').touch()
    (app / 'deploy/docker').mkdir(parents=True)
    settings = app / 'deploy/docker/.env'
    settings.write_text('HIGH_RISK_APPROVAL_ACTIONS=reboot\n')
    harness = '''
INSTALL_DIR=$PWD/portal
FLEET_HOSTNAME=example.test
FLEET_SERVER_IP=192.0.2.1
INSTALL_NGINX=yes
preflight() { :; }
backup_portal() { echo backup >> attempts; return 37; }
install_packages() { echo changed >> attempts; }
main "$@"
'''
    for args in (['--local-checkout'], ['--resume']):
        result = shell(installer, tmp_path, harness, *args)
        assert result.returncode == 37, result.stderr
        assert 'stopped during: backup' in result.stderr
        assert settings.read_text() == 'HIGH_RISK_APPROVAL_ACTIONS=reboot\n'
    assert (tmp_path / 'attempts').read_text() == 'backup\nbackup\n'


@pytest.mark.parametrize('reply, valid', [
    ('https://github.com/impsik/linux-central-management/releases/tag/v2.0.1', True),
    ('https://github.com/impsik/linux-central-management/releases/tag/v2.0.1-beta', False),
    ('https://github.com/other/project/releases/tag/v2.0.1', False),
    ('https://example.test/other', False),
    ('', False),
])
def test_stable_release_never_falls_back_to_main(installer, tmp_path, reply, valid):
    result = shell(installer, tmp_path, '''
unset INSTALL_REF_WAS_SET
INSTALL_REF_WAS_SET=""
REPO_URL=https://github.com/impsik/linux-central-management.git
APP_DIR=$PWD
local_checkout=false
reply=$1
curl() { printf '%s' "$reply"; }
select_release
printf '%s' "$INSTALL_REF"
''', reply)
    assert (result.returncode == 0) == valid
    if valid:
        assert result.stdout.endswith('v2.0.1')


@pytest.mark.parametrize('args', [
    ['--check', '--backup'], ['--channel', 'unsupported'], ['--version', '--help'],
    ['--version', 'v1.0.1', '--local-checkout'], ['--channel', 'stable', '--version', 'v1.0.0'],
])
def test_conflicting_targets_never_run_setup(installer, tmp_path, args):
    result = shell(installer, tmp_path, '''
preflight() { echo unexpected; }
backup_portal() { echo unexpected; }
main "$@"
''', *args)
    assert result.returncode != 0
    assert 'unexpected' not in result.stdout


def test_build_failure_precedes_database_rotation(installer, tmp_path):
    (tmp_path / 'deploy/docker').mkdir(parents=True)
    result = shell(installer, tmp_path, '''
APP_DIR="$PWD"
resume_file="$PWD/progress"
resume=false
installation_fingerprint() { printf build; }
image_docker() { :; }
docker_compose() { echo "$*" >> "$APP_DIR/ops"; return 35; }
sync_postgres_password() { echo rotation >> "$APP_DIR/ops"; }
start_server_stack
''')
    assert result.returncode == 35, result.stderr
    assert (tmp_path / 'ops').read_text() == '-f docker-compose.yml -f - build server\n'


def test_doctor_only_reports_counts_not_private_configuration(installer, tmp_path):
    app = tmp_path / 'app'
    (app / 'deploy/docker').mkdir(parents=True)
    (app / 'installer').mkdir()
    shutil.copyfile(ROOT / 'installer/doctor.sh', app / 'installer/doctor.sh')
    (app / '.env').write_text('SERVER_URL=https://example.test\nFLEET_CA_CERT=/tmp/ca.crt\n')
    (app / 'deploy/docker/.env').write_text('POSTGRES_PASSWORD=never-print-me\n')
    result = shell(installer, tmp_path, '''
INSTALL_DIR=$PWD/app
sudo_cmd() { echo never-print-me; }
docker_compose() { echo 2/3; }
wait_for_health() { return 1; }
main --doctor
''')
    assert result.returncode == 1, result.stderr
    assert '[FAIL] Portal HTTPS health' in result.stdout
    assert 'Failed checks: 1' in result.stdout
    assert '120 seconds: 2/3' in result.stdout
    assert 'never-print-me' not in result.stdout + result.stderr


def test_express_addresses_and_upgrade_guard(installer, tmp_path):
    harness = '''
INSTALL_DIR=$PWD/portal
unset FLEET_SERVER_IP FLEET_HOSTNAME INSTALL_NGINX
primary_ip() { printf 192.0.2.100; }
prompt() { echo "$1" >> prompts; printf '%s' "$2"; }
preflight() { echo "$application_host $install_nginx"; }
main --local-checkout --check "$@"
'''
    result = shell(installer, tmp_path, harness, '--express')
    assert result.returncode == 0, result.stderr
    assert '192.0.2.100 true' in result.stdout
    assert len((tmp_path / 'prompts').read_text().splitlines()) == 1
    result = shell(installer, tmp_path, harness, '--upgrade')
    assert result.returncode != 0
    assert 'requires an installed portal' in result.stderr


def test_standalone_clone_pins_tag_and_preserves_source_modes(installer, tmp_path):
    # No network or root commands. Use an actual tag and a shadowing branch.
    repo = tmp_path / 'remote'
    repo.mkdir()
    def git(*args):
        subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', *args],
                       cwd=repo, check=True, capture_output=True, timeout=10)
    git('init', '-q')
    (repo / 'VERSION').write_text('2.0.1\n')
    git('add', 'VERSION')
    git('commit', '-qm', 'Release')
    git('tag', 'v2.0.1')
    git('checkout', '-qb', 'v2.0.1')
    (repo / 'VERSION').write_text('development\n')
    git('commit', '-qam', 'Development')
    result = shell(installer, tmp_path, '''
umask 022
INSTALL_DIR=$PWD/install
REPO_URL=$PWD/remote
curl() { printf '{"sha":"%s","commit":{"verification":{"verified":true}}}' "$(git -C "$REPO_URL" rev-parse refs/tags/v2.0.1)"; }
FLEET_HOSTNAME=example.test
FLEET_SERVER_IP=192.0.2.1
INSTALL_NGINX=yes
preflight() { :; }
install_packages() { :; }
record_install_stage() { if [ "$1" = configuration ]; then exit 0; fi; }
main --version v2.0.1
''')
    assert result.returncode == 0, result.stderr
    version = tmp_path / 'install/VERSION'
    assert version.read_text().strip() == '2.0.1'
    assert version.stat().st_mode & 0o777 == 0o644
    assert (tmp_path / 'install.install-progress').stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('probe_status', [0, 17])
def test_candidate_must_start_before_live_changes(installer, tmp_path, probe_status):
    (tmp_path / 'deploy/docker').mkdir(parents=True)
    (tmp_path / 'VERSION').write_text('2.9.3\n')
    result = shell(installer, tmp_path, r'''
APP_DIR=$PWD
resume=true
resume_file=$PWD/state
FLEET_INSTALL_LOG=$PWD/install.log
probe_status=$1
recovery_point=backup
rollback_armed=true
postgres_password=not-for-probe
installation_fingerprint() { echo new; }
recover_portal() { echo recovery >> "$APP_DIR/ops"; }
sync_postgres_password() { echo rotate >> "$APP_DIR/ops"; }
random_hex() { printf abcdef; }
image_docker() {
  echo "$*" >> "$APP_DIR/ops"
  if [ "$2" = inspect ]; then echo sha256:tester; fi
}
docker_compose() {
  echo "$*" >> "$APP_DIR/ops"
  case "$1" in
    -f) cat > "$APP_DIR/build.yml" ;;
    config) echo '{"name":"example","services":{"server":{},"feed-worker":{"image":"example-server"}}}' ;;
    -p)
      cp check.yml "$APP_DIR/probe.yml"
      echo "$PWD" > "$APP_DIR/probe-path"
      if [ "$5" = up ]; then return "$probe_status"; fi ;;
  esac
}
trap install_exit_hint EXIT
start_server_stack
''', str(probe_status))
    assert result.returncode == probe_status, result.stderr
    ops = (tmp_path / 'ops').read_text()
    assert 'image: "guardian-candidate:abcdef"' in (tmp_path / 'build.yml').read_text()
    probe = (tmp_path / 'probe.yml').read_text()
    assert 'image: "sha256:tester"' in probe and 'EXPECTED_RELEASE: "2.9.3"' in probe
    assert 'internal: true' in probe and 'tmpfs:' in probe
    assert 'FLEET_TELEMETRY_ENABLED: "false"' in probe
    assert all(term not in probe for term in ('not-for-probe', 'env_file:', 'ports:', 'volumes:'))
    assert "get('/health')" in probe and "get('/login')" in probe
    assert not Path((tmp_path / 'probe-path').read_text().strip()).exists()
    check = '-p guardian-check-abcdef -f check.yml '
    assert ops.index(check + 'up -d --no-build --wait') < ops.index(check + 'down --volumes')
    assert 'image rm guardian-candidate:abcdef' in ops
    if probe_status:
        assert all(term not in ops for term in ('image tag', 'up -d db', 'rotate', 'remove-orphans', 'recovery'))
        assert 'STAGE=image-check' in (tmp_path / 'state').read_text()
        assert 'STACK_FINGERPRINT' not in (tmp_path / 'state').read_text()
    else:
        assert (ops.index(check + 'down') < ops.index('image tag sha256:tester example-server')
                < ops.index('up -d db') < ops.index('rotate') < ops.index('up -d --no-build --remove-orphans'))
        assert 'STACK_FINGERPRINT=new' in (tmp_path / 'state').read_text()
