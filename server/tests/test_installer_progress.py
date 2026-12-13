"""Run the generated installer's terminal code on a Linux pseudo-terminal."""
import os
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[2]


def terminal(tmp_path, body, *, size=(24, 80), **options):
    source = (ROOT / 'install.sh').read_text().rsplit('\nmain "$@"', 1)[0]
    (tmp_path / 'VERSION').write_text('2.5.0\n')
    (tmp_path / 'deploy/docker').mkdir(parents=True)
    (tmp_path / 'scenario').write_text(source + '''
APP_DIR=$PWD
check_only=false
deploy_hosts=""
docker_env_existing=true
update_agents=false
resume=false
local_checkout=true
resume_file="$PWD/state"
installation_fingerprint() { echo fixture; }
sync_postgres_password() { :; }
docker_compose() { :; }
''' + body)
    rows, cols = size
    return subprocess.run(
        ['script', '-qec', f'stty rows {rows} cols {cols}; exec sh scenario', '/dev/null'],
        cwd=tmp_path, env={**os.environ, 'TERM': 'xterm', 'LC_ALL': 'C.UTF-8',
                           'NO_COLOR': '1', 'INSTALL_PROGRESS': 'auto', **options},
        input='', text=True, capture_output=True, timeout=15,
    )


def test_upgrade_checklist_tracks_real_compose_steps(tmp_path):
    result = terminal(tmp_path, '''
progress_start
init_install_log
docker_compose() { if [ "$1" = build ]; then sleep 1.3; fi; }
postgres_password=not-for-display
progress_step build
start_server_stack
progress_step health
progress_step verify
progress_step complete
progress_stop
echo restored
say "$progress_summary"
''')
    assert result.returncode == 0, result.stdout
    output = result.stdout
    assert 'Linux Guardian v2.5.0  /  Upgrade' in output
    assert '✓  TLS certificates' in output and '○  PostgreSQL' in output
    stages = ['▶  Building', '▶  PostgreSQL', '▶  Startup', '▶  HTTPS health', '▶  Database schema', '100%']
    offsets = [output.index(stage) for stage in stages]
    assert offsets == sorted(offsets)
    assert 'Elapsed time  00:01' in output and 'not-for-display' not in output
    assert 'Upgrade complete   100%  13/13   Elapsed time' in output.split('restored')[-1]
    assert output.index('100%') < output.index('\x1b[r') < output.index('restored')


@pytest.mark.parametrize('command,code', [('exit 17', 17), ('kill -INT $$', 130)])
def test_stop_restores_terminal_without_reporting_success(tmp_path, command, code):
    result = terminal(tmp_path, f'''
progress_start
progress_step build
{command}
''')
    assert result.returncode == code
    assert '100%' not in result.stdout
    assert 'Stopped' in result.stdout and '\x1b[r' in result.stdout


def test_compact_terminal_and_ascii_locale(tmp_path):
    result = terminal(tmp_path, '''
progress_start
progress_step db
progress_stop
''', size=(12, 38), LC_ALL='C')
    assert result.returncode == 0
    assert '>  PostgreSQL database' in result.stdout
    assert 'TLS certificates' not in result.stdout
    assert 'Elapsed time' in result.stdout and '#' in result.stdout


@pytest.mark.parametrize('env', [{'TERM': 'dumb'}, {'INSTALL_PROGRESS': 'plain'}])
def test_plain_output_does_not_move_cursor(tmp_path, env):
    result = terminal(tmp_path, '''
progress_start
progress_step build
progress_stop
echo done
''', **env)
    assert result.returncode == 0
    assert result.stdout.strip() == 'done'


def test_check_only_shows_preflight_steps(tmp_path):
    result = terminal(tmp_path, '''
check_only=true
progress_start
progress_step network
progress_step registry
progress_step complete
progress_stop
''')
    assert result.returncode == 0
    assert 'Preflight' in result.stdout and '100%  3/3' in result.stdout
    assert '▶  Docker registry' in result.stdout and 'Building' not in result.stdout
