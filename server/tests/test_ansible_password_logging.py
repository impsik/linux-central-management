import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture
def ansible_service(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "app/services/ansible.py"
    spec = importlib.util.spec_from_file_location("app.services.ansible", path)
    service = importlib.util.module_from_spec(spec)
    # Isolate app settings so this unit test cannot initialize the shared
    # settings singleton before tests of the application's startup sequence.
    with monkeypatch.context() as scoped:
        scoped.setitem(sys.modules, "app.config", SimpleNamespace(settings=SimpleNamespace()))
        spec.loader.exec_module(service)
    return service


@pytest.mark.parametrize("timeout", [False, True])
def test_private_ansible_vars_stay_out_of_argv_output_and_logs(tmp_path, monkeypatch, timeout, ansible_service):
    ansible = ansible_service

    playbook_dir = tmp_path / "playbooks"
    playbook_dir.mkdir()
    playbook = playbook_dir / "example.yml"
    playbook.write_text(
        "- hosts: all\n"
        "  vars_prompt:\n"
        "    - name: credential\n"
        "    - name: username\n"
        "      private: false\n"
    )
    monkeypatch.setattr(ansible, "ANSIBLE_DIR", playbook_dir)
    monkeypatch.setattr(ansible, "ANSIBLE_LOG_DIR", tmp_path / "logs")
    password = 'long test credential with "quotes"'
    ssh_password = "test-ssh-credential"
    extra_vars = {"username": "operator", "credential": password, "ansible_ssh_pass": ssh_password}
    vars_path = None

    def simulate_run(cmd, **kwargs):
        nonlocal vars_path
        assert all(password not in arg and ssh_password not in arg for arg in cmd)
        assert cmd[-2] == "-e"
        vars_path = Path(cmd[-1].removeprefix("@"))
        assert stat.S_IMODE(vars_path.stat().st_mode) == 0o600
        assert json.loads(vars_path.read_text()) == extra_vars
        if timeout:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=password, stderr=ssh_password)
        return subprocess.CompletedProcess(cmd, 0, f"task output: {password}", json.dumps(ssh_password))

    monkeypatch.setattr(ansible.subprocess, "run", simulate_run)
    expected_summary = {"username": "operator", "credential": "REDACTED", "ansible_ssh_pass": "REDACTED"}
    assert ansible.redact_extra_vars(playbook.name, extra_vars) == expected_summary
    result = ansible.run_playbook(playbook.name, ["node-1"], extra_vars)
    assert result["ok"] is not timeout
    assert vars_path is not None and not vars_path.exists()
    if not timeout:
        assert result["stdout"] == "task output: REDACTED"
        assert result["stderr"] == '"REDACTED"'
    log = Path(result["log_path"])
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    log_text = log.read_text()
    assert json.dumps(expected_summary) in log_text
    for secret in (password, json.dumps(password)[1:-1], ssh_password):
        assert secret not in log_text
        assert secret not in result["stdout"] + result["stderr"]
