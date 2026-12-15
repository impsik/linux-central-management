"""Start a short-lived copy of the deployed image without its volumes or environment."""

import secrets
import shlex
import socket
import subprocess
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from urllib.request import urlopen

import pytest


@contextmanager
def isolated_portal(portal_ssh, script_name, *args):
    ssh, directory = portal_ssh

    def remote(command, *, check=True):
        result = subprocess.run(ssh + [command], text=True, capture_output=True, check=check, timeout=30)
        return result.stdout.strip()

    def docker(*args, check=True):
        return remote(shlex.join(["sudo", "-n", "docker", *args]), check=check)

    active = remote(f"cd {directory} && sudo -n docker compose ps --status running -q server")
    assert len(active.splitlines()) == 1, "Expected one running test portal server"
    image = docker("inspect", "--format", "{{.Image}}", active)
    script = Path(__file__).with_name(script_name).read_text()
    name = "guardian-selenium-" + secrets.token_hex(6)
    try:
        docker("run", "--rm", "--detach", "--pull", "never", "--name", name,
               "--publish", "127.0.0.1::8000", "--entrypoint", "timeout", image,
               "5m", "python", "-c", script, *args)
        remote_port = int(docker("port", name, "8000/tcp").rsplit(":", 1)[1])
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            local_port = reservation.getsockname()[1]
        url = f"http://127.0.0.1:{local_port}"
        forwarding = ["-NT", "-oExitOnForwardFailure=yes", "-L", f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}"]
        with subprocess.Popen(ssh[:-2] + forwarding + ssh[-2:]) as tunnel:
            try:
                # Allow a cold test container to initialize on a busy portal.
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline and tunnel.poll() is None:
                    try:
                        with urlopen(url + "/health", timeout=1):
                            break
                    except OSError:
                        time.sleep(0.2)
                else:
                    pytest.fail("The isolated portal did not start. " + docker("logs", "--tail", "20", name, check=False))
                yield url, partial(docker, "exec", name)
            finally:
                tunnel.terminate()
    finally:
        docker("stop", "--time", "2", name, check=False)
