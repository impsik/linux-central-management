"""Fresh databases for individual AD, scheduling and reboot scenarios."""

from contextlib import contextmanager, ExitStack
from functools import partial
import os
from pathlib import Path
from urllib.request import urlopen

from lab import docker_ip, run, start, wait_for


@contextmanager
def isolated_portal(lab_server, script_name, *args):
    image = run("docker", "inspect", "-f", "{{.Image}}", lab_server)
    script = Path(__file__).with_name(script_name).read_text()
    with ExitStack() as stack:
        container = start(stack, os.environ["GUARDIAN_UI_LAB_NETWORK"], image,
                          {"FLEET_TELEMETRY_ENABLED": "false"}, "5m", "python", "-c", script, *args,
                          options=("--entrypoint", "timeout"))
        url = f"http://{docker_ip(container)}:8000"

        def healthy():
            with urlopen(url + "/health", timeout=1) as response:
                return response.status == 200

        wait_for(healthy, "scenario portal", timeout=45)
        yield url, partial(run, "docker", "exec", container)
