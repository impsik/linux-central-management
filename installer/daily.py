"""Install a private systemd timer. Its runtime never imports the mutable checkout."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup

LIB = Path("/usr/local/lib/linux-guardian-backup")
CONFIG = LIB / "installation.json"
UNIT = Path("/etc/systemd/system/linux-guardian-backup")


def configure(root, database, ca, terminal, revision):
    project = backup.output("docker", "inspect", "-f", '{{index .Config.Labels "com.docker.compose.project"}}', database)
    LIB.mkdir(mode=0o700, parents=True, exist_ok=True)
    if LIB.is_symlink() or LIB.stat().st_uid or LIB.stat().st_mode & 0o077:
        raise PermissionError("Expected a private backup program directory")
    if CONFIG.exists() and json.loads(CONFIG.read_text())["root"] != root:
        raise ValueError("This host already has a Guardian backup timer for a different installation")
    for path in ("installer/daily.py", "installer/backup.py", "installer/vault.py", "scripts/guardian_restore.py"):
        src = Path(root) / path
        backup.save_file(src, LIB / src.name)
    CONFIG.write_text(json.dumps(dict(root=root, project=project, ca=ca, terminal=terminal, revision=revision)))
    UNIT.with_suffix(".service").write_text("""[Unit]
Description=Verify an encrypted Linux Guardian backup
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
UMask=0077
PrivateTmp=yes
TimeoutStartSec=45min
ExecStart=/usr/bin/python3 -IB /usr/local/lib/linux-guardian-backup/daily.py
""")
    UNIT.with_suffix(".timer").write_text("""[Unit]
Description=Daily Linux Guardian recovery point
[Timer]
OnCalendar=*-*-* 03:45:00
RandomizedDelaySec=15min
Persistent=yes
[Install]
WantedBy=timers.target
""")


def daily():
    config = json.loads(CONFIG.read_text())
    backup.ROOT = Path(config["root"])

    def find(service):
        container = backup.output("docker", "ps", "-q", "--filter",
                                  "label=com.docker.compose.project=" + config["project"],
                                  "--filter", "label=com.docker.compose.service=" + service)
        if not container or "\n" in container:
            raise ValueError("Expected a single running " + service)
        return container

    backup.backup(find("db"), find("server"), Path(config["ca"]), Path(config["terminal"]),
                  config["revision"], "daily")


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) > 1:
        configure(*sys.argv[1:])
    else:
        daily()
