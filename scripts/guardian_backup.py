"""Encrypted portal backups. Install as a trusted host job, outside the web container."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from guardian_restore import verify, digest

STATUS = Path("/var/lib/guardian-recovery/status.json")
TAG = "guardian-portal"


def restic(*args, cwd=None):
    command = ["restic"]
    if os.getenv("GUARDIAN_SFTP"):
        command.extend(["-o", "sftp.command=" + os.environ["GUARDIAN_SFTP"]])
    return subprocess.run([*command, *args], cwd=cwd, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=1800).stdout


def publish(state):
    STATUS.parent.mkdir(mode=0o755, exist_ok=True)
    target = STATUS.with_suffix(".tmp")
    target.write_text(json.dumps(state))
    target.chmod(0o644)
    target.replace(STATUS)


def recover(snapshot, target, revision=None):
    if not re.fullmatch("[0-9a-f]{8,64}", snapshot):
        raise ValueError("An exact restic snapshot ID is required")
    target.mkdir(mode=0o700)
    restic("restore", snapshot, "--target", str(target), "--verify")
    manifest = json.loads((target / "manifest.json").read_text())
    for name in ("portal.env", "pki/fleet-ca.crt", "pki/enrollment/update-signing.key", "database.dump"):
        file = target / name
        if not file.is_file() or file.is_symlink() or digest(file) != manifest["files"][name]:
            raise ValueError("Missing or damaged recovery file")
    return verify(target / "database.dump", revision or manifest["revision"])


def capture(folder):
    db = ["docker", "exec", os.getenv("GUARDIAN_DB_CONTAINER", "docker-db-1")]
    revision = subprocess.check_output([*db, "psql", "-XAt", "-U", "fleet", "-c",
                                        "SELECT version_num FROM alembic_version"], text=True, timeout=60).strip()
    with (folder / "database.dump").open("xb") as dump:
        subprocess.run([*db, "pg_dump", "-Fc", "-U", "fleet", "fleet"], stdout=dump, check=True, timeout=900)
    shutil.copyfile(os.environ["GUARDIAN_ENV"], folder / "portal.env", follow_symlinks=False)
    shutil.copytree("/etc/fleet-pki", folder / "pki", symlinks=True)
    for name in ("linux-guardian/ansible-ssh", "nginx/sites-available/fleet", "fleet-agent", "fleet-agent.env"):
        src = Path("/etc") / name
        if src.exists():
            if src.is_dir():
                shutil.copytree(src, folder / src.name, symlinks=True)
            else:
                shutil.copy2(src, folder / src.name)
    files = {str(f.relative_to(folder)): digest(f) for f in folder.rglob("*") if f.is_file() and not f.is_symlink()}
    (folder / "manifest.json").write_text(json.dumps(dict(revision=revision, files=files)))
    output = restic("backup", "--json", "--tag", TAG, ".", cwd=folder)
    snapshot = next(d["snapshot_id"] for d in map(json.loads, output.splitlines()) if d["message_type"] == "summary")
    return snapshot, revision


def backup():
    state = json.loads(STATUS.read_text()) if STATUS.is_file() else {}
    repo = os.environ["RESTIC_REPOSITORY"]
    kind = repo.split(":")[0] if ":" in repo else "filesystem"
    state.update(status="running", stage="destination", destination=kind, available=False, started=int(time.time()))
    publish(state)
    try:
        if os.getenv("GUARDIAN_MOUNT") and not os.path.ismount(os.environ["GUARDIAN_MOUNT"]):
            raise OSError("Backup volume not mounted")
        restic("cat", "config")
        state.update(stage="backup", available=True)
        publish(state)
        with tempfile.TemporaryDirectory(dir="/var/lib") as work:
            folder = Path(work) / "backup"
            folder.mkdir()
            snapshot, revision = capture(folder)
            state.update(stage="restore", snapshot=snapshot, saved=int(time.time()))
            publish(state)
            proof = recover(snapshot, Path(work) / "rehearsal", revision)
            state.update(restore=proof, verified=int(time.time()), verified_snapshot=snapshot, stage="retention")
            publish(state)
        restic("forget", "--tag", TAG, "--group-by", "host,tags", "--keep-last", "3",
               "--keep-daily", "14", "--keep-weekly", "8", "--keep-monthly", "6", "--prune")
        state.update(status="verified", stage="complete")
    except Exception:
        state.update(status="failed")
        raise
    finally:
        publish(state)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recover", nargs=2, metavar=("SNAPSHOT", "NEW_DIRECTORY"))
    args = parser.parse_args()
    if args.recover:
        print(json.dumps(recover(args.recover[0], Path(args.recover[1]).absolute())))
    else:
        backup()
