"""Private, host-local recovery point for the bundled PostgreSQL deployment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from guardian_restore import verify

BACKUPS = Path("/var/backups/linux-guardian")


def output(*args):
    return subprocess.check_output(args, timeout=60, text=True).strip()


def save_file(source, destination):
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"Expected a regular file at {source}")
    shutil.copyfile(source, destination)
    destination.chmod(0o600)


def backup(database, server, ca, terminal, revision):
    # No credentials on argv. Never extract a database over the live volume.
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if BACKUPS.is_symlink() or BACKUPS.stat().st_uid != 0 or BACKUPS.stat().st_mode & 0o077:
        raise PermissionError("The recovery directory must be private and root-owned")
    db = ["docker", "exec", database]
    query = [*db, "psql", "-XAt", "-U", "fleet", "-d", "fleet", "-v", "ON_ERROR_STOP=1", "-c"]
    schema = output(*query, "SELECT version_num FROM alembic_version")
    image = output("docker", "inspect", "-f", "{{.Image}}", database)
    server_image = output("docker", "inspect", "-f", "{{.Image}}", server) if server else None
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=BACKUPS) as temp:
        path = Path(temp) / "snapshot"
        path.mkdir(mode=0o700)
        save_file(ROOT / ".env", path / "installer.env")
        save_file(ROOT / "deploy/docker/.env", path / "portal.env")
        save_file(ROOT / "deploy/docker/docker-compose.yml", path / "docker-compose.yml")
        # Custom CA paths can live in shared directories. Never copy those recursively.
        for cert, label in ((ca, "master-ca"), (terminal, "terminal-ca")):
            for ext in (".crt", ".key"):
                save_file(cert.with_suffix(ext), path / (label + ext))
        for name in ("fleet-server.crt", "fleet-server.key"):
            if (ca.parent / name).exists():
                save_file(ca.parent / name, path / name)
        for label in ("update-signing", "evidence-signing"):
            for ext in (".key", ".pub"):
                src = ca.parent / "enrollment" / (label + ext)
                if src.exists():
                    save_file(src, path / src.name)
        for config in (Path("/etc/nginx/sites-available/fleet"), Path("/etc/nginx/conf.d/fleet.conf")):
            if config.is_file():
                save_file(config, path / ("nginx-" + config.name))
        dump = path / "database.dump"
        with dump.open("xb") as target:
            subprocess.run([*db, "pg_dump", "-Fc", "-U", "fleet", "fleet"],
                           stdout=target, check=True, timeout=900)
        proof = verify(dump, schema, image=image)
        files = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in path.iterdir() if f != dump}
        files[dump.name] = proof["sha256"]
        manifest = dict(commit=revision, server_image=server_image, db_image=image, restore=proof, files=files)
        (path / "manifest.json").write_text(json.dumps(manifest, indent=2))
        destination = BACKUPS / ("verified-" + Path(temp).name.split("-", 1)[1])
        path.rename(destination)
        print(f"Verified backup: {destination} ({proof['hosts']} hosts)")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    parser.add_argument("server")
    parser.add_argument("ca", type=Path)
    parser.add_argument("terminal", type=Path)
    parser.add_argument("revision")
    backup(**vars(parser.parse_args()))
