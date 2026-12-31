"""Revert the application, or explicitly restore a verified DB into a separate database."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backup import BACKUPS, ROOT, digest, output, unseal, verify

DOCKER = ROOT / "deploy/docker"


def run(*args, **kwargs):
    subprocess.run(args, check=True, timeout=900, **kwargs)


def replace(target, data, mode=None, gid=None):
    if target.is_symlink():
        raise ValueError(f"Refusing a symbolic link at {target}")
    owner = target.stat() if target.exists() else None
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode or 0o600)
        os.fchown(tmp.fileno(), owner.st_uid if owner else 0,
                  gid if gid is not None else (owner.st_gid if owner else 0))
    os.replace(tmp.name, target)


def settings(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines()
                if "=" in line and not line.startswith("#"))


def restore_files(folder, manifest):
    ca = Path(manifest["ca"])
    terminal = Path(manifest["terminal"])
    pki = ca.parent
    enrollment = pki / "enrollment"
    for name, target in (("master-ca", ca), ("terminal-ca", terminal)):
        for ext, mode in ((".key", 0o600), (".crt", 0o644)):
            replace(target.with_suffix(ext), (folder / (name + ext)).read_bytes(), mode)
    for name in ("fleet-server.crt", "fleet-server.key"):
        if (folder / name).is_file():
            replace(pki / name, (folder / name).read_bytes(), 0o600 if name.endswith(".key") else 0o644)
    for name in ("master-ca.crt", "terminal-ca.crt", "terminal-ca.key", "update-signing.key",
                 "update-signing.pub", "evidence-signing.key", "evidence-signing.pub"):
        if (folder / name).is_file():
            replace(enrollment / name, (folder / name).read_bytes(), 0o640 if name.endswith(".key") else 0o644, 10001)
    replace(ROOT / ".env", (folder / "installer.env").read_bytes())
    replace(DOCKER / ".env", (folder / "portal.env").read_bytes())
    if settings(ROOT / ".env").get("INSTALL_NGINX") == "true":
        for name in ("sites-available/fleet", "conf.d/fleet.conf"):
            nginx = Path("/etc/nginx") / name
            saved = folder / ("nginx-" + nginx.name)
            if saved.is_file():
                replace(nginx, saved.read_bytes(), 0o644)
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")


def load(name, work):
    if not re.fullmatch(r"(?:manual|upgrade|daily)-\d{8}T\d{6}Z-[a-f0-9]{10}\.gdb", name):
        raise ValueError("Select an encrypted recovery point by filename")
    source = BACKUPS / name
    if source.is_symlink() or source.stat().st_uid or source.stat().st_mode & 0o077:
        raise PermissionError("Unsafe recovery point")
    manifest = unseal(source, work)
    if manifest["root"] != str(ROOT):
        raise ValueError("Snapshot belongs to another installation")
    for filename, expected in manifest["files"].items():
        if digest(work / filename) != expected:
            raise ValueError("Corrupt recovery file")
    return manifest


def restore(name, database, restore_db, temp):
    work = temp / "snapshot"
    m = load(name, work)
    project = output("docker", "inspect", "-f", '{{index .Config.Labels "com.docker.compose.project"}}', database)
    if m["ca"] == m["terminal"]:
        raise ValueError("Refusing to expose a shared CA key to the portal. Use the legacy recovery procedure.")
    if m["project"] != project:
        raise ValueError("Wrong Compose project")
    db = ["docker", "exec", database]
    schema = output(*db, "psql", "-XAt", "-U", "fleet", "-d", "fleet", "-c",
                    "SELECT version_num FROM alembic_version")
    if not restore_db and schema != m["schema"]:
        raise ValueError("Database revision changed. Live data retained. Review an explicit --restore.")
    server_image = m["server_image"]
    if not server_image or not re.fullmatch(r"sha256:[a-f0-9]{64}", server_image):
        raise ValueError("No previous server image in this backup")
    output("docker", "image", "inspect", "-f", "{{.Id}}", server_image)
    compose = ["docker", "compose", "-p", project, "--project-directory", str(DOCKER),
               "--env-file", str(DOCKER / ".env"), "-f", str(work / "docker-compose.yml")]
    override = temp / "pinned.json"
    saved_services = output(*compose, "config", "--services").splitlines()
    apps = [s for s in ("server", "feed-worker") if s in saved_services]
    override.write_text(json.dumps({"services": {
        s: {"image": server_image, "pull_policy": "never"} for s in apps
    }}))
    compose.extend(["-f", str(override)])
    run(*compose, "config", "-q")
    previous = "guardian_saved_" + secrets.token_hex(6)
    staged = "guardian_stage_" + secrets.token_hex(6)
    if restore_db:
        dump = work / "database.dump"
        verify(dump, m["schema"], m["db_image"])
        # Only the local maintenance account can create and rename databases.
        # Older installations used fleet itself as the bootstrap superuser.
        admin = output(*db, "psql", "-XAt", "-U", "fleet", "-d", "fleet", "-v", "ON_ERROR_STOP=1",
                       "-c", "SELECT rolname FROM pg_roles WHERE oid = 10 AND rolsuper")
        if admin not in ("postgres", "fleet"):
            raise ValueError("Unexpected bundled PostgreSQL administrator")
        query = [*db, "psql", "-XAt", "-U", admin, "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c"]
        run(*db, "createdb", "-U", admin, "-O", "fleet", "-T", "template0", staged)
        with dump.open("rb") as src:
            run("docker", "exec", "-i", database, "pg_restore", "--exit-on-error", "--single-transaction",
                "-U", "fleet", "-d", staged, stdin=src)
    # An older snapshot may predate the separate worker. Stop the live
    # worker before switching databases, even when it is absent in the backup.
    live_worker = output("docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
                         "--filter", "label=com.docker.compose.service=feed-worker").splitlines()
    if live_worker:
        run("docker", "stop", *live_worker)
    run(*compose, "stop", "server")
    if restore_db:
        # Keep the entire previous database. Both renames succeed or neither does.
        run(*query, f"BEGIN; ALTER DATABASE fleet RENAME TO {previous}; ALTER DATABASE {staged} RENAME TO fleet; COMMIT;")
        print("Previous database retained as", previous)
    restore_files(work, m)
    password = settings(DOCKER / ".env")["POSTGRES_PASSWORD"].replace("'", "''")
    run("docker", "exec", "-i", database, "psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-U", "fleet",
        "-d", "postgres", input=f"ALTER USER fleet WITH PASSWORD '{password}';\n".encode(), stderr=subprocess.DEVNULL)
    run(*compose, "up", "-d", "--no-build", "--no-deps", "--force-recreate", "server")
    url = settings(ROOT / ".env")["SERVER_URL"]
    for _ in range(60):
        try:
            raw = subprocess.check_output(["curl", "--max-time", "5", "--proto", "=https", "-fs",
                                           "--cacert", m["ca"], url + "/health"])
            health = json.loads(raw)
            if health.get("service") == "fleet-server" and health.get("ok") is True:
                if "feed-worker" in apps:
                    run(*compose, "up", "-d", "--no-build", "--no-deps", "--force-recreate", "feed-worker")
                print("Verified application recovery", name, "version", m.get("version") or "unknown")
                return
        except (ValueError, subprocess.CalledProcessError):
            pass
        time.sleep(2)
    raise RuntimeError("Recovered service failed HTTPS verification. Keep the saved database and inspect server logs.")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("database")
    parser.add_argument("--restore-db", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BACKUPS) as temp:
        restore(args.name, args.database, args.restore_db, Path(temp))
