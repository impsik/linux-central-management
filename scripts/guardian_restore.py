"""Rehearse a trusted Guardian pg_dump in a disposable, offline PostgreSQL container."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time


def digest(path):
    with path.open("rb") as src:
        checksum = hashlib.sha256()
        for block in iter(lambda: src.read(1024 * 1024), b""):
            checksum.update(block)
        return checksum.hexdigest()


def verify(path, revision, image="postgres:16"):
    with path.open("rb") as src:
        if src.read(5) != b"PGDMP":
            raise ValueError("Expected a PostgreSQL custom-format dump")
    name = "guardian-restore-" + secrets.token_hex(10)

    def docker(*args, **kwargs):
        return subprocess.run(["docker", *args], timeout=900, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, **kwargs).stdout.decode().strip()

    docker("run", "-d", "--network=none", "--name", name, "--memory=1g", "--pids-limit=180",
           "--security-opt=no-new-privileges", "-e", "POSTGRES_PASSWORD",
           "-e", "POSTGRES_DB=checkdb", image,
           env={**os.environ, "POSTGRES_PASSWORD": secrets.token_urlsafe()})
    try:
        for _ in range(90):
            try:
                docker("exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "checkdb")
                break
            except subprocess.CalledProcessError:
                time.sleep(1)
        else:
            raise TimeoutError("Isolated database did not start")
        with path.open("rb") as src:
            docker("exec", "-i", name, "pg_restore", "-U", "postgres", "-d", "checkdb",
                   "--no-owner", "--no-privileges", "--exit-on-error", stdin=src)
        result = docker("exec", name, "psql", "-XAt", "-U", "postgres", "-d", "checkdb",
                        "-v", "ON_ERROR_STOP=1", "-c",
                        "SELECT version_num, (SELECT count(*) FROM hosts), (SELECT count(*) FROM jobs), "
                        "(SELECT count(*) FROM job_runs) FROM alembic_version")
        version, hosts, jobs, runs = result.split("|")
        if not revision or version != revision:
            raise ValueError("Unexpected migration revision")
        return dict(revision=version, hosts=int(hosts), jobs=int(jobs), runs=int(runs), sha256=digest(path))
    finally:
        docker("rm", "-fv", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.dump, args.revision)))
