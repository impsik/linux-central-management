from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tarfile
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from sqlalchemy.orm import Session

from ..models import BackupVerificationRun


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def detect_sqlite_file(path: Path) -> Path | None:
    if path.suffix.lower() in {".sqlite", ".db", ".sqlite3"}:
        return path
    return None


def _copy_archive_database(archive: tarfile.TarFile, destination: Path) -> bool:
    candidates = {}
    for member in archive:
        name = PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
            raise tarfile.FilterError("Backup archives must contain only regular files and directories")
        if member.isfile():
            candidates.setdefault(name.suffix, member)
    for suffix in (".sqlite", ".db", ".sqlite3"):
        member = candidates.get(suffix)
        if member is not None:
            with archive.extractfile(member) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target)
            return True
    return False


def rehearse_restore(path: Path, expected_schema_version: int | None) -> tuple[bool, bool, int | None, str]:
    """Restore rehearsal + version compatibility check.

    Returns: restore_ok, compatibility_ok, schema_version, detail
    """
    with path.open("rb") as source:
        header = source.read(16)
    if header.startswith(b"PGDMP"):
        # The portal never executes uploaded SQL. Only trust the read-only worker's proof.
        try:
            proof = json.loads(Path("/run/guardian-recovery/status.json").read_text())["restore"]
            if expected_schema_version is None and proof["sha256"] == sha256_file(path) and proof["revision"]:
                return True, True, None, f"PostgreSQL restore passed (Alembic {proof['revision']})"
        except (ValueError, KeyError, TypeError, OSError):
            pass
        return False, False, None, "No matching isolated PostgreSQL rehearsal"
    sqlite_candidate = detect_sqlite_file(path)

    with tempfile.TemporaryDirectory(prefix="lcm-backup-verify-") as tmp:
        rehearse_copy = Path(tmp) / "rehearsal.sqlite"
        if tarfile.is_tarfile(path):
            try:
                with tarfile.open(path, "r:*") as archive:
                    _copy_archive_database(archive, rehearse_copy)
            except (tarfile.TarError, OSError):
                return False, False, None, "Backup archive is invalid or contains unsupported entries"
        elif sqlite_candidate is not None and sqlite_candidate.exists():
            shutil.copy2(sqlite_candidate, rehearse_copy)

        if not rehearse_copy.exists():
            return False, False, None, "No supported database payload"
        with rehearse_copy.open("rb") as source:
            if source.read(16) != b"SQLite format 3\x00":
                return False, False, None, "Invalid SQLite header"

        conn = sqlite3.connect(str(rehearse_copy))
        try:
            cur = conn.cursor()
            row = cur.execute("PRAGMA integrity_check;").fetchone()
            if not row or str(row[0]).lower() != "ok":
                return False, False, None, f"SQLite integrity_check failed: {row}"
            schema_row = cur.execute("PRAGMA user_version;").fetchone()
            schema_version = int(schema_row[0] if schema_row else 0)
        except sqlite3.DatabaseError:
            return False, False, None, "Invalid SQLite database"
        finally:
            conn.close()

        compatibility_ok = True
        if expected_schema_version is not None and schema_version < expected_schema_version:
            compatibility_ok = False

        return True, compatibility_ok, schema_version, "SQLite restore rehearsal passed"


def run_and_persist_backup_verification(
    db: Session,
    *,
    backup_path: str,
    expected_sha256: str | None,
    expected_schema_version: int | None,
    created_by: str | None,
) -> BackupVerificationRun:
    started_at = datetime.now(timezone.utc)

    bpath = Path(backup_path).expanduser().resolve()
    checksum_actual = sha256_file(bpath)
    checksum_expected = (expected_sha256 or "").strip().lower() or None
    integrity_ok = bool((checksum_expected is None) or (checksum_actual.lower() == checksum_expected))

    restore_ok, compatibility_ok, schema_version, detail = rehearse_restore(
        bpath,
        expected_schema_version,
    )

    status = "verified" if (integrity_ok and restore_ok and compatibility_ok) else "failed"
    finished_at = datetime.now(timezone.utc)

    report = {
        "run_id": None,
        "status": status,
        "backup_path": str(bpath),
        "integrity": {
            "ok": integrity_ok,
            "algorithm": "sha256",
            "actual": checksum_actual,
            "expected": checksum_expected,
        },
        "restore_rehearsal": {
            "ok": restore_ok,
            "detail": detail,
        },
        "compatibility": {
            "ok": compatibility_ok,
            "schema_version": schema_version,
            "expected_schema_version": expected_schema_version,
        },
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
    }

    report_dir = Path("/tmp/lcm-backup-verification-reports")
    report_dir.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4()
    report["run_id"] = str(run_id)
    artifact_path = report_dir / f"{run_id}.json"
    artifact_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    row = BackupVerificationRun(
        id=run_id,
        status=status,
        backup_path=str(bpath),
        checksum_algorithm="sha256",
        checksum_actual=checksum_actual,
        checksum_expected=checksum_expected,
        integrity_ok=integrity_ok,
        restore_ok=restore_ok,
        compatibility_ok=compatibility_ok,
        schema_version=schema_version,
        expected_schema_version=expected_schema_version,
        artifact_path=str(artifact_path),
        detail={"restore_detail": detail},
        started_at=started_at,
        finished_at=finished_at,
        created_by=created_by,
    )
    db.add(row)
    db.flush()
    return row


def recovery_status(now: datetime) -> dict:
    try:
        state = json.loads(Path("/run/guardian-recovery/status.json").read_text())
        result = {k: state.get(k) for k in ("status", "stage", "destination", "available", "saved", "verified")}
        if now.timestamp() - int(state.get("started", 0)) > 36 * 3600:
            result.update(status="stale", available=None)
        if state.get("status") == "running" and now.timestamp() - int(state["started"]) > 7200:
            result.update(status="interrupted", available=None)
        if result["status"] == "verified" and not (
            state.get("verified_snapshot") and state["verified_snapshot"] == state.get("snapshot")
            and state.get("restore", {}).get("revision") and state.get("verified")
            and 0 <= now.timestamp() - state["verified"] < 36 * 3600
        ):
            result["status"] = "unverified"
        return result
    except FileNotFoundError:
        return {"status": "not configured"}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"status": "unknown"}
