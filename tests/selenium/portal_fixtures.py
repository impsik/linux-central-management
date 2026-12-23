"""Run inside the disposable test portal's server container."""

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from sqlalchemy import delete, select

from app.config import settings
from app.db import SessionLocal
from app.models import AppUser, AppUserScope, CVEDefinition, CVEPackage, CVEPackageHistory, Host, HostCVEStatus, HostMetricsSnapshot, HostPackage, HostPackageEvent, HostPackageUpdate, Job, JobRun
from app.routers.auth import pwd_context
from app.schemas import PackageHistoryInventory, RebootCheck
from app.services.hosts import record_reboot_check
from app.services.jobs import create_job_with_runs
from app.services.mfa import encrypt_secret
from app.services.package_history import record_package_history


def seed(db, prefix, passwords, totp_secrets):
    now = datetime.now(timezone.utc)
    for role in ("admin", "operator", "readonly"):
        user = AppUser(username=f"{prefix}-{role}", role=role, password_hash=pwd_context.hash(passwords[role]))
        if settings.mfa_require_for_privileged and role in totp_secrets:
            user.mfa_enabled = True
            user.totp_secret_enc = encrypt_secret(totp_secrets[role])
            user.mfa_enrolled_at = now
        db.add(user)
        db.flush()
        if role != "admin":
            db.add(AppUserScope(user_id=user.id, selector={"qa_scope": [prefix]}))

    for suffix, os_id in (("ubuntu", "ubuntu"), ("rhel", "rhel"), ("private", "rhel")):
        agent_id = f"{prefix}-{suffix}"
        host = Host(
            agent_id=agent_id, hostname=agent_id, os_id=os_id,
            os_version="24.04" if os_id == "ubuntu" else "9.9",
            labels={} if suffix == "private" else {"qa_scope": prefix},
            package_updates_checked_at=now,
        )
        db.add(host)
        for index in (1, 2):
            occurred = now.replace(microsecond=0) - timedelta(minutes=index)
            record = CVEPackageHistory(
                id=sha256(f"{agent_id}/{index}".encode()).hexdigest(), agent_id=agent_id,
                cve="CVE-2026-66046", installed_at=occurred,
                source="apt" if os_id == "ubuntu" else "dnf", manager="dpkg" if os_id == "ubuntu" else "rpm",
                package=f"qa-{suffix}-pkg-{index}", before_version="1.0", after_version="2.0", fixed_version="2.0",
                host_snapshot={"hostname": agent_id, "ip_address": None, "os_id": os_id, "os_version": host.os_version},
            )
            db.add(record)
            record_package_history(db, host, PackageHistoryInventory(
                agent_id=agent_id, manager=record.manager,
                entries=[{
                    "package": record.package, "arch": "", "action": "upgrade",
                    "before": "1.0", "after": "2.0", "source": record.source,
                    "occurred_unix": int(occurred.timestamp()), "initiator": f"{suffix}-maintainer",
                }],
            ))

    for i in range(6):
        # Extra, lower-priority actions guarantee that the top-five limit is exercised.
        db.add(Host(
            agent_id=f"{prefix}-extra-{i}", hostname=f"{prefix}-extra-{i}", labels={"qa_scope": prefix},
            package_updates_checked_at=now - timedelta(days=2),
        ))

    targets = [f"{prefix}-ubuntu", f"{prefix}-private"]
    job = Job(
        job_key=f"{prefix}-job", job_type="pkg-upgrade", created_at=now - timedelta(hours=22, minutes=1),
        payload={"packages_by_agent": {target: ["selenium-fixture"] for target in targets}},
        selector={"agent_ids": targets},
    )
    db.add(job)
    db.flush()
    for target in targets:
        db.add(JobRun(
            job_id=job.id, agent_id=target, status="failed", finished_at=now - timedelta(hours=22),
            exit_code=1, error="Temporary test repository unavailable",
        ))


def seed_inventory(db, prefix):
    now = datetime.now(timezone.utc)
    for index in range(12):
        agent_id = f"{prefix}-inventory-{index:02}"
        rhel = index % 2 == 0
        checked_at = {0: None, 2: now - timedelta(days=2)}.get(index, now)
        host = Host(
            agent_id=agent_id, hostname=agent_id,
            os_id="rhel" if rhel else "ubuntu", os_version="9.9" if rhel else "24.04",
            labels={"qa_scope": prefix, "team": "QA Platform" if rhel else "QA Applications",
                    "env": "test", "role": "web", "owner": f"{prefix}-operator"},
            package_updates_checked_at=checked_at,
        )
        db.add(host)
        db.flush()
        if index == 4:
            for name, security, candidate in (
                ("qa-security", True, "2.0"),
                ("qa-regular-a", False, "2.0"),
                ("qa-regular-b", False, "2.0"),
                ("qa-current", False, "1.0"),
            ):
                db.add(HostPackage(
                    host_id=host.id, name=name, arch="x86_64", version="1.0", manager="rpm", collected_at=now,
                ))
                db.add(HostPackageUpdate(
                    host_id=host.id, name=name, is_security=security, update_available=True,
                    installed_version="1.0", candidate_version=candidate, checked_at=now,
                ))
        if index in (4, 5):
            db.add(HostCVEStatus(host_id=host.id, cve="CVE-2026-66046", affected=rhel, checked_at=now))
        if index == 5:
            db.add(HostPackage(host_id=host.id, name="qa-debian-pkg", arch="amd64",
                               version="1.0", manager="dpkg", collected_at=now))


def urgent_cve_id(prefix, index):
    return f"CVE-2099-{int(prefix.removeprefix('gqa-'), 16):015d}{index}"


def seed_urgent_packages(db, prefix):
    now = datetime.now(timezone.utc)
    agent_id = f"{prefix}-urgent"
    host = Host(agent_id=agent_id, hostname=agent_id, os_id="debian", os_version="forky",
                labels={"qa_scope": prefix}, last_seen=now, package_updates_checked_at=now)
    db.add(host)
    db.add(HostMetricsSnapshot(agent_id=agent_id, recorded_at=now, disk_percent_used="20", load_1min="0.2", vcpus=2))
    db.flush()
    for package in ("high", "high-runtime", "medium", "current"):
        db.add(HostPackage(host_id=host.id, name=f"{prefix}-{package}", manager="dpkg",
                           arch="amd64", version="1.0", collected_at=now))
    for index, severity, packages in (
        (1, "8.9", ("high", "high-runtime")),
        (2, "8.5", ("high",)),
        (3, "5.0", ("medium",)),
    ):
        cve = urgent_cve_id(prefix, index)
        db.add(CVEDefinition(cve_id=cve, severity=severity, definition_data={}))
        db.flush()
        for package in packages:
            db.add(CVEPackage(cve_id=cve, package_name=f"{prefix}-{package}", release="forky",
                              severity=severity, status="released", fixed_version="2.0"))
    db.add(HostPackageUpdate(host_id=host.id, name=f"{prefix}-medium", installed_version="1.0",
                             candidate_version="2.0", update_available=True, checked_at=now))


def seed_package_history(db, prefix):
    now = int(datetime.now(timezone.utc).timestamp())
    for suffix in ("ubuntu", "rhel", "private"):
        host = db.scalar(select(Host).where(Host.agent_id == f"{prefix}-{suffix}"))
        deb = suffix == "ubuntu"
        base = {
            "package": prefix + "-nginx", "arch": "amd64" if deb else "x86_64",
            "before": "1.22.1-1", "after": "1.22.1-2",
            "source": "apt" if deb else "dnf",
            "transaction_id": None if deb else "21",
            "initiator": f"{suffix}-maintainer",
        }
        upgraded = now - 240
        transaction = {**base, "transaction_ref": f"{upgraded - 1}:{upgraded + 1}" if deb else None}
        record_package_history(db, host, PackageHistoryInventory(
            agent_id=host.agent_id, manager="dpkg" if deb else "rpm",
            entries=[
                {**base, "action": "install", "before": None, "occurred_unix": now - 360},
                {**transaction, "action": "upgrade", "occurred_unix": upgraded},
                {**transaction, "package": prefix + "-nginx-common", "action": "install", "before": None,
                 "occurred_unix": upgraded, "dependency": True},
                {**base, "action": "remove", "after": None, "occurred_unix": now - 120},
            ],
        ))


def remove(db, prefix):
    test_run = JobRun.agent_id.startswith(prefix + "-")
    jobs = db.scalars(select(JobRun.job_id).where(test_run).except_(select(JobRun.job_id).where(~test_run))).all()
    db.execute(delete(JobRun).where(test_run))
    db.execute(delete(Job).where(Job.id.in_(jobs)))
    db.execute(delete(CVEPackageHistory).where(CVEPackageHistory.agent_id.startswith(prefix + "-")))
    db.execute(delete(HostPackageEvent).where(HostPackageEvent.agent_id.startswith(prefix + "-")))
    db.execute(delete(HostMetricsSnapshot).where(HostMetricsSnapshot.agent_id.startswith(prefix + "-")))
    db.execute(delete(Host).where(Host.agent_id.startswith(prefix + "-")))
    db.execute(delete(CVEDefinition).where(CVEDefinition.cve_id.in_([urgent_cve_id(prefix, i) for i in (1, 2, 3)])))
    db.execute(delete(AppUser).where(AppUser.username.startswith(prefix + "-")))


def main():
    request = json.load(sys.stdin)
    lab = os.environ.get("SELENIUM_LAB", "")
    if (not re.fullmatch("gqa[a-f0-9]{10}", lab) or request.get("lab") != lab
            or settings.fleet_telemetry_enabled or not settings.database_url.endswith("/selenium")):
        raise RuntimeError("Only a disposable Selenium database may receive test data.")
    prefix = request["prefix"]
    if not re.fullmatch(r"gqa-[0-9a-f]{12}", prefix):
        raise ValueError("Invalid test prefix")
    with SessionLocal() as db:
        action = request["action"]
        if action == "seed":
            seed(db, prefix, request["passwords"], request.get("totp_secrets", {}))
        elif action == "cve-search":
            token_hash = request["token_hash"]
            if not re.fullmatch(r"[0-9a-f]{64}", token_hash):
                raise ValueError("Invalid fixture agent token hash")
            distro = request["distro"]
            version = {"rhel": "9.9", "debian": "sid", "ubuntu": "26.04"}[distro]
            cve = request["cve"]
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                raise ValueError("Invalid fixture CVE")
            agent_id = f"{prefix}-{distro}-{cve.lower()}"
            db.add(Host(
                agent_id=agent_id, hostname=agent_id, os_id=distro, os_version=version,
                labels={"qa_scope": prefix}, agent_token_hash=token_hash,
                last_seen=datetime.now(timezone.utc),
            ))
            if distro == "rhel":
                db.flush()
                host = db.scalar(select(Host).where(Host.agent_id == agent_id))
                db.add(HostPackage(host_id=host.id, name="webkit2gtk3-jsc", arch="x86_64",
                                   version="2.54.1", manager="rpm", collected_at=datetime.now(timezone.utc)))
            create_job_with_runs(
                db=db, job_type="query-rpm-cves" if distro == "rhel" else "query-pkg-updates",
                agent_ids=[agent_id], created_by="cve-policy",
                payload={"refresh": True, "policy_discovery": True}, commit=False,
            )
        elif action == "inventory":
            seed_inventory(db, prefix)
        elif action == "urgent-packages":
            seed_urgent_packages(db, prefix)
        elif action == "package-history":
            seed_package_history(db, prefix)
        elif action == "remove":
            remove(db, prefix)
        elif action == "finish":
            run = db.scalar(select(JobRun).join(Job).where(
                Job.job_key == f"{prefix}-job", JobRun.agent_id == f"{prefix}-ubuntu",
            ))
            assert run.status == "queued"
            run.status = "success"
            run.started_at = run.finished_at = datetime.now(timezone.utc)
            run.error = None
            run.exit_code = 0
        elif action == "reboot":
            assert request["suffix"] in {"ubuntu", "rhel"}
            host = db.scalar(select(Host).where(Host.agent_id == f"{prefix}-{request['suffix']}"))
            record_reboot_check(host, RebootCheck(
                checked_at=datetime.now(timezone.utc), reboot_required=request["required"],
            ))
        else:
            raise ValueError("Unknown test action")
        db.commit()


if __name__ == "__main__":
    main()
