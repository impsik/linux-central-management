import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app.routers.search import release_key_for_host
from app.services import patching
from app.services.rpm_version import is_vulnerable
from app.services.package_manager import inventory_package_manager, package_manager_for_os, package_version_is_vulnerable


def test_native_manager_and_version_order():
    assert package_manager_for_os("rhel") == "rpm"
    assert package_manager_for_os("Ubuntu") == "dpkg"
    assert package_manager_for_os("arch") is None
    assert package_version_is_vulnerable("rpm", "32:9.16.50-11.el9_9", "32:9.16.50-12.el9_9.1")
    assert package_version_is_vulnerable("rpm", "1.0^git-1", "1.0.1-1")
    assert package_version_is_vulnerable("rpm", "1.0-9", "1.0^git-1")


def test_inventory_uses_native_manager_for_legacy_agents():
    assert inventory_package_manager("rhel", None) == "rpm"
    assert inventory_package_manager("rhel", "dnf") == "rpm"
    assert inventory_package_manager("ubuntu", "apt") == "dpkg"
    assert inventory_package_manager(None, "yum") == "rpm"
    with pytest.raises(ValueError, match="does not match"):
        inventory_package_manager("rhel", "dpkg")


@pytest.mark.parametrize(("os_id", "kernel", "include", "job_type", "expected"), [
    ("rhel", "kernel-core.x86_64", False, "pkg-upgrade", ["curl"]),
    ("rhel", "kernel-core.x86_64", True, "pkg-upgrade", ["curl", "kernel-core.x86_64"]),
    ("ubuntu", "linux-generic", False, "pkg-upgrade", ["curl"]),
    ("ubuntu", "linux-generic", True, "pkg-install", ["curl", "linux-generic=2.0"]),
])
def test_security_campaign_respects_native_kernel_handling(monkeypatch, os_id, kernel, include, job_type, expected):
    db = Mock()
    db.execute.side_effect = [
        Mock(**{"scalar_one_or_none.return_value": SimpleNamespace(id="host", os_id=os_id)}),
        Mock(**{"all.return_value": [("curl", "2.0"), (kernel, "2.0")]}),
    ]
    create_job = Mock(return_value=SimpleNamespace(job_key="job"))
    monkeypatch.setattr(patching, "create_job_with_runs", create_job)
    monkeypatch.setattr(patching, "_audit", Mock())
    monkeypatch.setattr(patching, "push_job_to_agents", AsyncMock())
    campaign = SimpleNamespace(kind="security-updates", include_kernel=include, campaign_key="test", created_by="admin")
    target = SimpleNamespace(agent_id="agent", started_at=None)

    asyncio.run(patching._dispatch_host_upgrade(db, campaign, target))

    assert create_job.call_args.kwargs["job_type"] == job_type
    assert create_job.call_args.kwargs["payload"]["packages"] == expected


def test_release_key_for_rpm_hosts():
    assert release_key_for_host("rocky", "9.4") == "rocky-9"
    assert release_key_for_host("fedora", "40") == "fedora-40"


def test_release_key_for_debian_hosts():
    assert release_key_for_host("debian", "12.14") == "bookworm"
    assert release_key_for_host("debian", "13") == "trixie"
    assert release_key_for_host("debian", "14") == "forky"


def test_rpm_version_compare_handles_epoch_and_release():
    assert is_vulnerable("1:3.2.2-5.el9", "1:3.2.2-6.el9") is True
    assert is_vulnerable("1:3.2.2-7.el9", "1:3.2.2-6.el9") is False
