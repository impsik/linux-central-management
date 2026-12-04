from __future__ import annotations

from .deb_version import compare_versions as compare_deb
from .rpm_version import compare_versions as compare_rpm


_INVENTORY_MANAGERS = {"apt": "dpkg", "dpkg": "dpkg", "dnf": "rpm", "dnf5": "rpm", "yum": "rpm", "rpm": "rpm"}


def package_manager_for_os(os_id: str | None) -> str | None:
    os_id = (os_id or "").strip().lower()
    if os_id in {"debian", "ubuntu", "linuxmint", "pop", "raspbian", "kali", "devuan"}:
        return "dpkg"
    if os_id in {"rhel", "redhat", "fedora", "centos", "rocky", "almalinux", "ol", "oracle", "amzn", "scientific"}:
        return "rpm"
    return None


def inventory_package_manager(os_id: str | None, reported: str | None) -> str:
    native = package_manager_for_os(os_id)
    name = (reported or "").strip().lower()
    if not name:
        return native or "dpkg"
    manager = _INVENTORY_MANAGERS.get(name)
    if manager is None or (native is not None and manager != native):
        raise ValueError("Reported package manager does not match the host OS")
    return manager


def package_version_comparator(manager: str | None):
    return compare_rpm if manager == "rpm" else compare_deb


def package_version_is_vulnerable(manager: str | None, installed: str, fixed: str) -> bool:
    if not installed or not fixed or fixed == "0":
        return False
    return package_version_comparator(manager)(installed, fixed) < 0
