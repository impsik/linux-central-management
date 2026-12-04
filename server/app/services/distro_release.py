"""Resolve the security metadata release from agent inventory."""


def release_key_for_host(os_id: str | None, os_version: str | None) -> str | None:
    os_id_norm = (os_id or "").strip().lower()
    os_ver = (os_version or "").strip().lower()
    if os_id_norm == "debian":
        if os_ver in {"sid", "unstable"}:
            return "sid"
        for major, codename in (("12", "bookworm"), ("13", "trixie"), ("14", "forky")):
            if os_ver.split(".", 1)[0] == major or codename in os_ver:
                return codename
        return "forky" if os_ver == "testing" else None
    if os_id_norm == "ubuntu" and ("26.04" in os_ver or "resolute" in os_ver):
        return "resolute"
    if "20.04" in os_ver or "focal" in os_ver:
        return "focal"
    if "22.04" in os_ver or "jammy" in os_ver:
        return "jammy"
    if "24.04" in os_ver or "noble" in os_ver:
        return "noble"
    if os_id_norm in {"rhel", "redhat", "rocky", "almalinux", "centos", "fedora", "ol", "oracle"}:
        version = os_ver.split(".", 1)[0].strip()
        if version:
            return f"{os_id_norm}-{version}"
        return os_id_norm
    return None
