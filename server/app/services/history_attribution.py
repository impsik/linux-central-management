"""Describe provenance without inferring a person from a package manager."""

AUTOMATIC_PACKAGE_SOURCES = frozenset({"unattended-upgrade", "unattended-upgrades", "dnf-automatic"})


def history_initiator(source: str, account: str | None) -> str:
    if account:
        return f"{account} (portal)" if source == "portal" else account
    return "Automatic" if source in AUTOMATIC_PACKAGE_SOURCES else "Unknown"
