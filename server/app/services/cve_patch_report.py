"""Data and labels shared by the HTML and PDF patch reports."""

from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from .cve_patch_history import list_cve_patch_history

REPORT_TIME_FORMAT = "%d.%m.%Y %H:%M:%S"
REPORT_TIME_NOTE = "Portal records show when the job finished. Package logs record when the package was installed."
PATCH_RESULTS = {
    "applied": "Packages upgraded",
    "no_change": "No package changes",
    "failed": "Failed",
    "rolled_back": "Update rolled back",
    "unconfirmed": "Review required",
    "completed": "Change unverified",
}
PATCH_DISTRIBUTIONS = {"apt": "Debian family (APT)", "rpm": "RPM family"}


@dataclass(frozen=True)
class PatchHistoryReport:
    cve: str
    zone: ZoneInfo
    generated_at: datetime
    records: list[dict]
    applied_hosts: int
    host: str = ""
    distribution: str = ""
    selected: bool = False

    @property
    def title(self) -> str:
        return f"{self.cve} patch history" if self.cve else "CVE patch history"

    @property
    def filename_stem(self) -> str:
        return f"{self.cve or 'cve'}-patch-report"

    @property
    def scope(self) -> str:
        labels = []
        if self.host:
            labels.append(f"Host {self.host}")
        if self.distribution:
            labels.append(f"Distribution {self.distribution}")
        if self.selected:
            labels.append("Selected records")
        return " · ".join(labels)


def load_patch_history_report(
    db: Session, user, cve: str, zone: ZoneInfo, *, host: str = "", distribution: str = "",
    record_ids: tuple[str, ...] = (),
) -> PatchHistoryReport:
    records = list_cve_patch_history(
        db, user, cve, limit=None, host=host, distribution=distribution, record_ids=record_ids,
    )["items"]
    applied_hosts = {row["agent_id"] for row in records if row["outcome"] == "applied"}
    return PatchHistoryReport(
        cve, zone, datetime.now(timezone.utc), records, len(applied_hosts), host, distribution, bool(record_ids),
    )


def patch_report_distribution(row: dict) -> str:
    release = " ".join(filter(None, (row["os_id"], row["os_version"])))
    return release or PATCH_DISTRIBUTIONS.get(row["package_manager"], "")


def patch_report_source(row: dict) -> str:
    return "Portal" if row["source"] == "portal" else row["source"]


def patch_report_timestamp(row: dict) -> tuple[datetime, str]:
    if row.get("installed_at"):
        return row["installed_at"], "Installed"
    return row["finished_at"], "Job finished"


def patch_report_result(row: dict) -> str:
    return PATCH_RESULTS.get(row["outcome"], PATCH_RESULTS["completed"])
