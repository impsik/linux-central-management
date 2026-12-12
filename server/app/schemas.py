from pydantic import AwareDatetime, BaseModel, Field
from typing import Optional, Dict, List, Literal

class AgentRegister(BaseModel):
    agent_id: str
    hostname: str
    fqdn: Optional[str] = None
    ip_addresses: List[str] = Field(default_factory=list)
    os_id: Optional[str] = None
    os_version: Optional[str] = None
    kernel: Optional[str] = None
    virtual_machine: bool | None = None
    agent_version: Optional[str] = None
    agent_update_key: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')
    labels: Dict[str,str] = Field(default_factory=dict)

class PackagesInventory(BaseModel):
    agent_id: str
    collected_at_unix: int
    manager: Optional[str] = None
    packages: List[dict]

class PatchHistoryEntry(BaseModel):
    package: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9+._-]+$")
    arch: str = Field(max_length=32, pattern=r"^[A-Za-z0-9_+-]*$")
    before: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9:._+~^%-]+$")
    after: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9:._+~^%-]+$")
    installed_unix: int = Field(ge=946684800, lt=4102444800)
    source: Literal["dpkg", "apt", "apt-get", "unattended-upgrade", "unattended-upgrades", "dnf", "dnf-automatic"]
    source_package: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9+._-]+$")
    cve: str | None = Field(default=None, max_length=64, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")
    fixed_version: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9:._+~^%-]+$")


class PatchHistoryInventory(BaseModel):
    agent_id: str
    manager: Literal["dpkg", "rpm"]
    entries: List[PatchHistoryEntry] = Field(max_length=500)


PackageHistoryAction = Literal["install", "upgrade", "remove", "downgrade", "reinstall"]


class PackageHistoryEntry(BaseModel):
    package: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9+._-]+$")
    arch: str = Field(max_length=32, pattern=r"^[A-Za-z0-9_+-]*$")
    action: PackageHistoryAction
    before: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9:._+~^%-]+$")
    after: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9:._+~^%-]+$")
    occurred_unix: int = Field(ge=946684800, lt=4102444800)
    source: Literal["dpkg", "apt", "apt-get", "unattended-upgrade", "unattended-upgrades", "dnf", "dnf-automatic"]
    transaction_id: str | None = Field(default=None, max_length=20, pattern=r"^[1-9][0-9]*$")
    transaction_ref: str | None = Field(default=None, pattern=r"^[0-9]{1,10}:[0-9]{1,10}$")
    initiator: str | None = Field(default=None, max_length=255, pattern=r"^[^\x00-\x1f\x7f]+$")
    dependency: bool = False


class PackageHistoryInventory(BaseModel):
    agent_id: str
    manager: Literal["dpkg", "rpm"]
    entries: List[PackageHistoryEntry] = Field(max_length=500)


class PackageUpdateItem(BaseModel):
    name: str
    installed_version: Optional[str] = None
    candidate_version: Optional[str] = None
    is_security: Optional[bool] = None

class RebootCheck(BaseModel):
    checked_at: AwareDatetime
    reboot_required: bool | None


class CVEAutoPatchResult(BaseModel):
    preflight_ok: bool | None = None
    health_ok: bool | None = None
    verified_cves: list[str] = Field(default_factory=list, max_length=31)
    outcome: Literal["applied", "awaiting_fix", "no_change", "unconfirmed", "failed"]
    summary: str = ""
    manager: Literal["dpkg", "rpm", ""]
    packages: list[str] = Field(default_factory=list)
    waiting: list[str] = Field(default_factory=list)
    restarted_services: list[str] = Field(default_factory=list)
    manual_services: list[str] = Field(default_factory=list)
    installed_at: AwareDatetime | None = None
    reboot_check: RebootCheck | None = None
    reboot_boot_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")


class CVEMaintenanceRebootResult(BaseModel):
    boot_id: str = Field(pattern=r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$")
    unavailable_services: list[str] = Field(default_factory=list, max_length=100)
    reboot_check: RebootCheck



class PackageUpdatesInventory(BaseModel):
    agent_id: str
    checked_at_unix: int
    reboot_required: Optional[bool] = None
    reboot_check: RebootCheck | None = None
    updates: List[PackageUpdateItem] = Field(default_factory=list)

class JobCreatePkgUpgrade(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str,str]] = None
    dry_run: bool = False
    cve: Optional[str] = None
    # Either provide a global package list (applies to all targets), or a per-agent mapping.
    packages: Optional[List[str]] = None
    packages_by_agent: Optional[Dict[str, List[str]]] = None

class JobCreatePkgQuery(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str,str]] = None
    packages: List[str]


class JobCreateInventoryNow(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str,str]] = None


class JobCreateDistUpgrade(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str,str]] = None
    dry_run: bool = False


class DiskCleanupRequest(BaseModel):
    dry_run: bool = True
    actions: List[str] = Field(default_factory=list)


class JobPreflightRequest(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str, str]] = None

class JobEvent(BaseModel):
    agent_id: str
    job_id: str
    job_nonce: Optional[str] = None
    status: str
    exit_code: Optional[int] = None
    stdout: Optional[str] = None
    stderr: Optional[str] = None
    error: Optional[str] = None
    patch_maintenance: CVEAutoPatchResult | None = None

class JobCreateCVECheck(BaseModel):
    agent_ids: Optional[List[str]] = None
    labels: Optional[Dict[str, str]] = None
    cve: str


class FirewallRuleRequest(BaseModel):
    action: str
    port: Optional[int] = None
    protocol: Optional[str] = "tcp"
    source: Optional[str] = None
    service: Optional[str] = None


class HostMetadataUpdate(BaseModel):
    hostname: Optional[str] = None
    role: Optional[str] = None
    team: Optional[str] = None
    owner: Optional[str] = None
    env: Optional[Dict[str, str]] = None
