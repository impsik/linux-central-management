import uuid
from sqlalchemy import BigInteger, Column, String, DateTime, Integer, ForeignKey, JSON, Text, UniqueConstraint, Boolean, Index, Uuid, false
from sqlalchemy.sql import func
from .db import Base

class Host(Base):
    __tablename__ = "hosts"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id = Column(String, unique=True, nullable=False)
    hostname = Column(String, nullable=False)
    fqdn = Column(String)
    ip_address = Column(String)  # IP address of the agent (captured from registration requests)
    os_id = Column(String)
    os_version = Column(String)
    kernel = Column(String)
    virtual_machine = Column(Boolean)
    agent_version = Column(String)
    agent_update_key = Column(String(64))
    agent_token_hash = Column(String, nullable=True, index=True)
    labels = Column(JSON, nullable=False, default=dict)
    last_seen = Column(DateTime(timezone=True))
    reboot_required = Column(Boolean, nullable=False, default=False)
    reboot_required_since = Column(DateTime(timezone=True))
    reboot_checked_at = Column(DateTime(timezone=True))
    reboot_status_known = Column(Boolean, nullable=False, default=False)
    repository_check = Column(JSON)
    update_mode = Column(String(16))
    update_evidence = Column(JSON)
    package_updates_checked_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

class PortalTelemetry(Base):
    __tablename__ = "portal_telemetry"
    id = Column(Integer, primary_key=True)
    portal_id = Column(Uuid(as_uuid=True), nullable=False, default=uuid.uuid4)
    next_report_at = Column(BigInteger, nullable=False, server_default="0")


class HostPackage(Base):
    __tablename__ = "host_packages"
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    name = Column(String, primary_key=True)
    arch = Column(String, primary_key=True)
    version = Column(String, nullable=False)
    manager = Column(String, nullable=False)
    source_name = Column(String(255))
    source_version = Column(String(255))
    collected_at = Column(DateTime(timezone=True), nullable=False)

class HostPackageEvent(Base):
    __tablename__ = "host_package_events"

    id = Column(String(64), primary_key=True)
    agent_id = Column(String, nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False)
    manager = Column(String, nullable=False)
    source = Column(String, nullable=False)
    transaction_id = Column(String)
    transaction_key = Column(String)
    initiator = Column(String)
    is_dependency = Column(Boolean, nullable=False, default=False, server_default=false())
    action = Column(String, nullable=False)
    package = Column(String, nullable=False)
    arch = Column(String, nullable=False)
    before_version = Column(String)
    after_version = Column(String)
    host_snapshot = Column(JSON, nullable=False)

    __table_args__ = (
        Index("ix_host_package_events_time", "occurred_at", "id"),
        Index("ix_host_package_events_package_time", "package", "occurred_at"),
        Index("ix_host_package_events_agent_time", "agent_id", "occurred_at"),
        Index("ix_host_package_events_transaction", "agent_id", "transaction_key", "is_dependency"),
    )


class CVEPackageHistory(Base):
    __tablename__ = "cve_package_history"

    id = Column(String(64), primary_key=True)
    agent_id = Column(String, nullable=False)
    cve = Column(String, nullable=False)
    installed_at = Column(DateTime(timezone=True), nullable=False)
    source = Column(String, nullable=False)
    manager = Column(String, nullable=False)
    package = Column(String, nullable=False)
    before_version = Column(String, nullable=False)
    after_version = Column(String, nullable=False)
    fixed_version = Column(String, nullable=False)
    host_snapshot = Column(JSON, nullable=False)

    __table_args__ = (
        Index("ix_cve_package_history_cve_installed", "cve", "installed_at"),
        Index("ix_cve_package_history_agent", "agent_id"),
        Index("ix_cve_package_history_installed", "installed_at"),
    )


class HostPackageUpdate(Base):
    __tablename__ = "host_package_updates"
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    name = Column(String, primary_key=True)
    installed_version = Column(String)
    candidate_version = Column(String)
    is_security = Column(Boolean, nullable=False, default=False)
    update_available = Column(Boolean, nullable=False, default=False)
    checked_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        Index("ix_host_package_updates_host_id", "host_id"),
        Index("ix_host_package_updates_name", "name"),
    )


class HostCVEStatus(Base):
    __tablename__ = "host_cve_status"
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    cve = Column(String, primary_key=True)

    affected = Column(Boolean, nullable=False, default=False, index=True)
    summary = Column(String)

    checked_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    # raw output (best-effort, may be truncated by agent)
    raw = Column(Text)

    __table_args__ = (
        Index("ix_host_cve_status_host_id", "host_id"),
        Index("ix_host_cve_status_cve", "cve"),
        Index("ix_host_cve_status_cve_affected", "cve", "affected"),
    )

class CVEPatchPolicy(Base):
    reboot_plan = Column(JSON, nullable=True)
    options = Column(JSON, nullable=False, default=dict)
    __tablename__ = "cve_patch_policy"

    id = Column(Integer, primary_key=True)
    owner_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    mode = Column(String(16), nullable=False, default="dry-run")
    revision = Column(Integer, nullable=False, default=1)
    timezone = Column(String(64), nullable=False, default="Europe/Tallinn")
    night_time = Column(String(5), nullable=False, default="02:00")
    immediate_score = Column(Integer, nullable=False, default=9)
    apply_agent_ids = Column(JSON, nullable=False, default=list)
    excluded_agent_ids = Column(JSON, nullable=False, default=list)
    excluded_cves = Column(JSON, nullable=False, default=list)
    next_scan_at = Column(DateTime(timezone=True))
    report = Column(JSON, nullable=False, default=dict)


class HostUser(Base):
    __tablename__ = "host_users"
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    username = Column(String, primary_key=True)
    uid = Column(Integer)
    gid = Column(Integer)
    home = Column(String)
    shell = Column(String)
    has_sudo = Column(Boolean, nullable=False, default=False)
    is_locked = Column(Boolean, nullable=False, default=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_host_users_host_id", "host_id"),
        Index("ix_host_users_username", "username"),
    )

class Job(Base):
    __tablename__ = "jobs"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_key = Column(String, unique=True, nullable=False, index=True)
    created_by = Column(String, index=True)
    job_type = Column(String, nullable=False, index=True)
    payload = Column(JSON, nullable=False)
    selector = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

class JobRun(Base):
    __tablename__ = "job_runs"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_id = Column(Uuid(as_uuid=True), ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id = Column(String, nullable=False, index=True)
    recovery_state = Column(String(32))
    recovery_at = Column(DateTime(timezone=True))
    job_nonce = Column(String, nullable=True, index=True)
    status = Column(String, nullable=False, index=True)
    retry_count = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    exit_code = Column(Integer)
    stdout = Column(Text)
    stderr = Column(Text)
    error = Column(Text)
    result = Column(JSON, nullable=True)
    __table_args__ = (
        UniqueConstraint("job_id","agent_id", name="uq_job_agent"),
        Index("ix_job_runs_status_finished_id", "status", "finished_at", "id"),
    )

class HostLoadMetric(Base):
    __tablename__ = "host_load_metrics"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id = Column(String, nullable=False, index=True)
    load_1min = Column(String, nullable=False)  # Store as string to preserve precision
    load_5min = Column(String, nullable=False)
    load_15min = Column(String, nullable=False)
    recorded_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class HostMetricsSnapshot(Base):
    __tablename__ = "host_metrics_snapshots"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    agent_id = Column(String, nullable=False, index=True)

    disk_percent_used = Column(String)  # keep as string for precision/backwards compat
    mem_percent_used = Column(String)
    load_1min = Column(String)
    vcpus = Column(Integer)

    recorded_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        Index("ix_host_metrics_snapshots_agent_recorded", "agent_id", "recorded_at"),
    )


class AppUser(Base):
    __tablename__ = "app_users"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    auth_provider = Column(String, nullable=False, default="local", index=True)  # local|ad|oidc
    oidc_issuer = Column(String, nullable=True, index=True)
    oidc_subject = Column(String, nullable=True, index=True)
    role = Column(String, nullable=False, default="operator", index=True)  # admin|operator|readonly
    is_active = Column(Boolean, nullable=False, default=True)

    console_ssh_keys = Column(JSON, nullable=False, default=dict, server_default="{}")

    # MFA (TOTP)
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    totp_secret_enc = Column(Text)  # Fernet-encrypted base32 secret
    totp_secret_pending_enc = Column(Text)  # pending enrollment secret
    mfa_enrolled_at = Column(DateTime(timezone=True))
    mfa_pending_at = Column(DateTime(timezone=True))
    # JSON list of hashed recovery codes (sha256)
    recovery_codes = Column(JSON, nullable=False, default=list)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_app_users_oidc_identity"),
    )

class AppUserScope(Base):
    __tablename__ = "app_user_scopes"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)

    # MVP: label selector scope, e.g. {"env": ["prod", "stage"], "team": ["core"]}
    scope_type = Column(String, nullable=False, default="label_selector", index=True)
    selector = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_app_user_scopes_user_scope_type", "user_id", "scope_type"),
    )


class AppSession(Base):
    __tablename__ = "app_sessions"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_sha256 = Column(String, unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)

    # MFA gating: set once the user completes MFA for this session.
    mfa_verified_at = Column(DateTime(timezone=True))


class AppSavedView(Base):
    __tablename__ = "app_saved_views"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)

    # Scope kept explicit for future extension (host filters, reports, dashboards, etc.)
    scope = Column(String, nullable=False, index=True, default="hosts")
    name = Column(String, nullable=False)
    payload = Column(JSON, nullable=False, default=dict)

    # Shared views are visible to all users (admin-managed by default).
    is_shared = Column(Boolean, nullable=False, default=False, index=True)
    # Per-user startup default: auto-apply this view on page load.
    is_default_startup = Column(Boolean, nullable=False, default=False, index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("user_id", "scope", "name", name="uq_app_saved_views_user_scope_name"),
        Index("ix_app_saved_views_user_scope", "user_id", "scope"),
    )


class AppAuthSettings(Base):
    __tablename__ = "app_auth_settings"

    id = Column(Integer, primary_key=True, default=1)
    ad_enabled = Column(Boolean, nullable=False, default=False)
    ad_server_uri = Column(String)
    ad_domain = Column(String)
    ad_base_dn = Column(String)
    ad_bind_dn = Column(String)
    ad_bind_password_enc = Column(Text)
    ad_user_filter = Column(String, nullable=False, default="(sAMAccountName={username})")
    ad_use_ssl = Column(Boolean, nullable=False, default=True)
    ad_role = Column(String, nullable=False, default="operator")
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AnsibleRun(Base):
    __tablename__ = "ansible_runs"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_key = Column(String, unique=True, nullable=False, index=True)

    playbook = Column(String, nullable=False, index=True)
    created_by = Column(String, nullable=True, index=True)

    # request metadata
    targets = Column(JSON, nullable=False, default=list)  # agent ids / host strings
    extra_vars = Column(JSON, nullable=False, default=dict)  # REDACTED vars only

    status = Column(String, nullable=False, index=True)  # running|success|failed
    rc = Column(Integer)

    stdout = Column(Text)
    stderr = Column(Text)

    log_name = Column(String)
    log_path = Column(String)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    finished_at = Column(DateTime(timezone=True))


class PatchCampaign(Base):
    __tablename__ = "patch_campaigns"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    campaign_key = Column(String, unique=True, nullable=False, index=True)

    created_by = Column(String, nullable=True, index=True)
    kind = Column(String, nullable=False, index=True)  # e.g. "security-updates" (currently best-effort)

    selector = Column(JSON, nullable=False, default=dict)  # {agent_ids?:[], labels?:{}}
    rings = Column(JSON, nullable=False, default=list)  # [{name, agent_ids:[...]}]

    window_start = Column(DateTime(timezone=True), nullable=False, index=True)
    window_end = Column(DateTime(timezone=True), nullable=False, index=True)

    concurrency = Column(Integer, nullable=False, default=5)
    reboot_if_needed = Column(Boolean, nullable=False, default=False)
    include_kernel = Column(Boolean, nullable=False, default=False)

    # Rollout controls/state (wave progression, pause/resume, auto-pause threshold)
    rollout_meta = Column(JSON, nullable=False, default=dict)

    status = Column(String, nullable=False, default="scheduled", index=True)  # scheduled|running|success|failed|canceled

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))


class PatchCampaignHost(Base):
    __tablename__ = "patch_campaign_hosts"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    campaign_id = Column(Uuid(as_uuid=True), ForeignKey("patch_campaigns.id", ondelete="CASCADE"), nullable=False, index=True)

    agent_id = Column(String, nullable=False, index=True)
    ring = Column(Integer, nullable=False, default=0, index=True)

    status = Column(String, nullable=False, default="queued", index=True)  # queued|running|success|failed|skipped

    job_key_upgrade = Column(String, index=True)
    job_key_reboot_check = Column(String, index=True)
    job_key_reboot = Column(String, index=True)

    reboot_required = Column(Boolean)

    error = Column(Text)

    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("campaign_id", "agent_id", name="uq_campaign_agent"),
        Index("ix_patch_campaign_hosts_campaign_ring", "campaign_id", "ring"),
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor = Column(String, nullable=True, index=True)
    action = Column(String, nullable=False, index=True)
    entity_type = Column(String, nullable=False, index=True)
    entity_key = Column(String, nullable=True, index=True)
    detail = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

class CronJob(Base):
    __tablename__ = "cron_jobs"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)

    name = Column(String, nullable=False, default="")

    # when to run (UTC). Treat as one-shot for now.
    run_at = Column(DateTime(timezone=True), nullable=False, index=True)

    # what to do
    action = Column(String, nullable=False, index=True)  # dist-upgrade|inventory-now|security-campaign|cve-auto-patch
    payload = Column(JSON, nullable=False, default=dict)

    # who to target
    selector = Column(JSON, nullable=False, default=dict)  # {agent_ids:[...]} (labels can be added later)

    status = Column(String, nullable=False, default="scheduled", index=True)  # scheduled|running|done|canceled|failed

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    last_error = Column(Text)


class CronJobRun(Base):
    __tablename__ = "cron_job_runs"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cron_job_id = Column(Uuid(as_uuid=True), ForeignKey("cron_jobs.id", ondelete="CASCADE"), nullable=False, index=True)

    job_key = Column(String, nullable=True, index=True)  # references jobs.job_key
    status = Column(String, nullable=False, default="queued", index=True)  # queued|running|success|failed

    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    error = Column(Text)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

class UserSSHKey(Base):
    __tablename__ = "user_ssh_keys"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)

    name = Column(String, nullable=False, default="")
    public_key = Column(Text, nullable=False)
    fingerprint = Column(String, nullable=False, index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    revoked_at = Column(DateTime(timezone=True))

    __table_args__ = (Index("ix_user_ssh_keys_user_created", "user_id", "created_at"),)


class HighRiskActionRequest(Base):
    __tablename__ = "high_risk_action_requests"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)

    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)
    action = Column(String, nullable=False, index=True)  # dist-upgrade|security-campaign
    payload = Column(JSON, nullable=False, default=dict)

    status = Column(String, nullable=False, default="pending", index=True)  # pending|approved|rejected|executed|failed
    approved_by = Column(String, nullable=True, index=True)
    approved_at = Column(DateTime(timezone=True))

    error = Column(Text)
    execution_ref = Column(String, index=True)  # job_key or campaign_key

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    finished_at = Column(DateTime(timezone=True))


class SSHKeyDeploymentRequest(Base):
    __tablename__ = "ssh_key_deployment_requests"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)

    user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="CASCADE"), nullable=False, index=True)
    key_id = Column(Uuid(as_uuid=True), ForeignKey("user_ssh_keys.id", ondelete="CASCADE"), nullable=False, index=True)

    agent_ids = Column(JSON, nullable=False, default=list)
    sudo_profile = Column(String, nullable=False, default="B")  # B (sudo) | N (no sudo)
    status = Column(String, nullable=False, default="pending", index=True)  # pending|approved|rejected|done|failed

    approved_by = Column(String, nullable=True, index=True)
    approved_at = Column(DateTime(timezone=True))

    error = Column(Text)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    finished_at = Column(DateTime(timezone=True))

    __table_args__ = (Index("ix_ssh_key_deploy_req_status", "status"),)


class NotificationDedupeState(Base):
    __tablename__ = "notification_dedupe_state"

    dedupe_key = Column(String, primary_key=True)
    kind = Column(String, nullable=False, index=True)
    severity = Column(String, nullable=False, index=True)
    last_emitted_at = Column(DateTime(timezone=True), nullable=False, index=True)
    last_title = Column(String)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    action = Column(String, nullable=False, index=True)

    actor_user_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_username = Column(String, nullable=True, index=True)
    actor_role = Column(String, nullable=True, index=True)

    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)

    target_type = Column(String, nullable=True, index=True)
    target_id = Column(String, nullable=True, index=True)
    target_name = Column(String, nullable=True)

    meta = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        Index("ix_audit_events_actor_created", "actor_user_id", "created_at"),
        Index("ix_audit_events_action_created", "action", "created_at"),
    )


class OIDCAuthEvent(Base):
    __tablename__ = "oidc_auth_events"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)

    provider = Column(String, nullable=True, index=True)
    stage = Column(String, nullable=False, index=True)  # callback_start|token_exchange|id_token_validate|userinfo|domain_check|login_success
    status = Column(String, nullable=False, index=True)  # success|error
    error_code = Column(String, nullable=True, index=True)
    error_message = Column(Text, nullable=True)
    correlation_id = Column(String, nullable=False, index=True)

    username = Column(String, nullable=True, index=True)
    email = Column(String, nullable=True, index=True)
    subject = Column(String, nullable=True, index=True)

    meta = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (
        Index("ix_oidc_auth_events_stage_created", "stage", "created_at"),
        Index("ix_oidc_auth_events_status_created", "status", "created_at"),
    )

class PortalWorker(Base):
    __tablename__ = "portal_worker"

    id = Column(Integer, primary_key=True)
    schedule = Column(JSON, nullable=False, default=dict)
    next_at = Column(DateTime(timezone=True))
    requested = Column(Boolean, nullable=False, default=False)
    heartbeat = Column(DateTime(timezone=True))
    activity = Column(JSON, nullable=False, default=dict)
    last_result = Column(JSON, nullable=False, default=dict)


class CVEFeedState(Base):
    """Fingerprint of the last successfully imported feed for each release."""
    __tablename__ = "cve_feed_state"

    release = Column(String, primary_key=True)
    digest = Column(String(64), nullable=False)
    package_count = Column(Integer, nullable=False)


class CVEDefinition(Base):
    __tablename__ = "cve_definitions"

    # "CVE-2024-1234"
    cve_id = Column(String, primary_key=True)

    # Store per-release status:
    # {
    #   "jammy": { "status": "released", "package": "openssl", "details": "..." },
    #   "noble": { "status": "needs-triage", "package": "openssl" }
    # }
    definition_data = Column(JSON, nullable=False, default=dict)
    severity = Column(String)

    last_updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

class CVEPackage(Base):
    __tablename__ = "cve_packages"

    # Use character affinity for SQLite so scientific-looking UUIDs stay text.
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id = Column(String, ForeignKey("cve_definitions.cve_id", ondelete="CASCADE"), nullable=False, index=True)
    
    package_name = Column(String, nullable=False, index=True)
    release = Column(String, nullable=False, index=True)  # e.g. "jammy"
    
    # Version that fixes the issue (or "0" if always vulnerable/no fix?)
    fixed_version = Column(String, nullable=False)
    
    # Status (released, needs-triage, etc.)
    status = Column(String, nullable=False, default="unknown")
    severity = Column(String)

    __table_args__ = (
        Index("ix_cve_packages_lookup", "release", "package_name"),
    )


class BackupVerificationRun(Base):
    __tablename__ = "backup_verification_runs"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)

    status = Column(String, nullable=False, index=True)  # verified|failed
    backup_path = Column(String, nullable=False)

    checksum_algorithm = Column(String, nullable=False, default="sha256")
    checksum_actual = Column(String, nullable=False)
    checksum_expected = Column(String)

    integrity_ok = Column(Boolean, nullable=False, default=False)
    restore_ok = Column(Boolean, nullable=False, default=False)
    compatibility_ok = Column(Boolean, nullable=False, default=False)

    schema_version = Column(Integer)
    expected_schema_version = Column(Integer)

    artifact_path = Column(String, nullable=False)
    detail = Column(JSON, nullable=False, default=dict)

    created_by = Column(String, index=True)
    started_at = Column(DateTime(timezone=True), nullable=False, index=True)
    finished_at = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class BackupVerificationPolicy(Base):
    __tablename__ = "backup_verification_policy"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    enabled = Column(Boolean, nullable=False, default=True)

    backup_path = Column(String, nullable=False)
    expected_sha256 = Column(String)
    expected_schema_version = Column(Integer)

    schedule_kind = Column(String, nullable=False, default="daily")  # daily|weekly
    timezone = Column(String, nullable=False, default="UTC")
    time_hhmm = Column(String, nullable=False, default="03:00")
    weekday = Column(Integer)

    stale_after_hours = Column(Integer, nullable=False, default=36)
    alert_on_failure = Column(Boolean, nullable=False, default=True)
    alert_on_stale = Column(Boolean, nullable=False, default=True)

    next_run_at = Column(DateTime(timezone=True), index=True)
    last_run_at = Column(DateTime(timezone=True), index=True)
    last_status = Column(String)
    last_error = Column(String)
    last_alert_at = Column(DateTime(timezone=True), index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class HostEnrollment(Base):
    __tablename__ = 'host_enrollments'
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash = Column(String(64), unique=True, nullable=False)
    agent_id = Column(String, unique=True, nullable=False)
    created_by = Column(String, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True))


class PolicyAdvisory(Base):
    __tablename__ = "policy_advisories"
    cve = Column(String(64), primary_key=True)
    data = Column(JSON, nullable=False)
    checked_at = Column(DateTime(timezone=True), nullable=False)


class VerifiedRelatedFix(Base):
    __tablename__ = "verified_related_fixes"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id = Column(Uuid(as_uuid=True), ForeignKey("job_runs.id", ondelete="CASCADE"), nullable=False)
    cve = Column(String(64), nullable=False)
    __table_args__ = (UniqueConstraint("run_id", "cve"),)


class PolicySummary(Base):
    __tablename__ = "policy_summaries"
    day = Column(String(10), primary_key=True)
    data = Column(JSON, nullable=False)
    delivery = Column(JSON, nullable=False, default=dict)


class BaselineSample(Base):
    __tablename__ = "baseline_samples"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    run_id = Column(Uuid(as_uuid=True), nullable=False, unique=True)
    observed_at = Column(DateTime(timezone=True), nullable=False)
    checks = Column(JSON, nullable=False)
    __table_args__ = (Index("ix_baseline_host_time", "host_id", "observed_at"),)


class BaselineException(Base):
    __tablename__ = "baseline_exceptions"
    host_id = Column(Uuid(as_uuid=True), ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True)
    control = Column(String(40), primary_key=True)
    reason = Column(String(240), nullable=False)
    actor = Column(String, nullable=False)
    until = Column(DateTime(timezone=True), nullable=False)


class BaselineSchedule(Base):
    __tablename__ = "baseline_schedule"
    id = Column(Integer, primary_key=True)
    hours = Column(Integer, nullable=False, default=0)
    next_at = Column(DateTime(timezone=True))
    last_at = Column(DateTime(timezone=True))
    targets = Column(Integer)


class CVEWatch(Base):
    __tablename__ = "cve_watches"
    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve = Column(String(40), nullable=False, unique=True)
    owner_id = Column(Uuid(as_uuid=True), ForeignKey("app_users.id", ondelete="SET NULL"))
    enabled = Column(Boolean, nullable=False, default=True)
    config = Column(JSON, nullable=False)
    states = Column(JSON, nullable=False, default=dict)
    next_at = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
