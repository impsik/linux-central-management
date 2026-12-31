# Changelog

All notable changes to this project are documented in this file.

## [2.9.4] - Unreleased

- Enforce account roles and MFA across management endpoints and Console. Limit password and MFA attempts and revoke sessions on local password reset.
- Apply host visibility and approval checks to patch campaigns. Protect exported spreadsheet cells and restrict public assets.
- Limit sensitive data in logs, validation errors and browser caches. Restrict default Console connections to the portal origin.
- Use a non-superuser database owner on new PostgreSQL volumes. Test staged restore and warn about privileged legacy accounts during upgrades.
- Review [the migration guidance](docs/security-baseline.md#bundled-postgresql-roles) before switching an existing database.

## [2.9.3] - Unreleased

- Report APT, DNF and DNF5 automatic installers and warn about overlapping patch policies.
- Select update management modes across hosts, audit changes and restore original settings.
- Require fresh Apply coverage for temporary holds and expire them on loss of contact.

## [2.9.2] - Unreleased

- Show monitored CVEs across the dashboard, inventory, watchlist and installed packages.
- Distinguish source matches pending assessment from version-specific fixes and required reboots.
- Filter by remediation status and restrict CVE bulk upgrades to applicable candidates.

## [2.9.1] - 2026-12-16

- Show pending and missed reboot windows on the dashboard, per host and in Automation.
- Schedule verified CVE reboots independently, limit concurrency and check additional systemd services.
- Require explicit administrator consent for immediate restarts after critical fixes.

## [2.9.0] - 2026-12-15

- Synchronize Ubuntu and Debian feeds for enrolled releases, including offline hosts.
- Run imports in a dedicated Compose worker with a configurable CPU quota.
- Schedule syncs by time zone, run them on demand, and monitor portal CPU, memory and jobs in Operations Dashboard.
- Parse OVAL once and avoid rewriting unchanged CVE records and package links.

## [2.8.1] - 2026-12-15

- Add a minimum CVSS score for policy installs and a one-click risk profile.
- Distinguish dry-run previews from live schedules and filter findings by decision counts.

## [2.5.0] - Unreleased

- 2.5.0 adds a reproducible single-file installer build and disposable VM tests.
- 2.4.0 adds WebSocket and timer checks, private diagnostics, repair and removal.
- 2.3.0 adds DNF setup, Docker package verification and proxy access configuration.
- 2.2.0 checks release signatures and adds encrypted daily backups, application rollback and explicit database recovery.
- 2.1.0 adds an interactive menu, text fallback and elapsed time for long operations.

## [2.0.1] - Unreleased

- Select stable releases by default and add explicit version and development options.
- Add express installation, upgrade checks, terminal stage progress and diagnostics.
- Verify a local recovery point before changing an existing portal.
- Keep custom approval rules and rotate bundled database credentials consistently.
- Issue Console certificates with a dedicated signing key. Retain trust in existing agents.
- Check the service identity and readiness response before offering enrollment.

## [2.0.0] - 2026-12-13

- Add a [Compliance workspace](docs/compliance.md), scheduled scans and dashboard alerts.
- 1.9.0 adds signed evidence bundles, offline verification and audit JSONL downloads.
- 1.8.0 adds per-host change tracking, daily history and expiring exceptions.
- 1.7.0 adds six read-only Linux configuration checks and scoped results.

## [1.4.0] - Unreleased

- Display KEV and EPSS evidence and allow explicit priority rules.
- Add a dashboard summary, 30 days of daily trends, PDF export and opt-in delivery.
- Check system health around package transactions and gate optional rollout waves.
- Configure host risk profiles, weekly schedules and time-limited exceptions.
- Group matching CVE fixes, verify each member and explain CVSS decisions.
- Restore paused policies explicitly when approvals are added again.

## [1.0.2] - 2026-12-11

- Add a CVE patch policy with dry-run previews, host and CVE exclusions, and
  immediate or nightly scheduling based on severity.
- Restart affected services when safe and reboot selected hosts when required
  during maintenance windows. Verify the new boot and affected services before
  marking the maintenance work complete.
- Show live patching and reboot progress in Cronjobs and on each host. Report
  installed fixes with follow-up warnings and distinguish upcoming schedules
  from past decisions.

## [1.0.1] - 2026-12-05

- Enable daily usage reporting by default. The HTTPS collector receives only a
  random portal ID and the number of registered VMs.
- Allow administrators to turn off reporting during installation or later with
  `FLEET_TELEMETRY_ENABLED=false`.
- Persist the daily reporting schedule across portal restarts and show aggregate
  totals and per-portal counts in the collector's report.

## [1.0.0] - 2026-12-04

- Default to HTTPS host enrollment and support signed HTTPS agent updates.
- Add package and CVE history, PDF exports, and distribution-aware package actions.
- Add optional reporting of a random portal ID and the number of registered VMs.
- Cover AD sign-in and LDAP recovery with Brave regression tests.

### Added
- Installer updates registered agents from the same Master build using existing
  SSH/sudo access, with checksum-based skipping, per-host results and binary rollback.
- A firewall rule removal dialog with per-host selections for one or many hosts,
  preserving unchecked rules and showing source, direction, IPv6 and zone details.
- Hosts → System Services can sort by name in either direction or put enabled
  or disabled autostart services first, while retaining the current search.
- Firewall management can disable active UFW or firewalld on selected hosts,
  preserving saved rules and verifying the resulting state.
- Live name/description search in Hosts → Services, with matching counts and
  a clear button; the filter survives refreshes of the same host.
- Firewall management can enable installed UFW or firewalld across selected
  online hosts, prepare Master SSH/Console access, and report per-host results.
- Bounded, configurable cleanup of successful automatic metrics job history,
  preserving manual operations, failures, active runs, and audit/workflow references.
- A realistic fleet capacity harness with signed agent requests, independent
  heartbeat/inventory/job polling, and concurrent authenticated UI API probes.

### Fixed
- Firewall rule creation explicitly selects either a port or a firewall profile,
  preventing a populated Service field from silently overriding the chosen port.
- Installer resume retains the selected installation ref for pending agent updates.
- Firewall removal verifies actual changes, rejects stale selections and preserves
  source restrictions in legacy UFW deletes instead of reporting no-ops as success.
- Firewalld status checks inspect systemd before using D-Bus, so scanning a
  stopped firewall does not reactivate it through service activation.
- Inactive firewalld is recognized during firewall scans. Firewall actions
  retain command diagnostics after rescanning and recover from stalled requests.
- Agent authentication and job polling release database connections before
  network waits; UI authentication also closes its session before downstream
  requests. Blocking database work runs outside the API event loop, avoiding
  connection-pool exhaustion with concurrent agents.
- Concurrent agents can claim separate runs of the same batch without locking
  its shared parent job; overlapping polls cannot retry the same stale run twice.
- CVE reports filter relevant releases, packages, and severity before loading
  fleet inventories, and reuse repeated version comparisons within each request.
- Background metrics now select missing or oldest data before applying the
  batch limit, so hosts beyond the first 50 also receive updates.
- Setting the metrics refresh interval to zero now disables automatic collection.

## [0.1.0-beta.1] - 2026-09-14

### Added
- A shared `VERSION` source for server and agent releases, a version sync helper,
  and CI checks that reject mismatched generated versions.
- `fleet-agent --version` for checking an installed binary without starting it.
- Agent tests and `go vet` in CI.
- Guided installer preflight, resumable setup and first-host onboarding.
- One-time enrollment commands for adding hosts without existing Master SSH access.

- OIDC week-1 foundation (feature-flagged):
  - new OIDC config/env keys (`AUTH_OIDC_*`)
  - startup validation for required OIDC settings when enabled
  - login page SSO button visibility via `/auth/admin-info`
  - `/auth/oidc/login` endpoint (OIDC discovery + authorize redirect)
  - `/auth/oidc/callback` implementation (code exchange + id_token validation + userinfo + local session issuance)
  - OIDC auto-provisioning for first login
  - OIDC group->role sync on login via `AUTH_OIDC_GROUP_ROLE_MAP` (unmapped defaults to `readonly`)
  - OIDC group->scope selector sync on login via `AUTH_OIDC_GROUP_SCOPE_MAP`
  - admin OIDC mapping preview endpoint: `POST /auth/admin/oidc/map-preview`
  - Admin UI card to run OIDC mapping previews by pasting claims JSON
  - Added OIDC auth flow tests (login redirect, callback provisioning, domain deny)

- Phase 1 groundwork for scoped RBAC by host labels:
  - new `app_user_scopes` table (Alembic migration `20260217_00`)
  - scope utility service (`services/user_scopes.py`) for selector evaluation and target filtering
  - admin APIs to get/set per-user label selectors:
    - `GET /auth/admin/users/{username}/scopes`
    - `POST /auth/admin/users/{username}/scopes`
  - `/auth/me` now returns scope metadata (`scope.limited`, `scope.selectors`)

### Changed
- Server and agent now use the same `0.1.0-beta.1` release number.
- Hosts table uses compact Owner/OS columns and wraps agent metadata as needed.
- Dashboard refreshes avoid overlapping requests and pause when not visible.

- Linux-Guardian parity pass for the main UI shell:
  - left-rail, dashboard-first navigation and dark theme alignment
  - operations dashboard composition updated (Host Inventory, Active Alerts, Operational Quality, Recent Failed Runs)
  - host detail action styling and active-host row highlighting improved
  - host metadata editor moved into right-side column on host detail view
- Top global search input is now functional: typing/Enter opens Hosts view and applies the hosts table search filter.
- Added dedicated **Reports** left-nav section with quick report actions:
  - open `/reports/hosts-updates.html`
  - export `/dashboard/slo.csv`.
- Target resolution now supports user-aware filtering (`resolve_agent_ids(..., user=...)`).
- Scoped filtering is enforced for job creation (`/jobs/*`), patch campaign target selection, cron target selection, SSH key deployment requests, and terminal websocket host access.
- Read-path scope filtering now applies to host listing (`/hosts`), search endpoints (`/search/packages`, `/search/cve`), and dashboard attention/notifications host visibility.
- Admin Users UI now supports editing per-user label scope selectors inline (JSON array) and saving via the new auth scope endpoints.
- MFA verify modal now includes an explicit **Log out** action for recovery when the user cannot provide MFA code.
- CSRF middleware now allows `/auth/logout` without CSRF token to avoid MFA lock-in/logout dead-ends.
- Added admin MFA recovery path:
  - `POST /auth/mfa/admin/reset` now revokes all user sessions and clears MFA enrollment/secrets/recovery codes
  - accepts optional reset reason (stored in audit metadata)
  - blocks self-reset via admin endpoint (safer control)
  - Admin Users UI now includes **Reset MFA** action per user
- Interactive package actions no longer collect credentials in browser prompts.
- Interactive workflow now queues command and opens terminal for manual login, then runs via a dedicated **Run pending package command** button in Terminal.
- Admin user lifecycle improvements:
  - added user reactivation endpoint: `POST /auth/users/{username}/activate`
  - Admin Users UI now shows **Activate/Deactivate** based on current state
  - deactivation guardrail: cannot deactivate the last active admin

### Fixed
- CVE parsing and periodic reporting no longer block the web event loop;
  package lookup writes use parameter batches and reports avoid loading large
  unused CVE documents.
- Admin users and audit log loading no longer recurse indefinitely.
- Sudo inventory checks actual policy instead of relying on command exit status
  or group names alone.
- Service inventory distinguishes static units and socket activation, with
  enable/disable actions limited to supported units.
- Console displays Master configuration readiness separately from permissions.

- Metadata save now updates host header labels (`env` / `role`) immediately without requiring a page reload.
- UI v2 stylesheet loading order fixed to prevent layout regression where the left menu rendered on top instead of side-by-side.

## [2026-02-15]

### Added
- MFA verify UX improvements:
  - Enter key submit in MFA verification modal
  - robust modal-level Enter handling
  - input auto-focus
- Optional startup session revocation:
  - `UI_REVOKE_ALL_SESSIONS_ON_STARTUP`
- UI cache-busting for local JS/CSS assets via template-injected asset version token.
- Login page `Cache-Control: no-store`.
- Hosts sidebar consistency improvements for fallback rendering.
- Saved Views for host filters:
  - server-side persistence via `/auth/views`
  - shared/team views
  - default startup view
  - URL deep links (`?view=<name>`)
- Morning Brief card with quick drill-down actions.
- Cron prefill from current visible filter/view.
- Run-now/runbook quick actions from filter context.
- In-app Notification Center:
  - unread badge
  - mark all read
  - per-alert open actions
  - snooze 1h/8h/24h
  - unsnooze-all
  - snooze remaining summary
- Microsoft Teams webhook integration:
  - config/env wiring (`TEAMS_WEBHOOK_URL`, `TEAMS_ALERTS_ENABLED`)
  - test and morning-brief endpoints
  - UI buttons to send test/brief
- Reliability smoke tests:
  - dashboard summary
  - notifications feed
  - failed-runs feed
  - cron create/list
  - MFA transient 403 suppression smoke check
  - maintenance-window guardrail enforcement tests
- Maintenance window guardrails for risky actions:
  - configurable window (timezone + start/end)
  - guarded actions list (CSV)
  - enforcement for `dist-upgrade` and `security-campaign`
  - dashboard endpoint: `/dashboard/maintenance-window`
- Two-person approval workflow for high-risk actions:
  - optional enable via env
  - approval-required responses for guarded actions
  - pending/admin approval/rejection endpoints (`/approvals/*`)
  - execution on admin approve (dist-upgrade job or security campaign)
  - frontend toasts updated to show approval-required request IDs
  - requester self-approve/self-reject blocked (true two-person rule)
  - audit events added for request created/approved/rejected/executed/failed
  - admin queue UX improvements: pending/recent toggle, sorting, copy request id, richer row status
  - approval/rejection API responses now include execution summaries (message, target count, refs)
  - added idempotency tests for double-approve, approve-then-reject, and reject-then-approve behavior
- Notification center backend dedupe/cooldown:
  - optional server-side suppression window (configurable seconds)
  - persisted dedupe state in DB (`notification_dedupe_state`)
  - notifications endpoint now returns `suppressed` and `dedupe` metadata
  - new admin observability endpoint: `/dashboard/notifications/dedupe-state`
  - admin UI card for dedupe state (filters + reload)

### Changed
- Overview card layout now uses balanced responsive breakpoints (3/2/1) and better overflow handling.
- Attention table made responsive to avoid bleeding into adjacent cards.
- CI workflow updated:
  - pip cache for backend job
  - fail-fast backend smoke stage before full backend suite
- README refreshed with latest features, Teams setup, API additions, and CI notes.

### Fixed
- Transient 403 error flashes during MFA-gated initial load are suppressed.
- Label filter options are rebuilt when hosts cache is hydrated from reports.
- Failed runs table now loads on initial Overview render.
- Logout now sends CSRF header.
