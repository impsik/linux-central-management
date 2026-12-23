# Linux Central Management — Self-Hosted Linux Server and Patch Management

Linux Central Management is a self-hosted Linux server and patch management
platform for system administrators managing multiple machines. Monitor your
Linux fleet, review available security updates and CVE reports, manage services
and SSH access, and run Ansible automation from one web dashboard.

Keep the web application, PostgreSQL database and management data on your own
infrastructure. A Go `fleet-agent` service runs on each managed host.
The web interface currently displays the name **Linux Guardian**; it is the UI
of this project.

**Development version 2.9.3.** Start with a pilot fleet and validate the operations you
need on your distributions before broader deployment. See the
[changelog](CHANGELOG.md) and [distribution support](#linux-distribution-support).

[Get started](#quick-start) · [Explore features](#linux-fleet-management-features) ·
[Latest release](https://github.com/impsik/linux-central-management/releases/latest) ·
[Installation guide](docs/installation.md) ·
[Report an issue](https://github.com/impsik/linux-central-management/issues)

**New in 2.0** · [Security compliance](docs/compliance.md) adds six read-only
Linux checks, scheduled scans, change history, expiring exceptions and
independently verifiable signed audit reports.

## Why use Linux Central Management?

- **Know which servers need attention.** Review maintenance priorities, then
  use filters and saved views to select hosts for a job.
- **Enroll and update agents over HTTPS.** Use a one-time join command or
  cloud-init for new VMs. Deploy signed agent updates from the portal.
- **Coordinate automatic installers.** [Update management](docs/update-management.md)
  detects native APT and DNF installers and flags conflicts with Guardian policies.
- **Plan Linux patching centrally.** Review security and regular updates, then
  schedule fixes for a specific CVE or organize a maintenance campaign.
- **Watch unpublished fixes.** Use the [CVE Watchlist](docs/cve-watchlist.md) to
  check selected hosts and install a fix when it reaches their repositories.
- **Handle routine administration in one place.** Manage systemd services,
  users, SSH keys and firewall rules without switching between host sessions.
- **Track what changed.** Run Ansible playbooks and review job logs, package
  transactions and installed CVE fixes across hosts.

## Quick start

Use a Linux admin node with systemd, root or sudo access, and a hostname that
both your browser and managed hosts can resolve. The application uses Docker
Compose and PostgreSQL. The installer prepares APT and
[supported DNF hosts](docs/installation.md#red-hat--rocky-linux--almalinux).
Review [requirements and sizing](docs/installation.md#requirements) first.

### 1. Install the admin node

Review [the installer](install.sh), then run it on the machine that will host
the web application.

Daily usage reporting sends a random portal ID and registered VM count over
HTTPS by default. To opt out, prefix the installation command with
`FLEET_TELEMETRY_ENABLED=false`. See [usage statistics](docs/telemetry.md) for
the data sent and how to opt out after installation.

```bash
git clone https://github.com/impsik/linux-central-management.git
cd linux-central-management
sh install.sh --check --express
sh install.sh --express
```

To run this development version before release, add `--local-checkout` to
both commands. In a terminal, `./install.sh` also offers a menu. The installer
enables [daily encrypted backups](docs/installation.md#check-the-release-and-recovery-point)
for bundled PostgreSQL. Keep the recovery key in a separate secure location.

Express setup offers the detected IPv4 address, sets up HTTPS with nginx,
and leaves browser Console access off. Use `--advanced` to choose another
reverse proxy or enable Console. For an existing installation, run
`./install.sh --upgrade`.

By default, the installer selects the latest stable GitHub release. Use
`--local-checkout` with both commands to install the checkout exactly as
reviewed. See [version selection and verified upgrade backups](docs/installation.md#check-the-release-and-recovery-point)
for `--version`, `--check-updates`, `--backup` and `--doctor`.

On systems without Git, download the script and review it before running it.
The installer can install Git on supported APT-based admin nodes.

```bash
curl --proto '=https' -fL -o install.sh https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh
sh install.sh --check --express
sh install.sh --express
```

The installer checks prerequisites, asks for the hostname and setup choices,
configures TLS, applies database migrations and starts the application. Add
managed hosts from the web UI after signing in.
For a preflight-only run, use the
[installation checks](docs/installation.md#run-the-installer).

### 2. Sign in

Open `https://<your-configured-hostname>/` and use the administrator credentials
from installation. Complete the required privileged-account MFA enrollment.
The default TLS setup uses an internal CA: follow the
[browser trust instructions](docs/installation.md#open-the-application).

### 3. Connect a Linux host

In **Connect a Linux host**, select **Create join command**, then run the
one-time command on the managed host with sudo access. Watch the host register
and select **View packages and updates** when inventory arrives.

The command expires after 15 minutes and supports systemd hosts on amd64/x86_64
and arm64/aarch64. SSH-based installation is also available. See
[host onboarding](docs/installation.md#connect-your-first-host) for requirements
and troubleshooting.

## Linux fleet management features

| Workflow | What you can do |
|---|---|
| **Host inventory and health** | Browse system metrics and available updates. Use the dashboard's maintenance backlog, host filters and saved views to select targets. |
| **Recovery and health checks** | Track repository failures, verify encrypted PostgreSQL backups and use opt-in snapshots with application checks and rollback. See the [recovery guide](docs/recovery.md). |
| **Linux patch management** | Review security and regular updates, manage packages in the background or through Console, and preview unused dependency removal. |
| **CVE detection and patching** | Find affected hosts and available fixes. Plan targeted fixes with a fleet policy, verify affected services and report pending reboots. |
| **Package and CVE history** | Search installed fixes and package transactions across hosts and distributions, including changes made outside the portal. Review dependencies and initiators when recorded, and export HTML or PDF reports. |
| **Services and access** | Start, stop and enable systemd services; manage user accounts, SSH keys and sudo access. |
| **Firewall management** | Edit rules and switch supported firewalls on or off. Confirm access within 60 seconds or the host restores the previous configuration. |
| **Ansible and scheduled jobs** | Run playbooks on selected hosts and schedule maintenance jobs with timezone and maintenance-window controls. |
| **Job logs and audit history** | Inspect job progress, retry or cancel supported jobs, download logs and review audit history and backup-verification results. |
| **Authentication and approvals** | Use local accounts, AD/LDAP or OIDC, with role-based access, host visibility scopes, privileged-user MFA and configured two-person approvals. |
| **Browser terminal** | Open terminal sessions through the admin node using TLS/WSS; terminal access is optional and disabled by default. |

### Automated CVE patch policy

See the [automation guide](docs/automation.md) for risk profiles, scoped exceptions,
staged rollout, package grouping, host health checks, daily reports and optional
Red Hat, NVD, KEV and EPSS data. Public lookups and external report delivery are
opt-in. Review the data shared with providers before enabling them.

Open **Automation → CVE patch policy** as a portal administrator. The policy
starts in **Dry run** and plans fixes for all supported hosts, with host and CVE
exceptions. The report lists each decision, its evidence, the planned time,
hosts awaiting scan data, and the status of required reboots. Download the
latest report as JSON.

The defaults are CVSS 9.0–10.0 or a vendor-only **Critical** rating as soon as
a fix is confirmed. Other rated CVEs are scheduled by CVE ID for 02:00
Europe/Tallinn. Unrated findings go to review. Where enabled for CVE patching,
maintenance windows still apply. The planner checks every five minutes by
default. Agent repository refreshes are requested every 30 minutes. Ubuntu
and Debian also depend on the portal's distribution advisory sync.

To enable installation, select **Apply to selected hosts**, explicitly approve
hosts and save. Each agent rechecks the fix with its native package manager,
verifies the installed fix and checks affected services after safe restarts.
When a whole-host reboot is required, the portal waits for the selected host's
pending patch work to finish. It reboots the host within the configured
maintenance window, or within the two-hour window beginning at the policy's
nightly start when no other window is configured. An administrator's one-off
CVE schedule or distribution upgrade uses a two-hour window from its scheduled
time. A scheduled security campaign uses its one-hour window. The agent confirms
a new boot and checks the affected services before reporting completion.
Automatic reboot verification requires an updated agent. Use **Dry run** or
**Disabled** to cancel pending work created by the automatic policy.

**Automation → Scheduled reboots** distinguishes a host that needs a restart
from a host with a scheduled job. Use the buttons on a host or select several
hosts to act on them together.

- **Reboot now** requires a separate confirmation and requests a restart as
  soon as checks pass. The request expires after 15 minutes.
- **Schedule reboot** offers the next eligible maintenance window or a specific
  date and time in your browser's time zone. A specific time opens a 15-minute
  start window. Cancel a one-time request before dispatch to leave the host
  unscheduled. An existing automatic job has its own **Restore schedule** action.
- **Automatic reboot policy** controls follow-up jobs after managed updates.
  Saving it leaves unscheduled hosts unscheduled. Pausing automation leaves
  explicitly requested one-time reboots in place.

For a new one-time request the portal asks the agent for the reboot requirement
and boot ID. If the machine has already restarted, the agent checks the new
boot without restarting it again. Global maintenance limits still apply.

Expand **Automatic reboot policy** to choose weekdays,
local hours, a time zone, approved hosts, concurrency and additional systemd
services. Team selection captures the current members. Only selected hosts
restart in custom mode. Existing installations follow their patch windows
until an administrator changes this setting. Global limits and the original
expiry of a standalone job still apply. Security campaigns keep their own window.

Immediate reboots after critical fixes are off by default. Enabling them requires
a separate confirmation naming the affected hosts. New successful CVE installs
with CVSS 9.0–10.0, or a Critical vendor rating without a score, may then interrupt
sessions outside the custom window when a restart is necessary. The dispatcher
waits for package jobs to finish. If it cannot start within 15 minutes, it uses
the next eligible window. A watch set to immediate installation does not itself
grant immediate reboot permission. A watch runs independently of fleet Dry run.

Clearing the last approval in Apply mode and saving pauses the policy.
To resume, tick **Allow patching** and choose **Save and resume patching**.
If a paused policy already has approved hosts, review the selection and use
**Resume patching**. The next scan rebuilds the schedule from current findings.
Approvals in **Dry run** never enable installation.

After a fresh scan, the portal removes a host from a future policy job only
when the CVE is absent, package history records the fix and recent inventory
confirms the fixed or newer version. Other targets stay scheduled. When all
targets are verified the job is canceled. Manual schedules and running jobs
are unaffected. Review the latest 100 changes in **Automation → Automatic
schedule cleanup** or filter the audit log by `cve_policy.cleanup`.

## How it works

```mermaid
flowchart LR
    Browser[Administrator browser] -->|HTTPS / WSS| Master[Admin node: web UI and FastAPI]
    Master --> DB[(PostgreSQL)]
    Agent[Linux host: fleet-agent] -->|HTTPS requests and long polling| Master
    Master -->|Optional verified terminal WSS| Agent
```

The admin node runs the Python/FastAPI application and database with Docker
Compose. Managed hosts run the Go agent as a systemd service and do not need
nginx. Browser traffic goes through the admin node.

For unattended VM provisioning, request per-VM [cloud-init user data](docs/installation.md#automated-vm-enrollment-with-cloud-init).
Use `UPDATE_AGENTS=true ./install.sh` to queue [signed agent updates over HTTPS](docs/installation.md#agent-updates-over-https).
Use the [HTTPS migration helper](docs/installation.md#migrate-an-existing-agent-to-https-updates)
to enable this on older agents while retaining their identity and configuration.
SSH remains available through `./add-host.sh` for attachment and `UPDATE_AGENTS=ssh` for legacy updates.

## Linux Distribution Support

The **admin node** runs the web application and database with Docker Compose.
**Managed hosts** run `fleet-agent` with systemd on x86_64 or arm64. Each managed
host uses its own package manager, so a single admin node can manage both APT
and RPM hosts.

| Capability | APT / dpkg | RPM with DNF or YUM |
|---|---|---|
| Managed distributions | Ubuntu and Debian. The agent also recognizes Linux Mint, Pop!_OS, Kali Linux and 64-bit Raspberry Pi OS. | Red Hat Enterprise Linux (RHEL), Rocky Linux, AlmaLinux and Oracle Linux. The agent also recognizes Fedora, CentOS Stream and Amazon Linux. |
| Admin-node installation | The [Ubuntu and Debian installer path](docs/installation.md#ubuntu--debian) can install prerequisites from the configured APT repositories. | The installer supports DNF setup on selected releases. See [admin-node requirements](docs/installation.md#requirements) and [RPM setup](docs/installation.md#red-hat--rocky-linux--almalinux). |
| CVE data | Ubuntu OVAL for 20.04, 22.04, 24.04 and 26.04, Debian OVAL for 12 and 13, and Debian Security Tracker data for testing (forky) and unstable (sid). | Advisories from enabled repositories via DNF, DNF5 or YUM. Enable repositories that publish advisory metadata for the distribution. |
| Full package upgrade | `apt-get dist-upgrade` | `dnf upgrade`, `dnf5 upgrade` or `yum upgrade` |

The v1.0.1 rollout verified a fresh portal installation on Ubuntu 24.04 and
agent updates and remote management on Ubuntu 24.04 and RHEL 9.9.

On fresh x86_64 VMs, v1.0.1 also verified HTTPS enrollment, package
inventory, and security update checks against each distribution's repositories.

| Managed distribution | Verified release |
|---|---|
| Oracle Linux | 9.8 |
| AlmaLinux | 9.9 |
| Rocky Linux | 9.9 |
| Linux Mint (Xfce) | 22.3 |
| Pop!_OS | 24.04 LTS |
| Fedora Cloud | 45 |
| Amazon Linux 2023 | 2023.12.20261127 |

CentOS Stream 9 also passed HTTPS enrollment, RPM inventory and the DNF update
check. Its default BaseOS, AppStream and Extras repositories omit `updateinfo`
advisory metadata, so the portal cannot classify updates as security fixes from
those repositories.

Amazon Linux 2023 checks for updates in the repository release configured in DNF.
The security update check was verified against repository release `2023.12.20261204`.
See [AWS guidance on versioned repositories](https://docs.aws.amazon.com/linux/al2023/ug/deterministic-upgrades.html).

For other distributions and versions, verify the workflows you need on a pilot host.
Package actions and CVE coverage depend on the repositories and installed tools.

Full package upgrades use the host's configured repositories. They do not
perform an operating-system release migration, such as Ubuntu 22.04 to 24.04
or RHEL 8 to 9.

## Deployment status and security

The shared server and agent release version is recorded in [`VERSION`](VERSION).

Capacity depends on the server and database resources, fleet size, inventory
volume and concurrent work. Use the [sizing guidance](docs/installation.md#admin-node-sizing)
and [capacity test procedure](docs/load-testing.md) to validate your workload
on the hardware you plan to use.

Use a management network, keep TLS verification enabled and restrict optional
agent terminal access to the admin node. Read the
[security baseline](docs/security-baseline.md) before deployment. Privileged-user
MFA and configured high-risk-action approvals are enabled by default.
The agent requires TLS for Console listeners outside loopback.

## Documentation

| Guide | Use it for |
|---|---|
| [Installation and administration](docs/installation.md) | Prerequisites, HTTPS, first login, enrollment, recovery and unattended setup. |
| [Updating the server and agents](docs/installation.md#update-an-existing-installation) | Update behavior, SSH requirements, retrying failures and retained configuration. |
| [Firewall management](docs/firewall-management.md) | Supported operations and management-access checks. |
| [Security baseline](docs/security-baseline.md) | Authentication, transport security and deployment hardening. |
| [Usage statistics](docs/telemetry.md) | Daily VM counts, the data sent, and how to opt out. |
| [Capacity testing](docs/load-testing.md) | Validate the agent API and fleet workload before scaling. |
| [Development guide](docs/development.md) | Source layout, release versions and backend, frontend and agent test commands. |
| [Frontend testing notes](docs/frontend-testing-notes.md) | Frontend-specific test guidance. |
| [Changelog](CHANGELOG.md) | Release changes and unreleased work. |
| [Release security checklist](RELEASE_SECURITY_CHECKLIST.md) | Checks used when preparing a release. |

## Feedback and contributions

Found a problem or have a workflow to suggest?
[Open a GitHub issue](https://github.com/impsik/linux-central-management/issues)
with your server and agent versions, Linux distribution, reproduction steps and
expected behavior. Remove passwords, tokens, private keys and other sensitive
data from logs and screenshots before sharing them.

For code contributions, use a separate development checkout and follow the
[development guide](docs/development.md). Include the relevant validation results
with your pull request.
