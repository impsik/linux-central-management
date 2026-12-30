# Linux Central Management installation and administration

[Back to the project overview](../README.md)

Use this guide to install the admin node, connect Linux hosts, update an existing
fleet and configure unattended deployments. Commands run on the admin node
unless a step explicitly says to run them on a managed host.

- [Requirements and sizing](#requirements)
- [Install the admin node](#install-the-admin-node)
- [Connect your first host](#connect-your-first-host)
- [Join without SSH access from the Master](#join-from-the-managed-host-without-ssh-access-from-the-master)
- [Automated VM enrollment with cloud-init](#automated-vm-enrollment-with-cloud-init)
- [Add more hosts over SSH](#add-more-hosts-later)
- [Update an existing installation](#update-an-existing-installation)
- [Non-interactive defaults](#non-interactive-defaults)
- [Important files](#important-files)
- [Security notes](#security-notes)

## Requirements

Admin node:

- an Ubuntu, Debian, or Red Hat-family Linux server with the prerequisites
  described below;
- root or `sudo` access;
- outbound access to the Git repository and operating-system package sources;
- Docker Engine with Docker Compose 2.23.1 or later for the bundled PostgreSQL
  [initialization config](https://docs.docker.com/reference/compose-file/configs/).
  The installer installs Docker and other required packages where supported.
  Before upgrading an older database, review the [database role guidance](security-baseline.md#bundled-postgresql-roles).
- a hostname for the application, for example `fleet.example.internal` or
  `fleet.local`, which clients and managed hosts can resolve to the admin node.

Managed hosts:

- SSH access from the admin node when using SSH-based installation or agent updates;
  the one-time join-command workflow does not require this access;
- If building the agent from source for SSH attachment, a Go 1.26 or newer toolchain
  on the admin node. HTTPS enrollment serves the agent built by Docker;
- root or `sudo` access for the initial agent installation;
- network access to the admin node's HTTPS endpoint;
- network access from the admin node to TCP port `18080` on managed hosts when
  browser terminal access is enabled.

For a larger environment, use internal DNS for the application hostname.
`/etc/hosts` works for testing, but every browser and managed host must resolve
the name consistently. The `.local` suffix may conflict with mDNS on some
networks.

### Admin node sizing

For around 100 managed hosts, start with **4 vCPU, 16 GB RAM, and a 150 GB SSD**
for the application and PostgreSQL on the same machine. These are planning
recommendations, not certified capacity limits:

| Environment | CPU | RAM | SSD/NVMe storage |
|---|---:|---:|---:|
| 100-host pilot, few concurrent administrators | 4 vCPU | 8 GB | 100 GB |
| 100 hosts, recommended starting point | 4 vCPU | 16 GB | 150 GB |
| 250 hosts, validate with your workload | 8 vCPU | 16 GB | 200 GB |

Allow for the OS, Docker images, database growth, and logs; keep independent
backups elsewhere. Package count, inventory frequency, concurrent reports,
and history retention affect resource use. Configure log rotation as well as
database retention; unbounded container/proxy logs can dominate disk growth.
These estimates assume roughly
700–1000 installed packages per host and no local package mirror. Use the
[capacity test procedure](load-testing.md) before committing to a larger fleet.

The [September 2026 capacity measurements](performance-2026-09-14.md)
document the tested workload, response times, resource use, and limitations.
The short 100-host test met the 500 ms UI API p95 target (slowest route: 411 ms).
The 250-host test reached 1,251 ms, missed heartbeat intervals, and had one
disconnected poll during onboarding, so it did not pass all acceptance checks.
Both tests used a shared machine with limits of 2 CPUs / 2 GiB per application
and database container. The larger VM recommendation above has not been tested.
More CPU cores alone do not guarantee faster reports in the current single
application process; validate report latency on the intended hardware.

Background metrics default to 50 hosts per 60-second batch, selecting missing
or oldest data first. With all hosts online and responding, one pass takes
roughly two minutes for 100 hosts or five minutes for 250 hosts. Adjust
`METRICS_BACKGROUND_BATCH_LIMIT` (maximum 200) and
`METRICS_BACKGROUND_REFRESH_SECONDS` for the freshness you need, then retest.
Setting the refresh interval to `0` disables automatic collection.

Successful automatic `query-metrics` job results expire after seven days.
Manual jobs, failed or active runs, and jobs referenced by audit/workflow
records are preserved. This policy is separate from metric snapshot cleanup.
Configure these values in `deploy/docker/.env`:

```dotenv
METRICS_JOB_RETENTION_DAYS=7
METRICS_JOB_CLEANUP_INTERVAL_SECONDS=300
METRICS_JOB_CLEANUP_BATCH_SIZE=5000
```

Set retention days to `0` to disable this cleanup. Each pass removes at most
5000 eligible runs; PostgreSQL can reuse the freed space without reducing the
database file size immediately. Other job history and audit logs still need
an organization-specific retention policy. Keep one application process until
background schedulers have coordinated ownership; adding Uvicorn workers
currently starts additional scheduler instances.

## Install the Admin Node

Complete the preparation for your admin node's operating system, then follow
[Common Setup: SSH, Installer and First Login](#common-setup-ssh-installer-and-first-login).

### Ubuntu / Debian

On APT-based admin nodes, `install.sh` installs the required packages, including
Docker, Compose, Python with cryptography and OpenSSL. Optional SSH workflows also need Ansible and may require Go.
Package availability depends on the operating-system version and configured
repositories. The installer also installs nginx when that option is selected.

Continue to [common setup](#common-setup-ssh-installer-and-first-login).
The DNF preparation below is for Red Hat-family admin nodes.

### Red Hat / Rocky Linux / AlmaLinux

The installer uses DNF on RHEL, Rocky Linux, AlmaLinux and Oracle Linux 9/10,
CentOS Stream 9/10, Fedora and Amazon Linux 2023. A recognized family does
not guarantee availability of every upstream package. RHEL needs entitled
BaseOS and AppStream repositories or an equivalent managed mirror.
Check `sudo dnf repolist --enabled` before installation.

If Docker and its Compose plugin are missing, setup uses Docker CE stable
for the matching RHEL, CentOS or Fedora major release. It verifies the
signing key fingerprint before importing it. Amazon Linux uses the native
Docker package and a checksum-pinned Compose plugin. Conflicting packages
are left for the administrator to resolve. No Docker group membership is needed.

Managed nginx on SELinux hosts enables `httpd_can_network_connect` for
outbound proxy connections and labels the default HTTPS key and certificate.
This boolean affects all confined HTTP servers on the node. Choose an external
proxy to manage this policy yourself. On first install active firewalld (default zone) or UFW
allows inbound TCP/443 unless `FLEET_OPEN_HTTPS=false` is set. Updates preserve existing rules by default. Setup leaves
SSH rules untouched. For custom PKI paths check the SELinux context manually.

### Common Setup: SSH, Installer and First Login

These steps apply after preparing either an Ubuntu/Debian or a Red Hat-family
admin node.

#### Run the installer

Run the installer on the server that will host the web UI:

```bash
curl --proto '=https' -fL -o install.sh https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh
# Review the downloaded installer before running it.
sh install.sh
```

The installer first checks the admin node before installing packages, updating
the checkout, or writing configuration. It checks Linux/systemd, root or sudo
access, required tools, conflicting ports, hostname resolution, the Git
repository/ref, and Docker Hub connectivity. The installer also checks for 1,500,000 KiB of RAM and 5,000,000 KiB free under `/var/lib`. Allow more space for large databases and Docker builds. Package-source access is checked during dependency
installation.

To run only the preflight checks from a checkout:

```bash
./install.sh --check
```

For a downloaded installer, pass the option to `sh`:

```bash
sh install.sh --check
```

If you already copied or prepared the application checkout on the admin node,
use its `install.sh` with `--local-checkout`. This uses the files as they are on
disk, including local changes. It skips Git network access and leaves the
branch and working tree in place. The installer still uses package repositories
and Docker Hub for dependencies.

```bash
~/linux-central-management/install.sh --local-checkout --check
~/linux-central-management/install.sh --local-checkout
```

A failed preflight explains how to resolve each problem. Rerun the same command
after fixing it. Missing DNS produces a warning because the installer supports
a local hosts-file fallback; a hostname resolving to a different IP blocks
installation. Configure DNS or a hosts entry on the browser machine as well.

After preflight passes, the installer prepares TLS, applies database migrations
and starts the application with Docker Compose.

#### Automatic startup after a reboot

Docker restores the PostgreSQL and portal containers when the admin node
boots. Compose waits for a healthy database during installation. On reboot
Docker can start both containers together, so the portal also waits for a
writable PostgreSQL connection before running migrations and serving requests.
If the database remains unavailable for two minutes, the startup check exits
and Docker retries.

For an existing installation, [upgrade the portal](#update-an-existing-installation)
to apply the new container settings. A reboot alone keeps the old settings.
Check both services with `cd deploy/docker && sudo docker compose ps`.
Both should report `healthy`. The `unless-stopped` policy respects a manual
stop. After `docker compose stop` or `docker compose down`, run
`sudo docker compose up -d` from that directory to bring the stack back.

#### Installer questions

Running `./install.sh` in a terminal opens a menu with hardware information,
setup, maintenance and resume options as applicable. Set `INSTALL_MENU=text`
to force the numbered menu. For automation, pass explicit switches.

For a new portal, `./install.sh --express` prompts only for the address,
admin username and password. It uses nginx and leaves Console disabled.
`./install.sh --upgrade` requires an existing deployment and uses the saved
address, proxy and Console settings.

An interactive terminal shows a live checklist, the current stage, elapsed
time and a progress bar. The percentage counts completed stages, so it can
stay unchanged during a long container build. Short or narrow terminals
show a compact view. Use `INSTALL_PROGRESS=plain` for line-by-line output.
Redirected output and non-interactive logs always use plain progress messages.

To try the display on an installed portal without applying changes, run
`./install.sh --check --upgrade --local-checkout` from the checkout. This
shows only the preflight checks. Remove `--check` to run the full upgrade.

The standard installation asks for these settings:

1. **Application hostname** — without `https://` or a path; defaults to the detected IPv4 address. Confirm it is reachable by agents.
2. **HTTPS setup** — let the installer configure nginx (the default for new
   installations), or choose `no` to use an existing reverse proxy.
3. **Admin account** — username and password. A blank password generates a
   secure password, displayed once in the installation summary.
4. **Console** — enable browser terminal access now? The default is `no`.
   Choosing `yes` generates the Master Console token. Hosts added afterwards
   receive Console configuration through the host attachment/enrollment flow.

The server IPv4 address is detected automatically and the internal CA defaults
to `/etc/fleet-pki/fleet-ca.crt`. Use `FLEET_SERVER_IP` or `FLEET_CA_CERT` to
override these values. Review the endpoint summary before proceeding.

On an existing installation, the standard flow preserves configured passwords,
tokens and the MFA key. It does not prompt to rotate them. If Console is already
enabled, it remains enabled without another question. If disabled, the normal
installer offers to enable it; `--resume` preserves the saved choice. Enabling
Console on the Master does not reconfigure existing agents: binary-only agent
updates retain their Console settings. Agents can be added after signing in.
MFA enrollment for privileged accounts remains required by default.

For additional options:

```bash
./install.sh --advanced
```

The bootstrap account is created only when absent. Change an existing account's
password in the portal. The installer never prints a password you enter.

Advanced mode includes server IP and CA-path questions and explicit secret-rotation
choices. Rotating the bundled PostgreSQL password also updates the generated
connection URL. Custom database connections keep their own credentials.
To opt in to SSH attachment during installation, set `ATTACH_HOSTS` and
optionally `ANSIBLE_USER` in either mode. Rotating agent or terminal tokens
requires redeploying affected agents. Rotating the MFA key can invalidate enrollments.

#### Connect your first host

After signing in and completing MFA enrollment, an empty fleet opens
**Connect your first Linux host** instead of an empty operations dashboard.

1. Select **Create join command**.
2. Run the generated command on the managed host with sudo access. The command
   expires after 15 minutes and can enroll one host.
3. Watch registration, connection, OS information and package inventory arrive,
   then select **View packages and updates**.

See [join-command requirements and recovery](#join-from-the-managed-host-without-ssh-access-from-the-master)
for supported architectures, TLS bootstrap and retries.

Alternatively, expand **Alternatively: install from the Master using SSH**,
enter the host address and SSH username, and select **Prepare install command**.
Run that command from the installation directory on the admin node (by default
`~/linux-central-management`). It uses `add-host.sh`; the browser does not collect
SSH passwords or execute installation. The SSH account needs sudo access.

The progress view offers service, DNS and certificate troubleshooting. Use the
host's reported hostname/FQDN or IP address when tracking a particular host.

**Open dashboard** leaves setup, and **Add a host** reopens it from the dashboard.
Existing fleets open the normal dashboard. Setup is available to administrators;
other users keep their usual views. Terminal access, AD/OIDC and automation
remain optional later configuration.

#### Final node readiness check

After starting agents and checking Console TLS, the attachment helper waits up to
180 seconds for each target to appear in the Master's database with a recent
heartbeat and fresh package and user inventories from this deployment attempt.
It reports which item is still missing. An ambiguous host identity is not treated
as success. Keep Master and node clocks synchronized for inventory timestamps.

This read-only check runs inside the local Docker Compose server container and
requires the updated server image. It uses the Master's existing database
connection; no browser login or new API credential is required. If readiness
times out, attachment fails and the installer's retry/change/defer menu applies.
A started systemd service alone is no longer reported as a completed attachment.

#### Recover from a node attachment error

During interactive installation, a failed node attachment offers three choices:
retry after correcting the problem, change the node address/SSH username, or add
nodes later. Retrying runs only the host attachment helper, not the Master build.
Changed targets are saved for `--resume`; connection and sudo checks run again.

Choosing to add nodes later leaves the Master available and reports node
attachment as pending. Unattended runs exit with the deployment error instead of
silently skipping a failed host. Interrupting deployment stops the installer.

#### Installation output and logs

The installer shows a short start/result line for package, repository, TLS
certificate and Docker commands. Detailed stdout and stderr go to a private log
under `~/linux-central-management.install-logs/` (next to the selected checkout).
The log path is printed when installation starts and in the final summary.

If a command fails, the installer displays its exit code and the last 25 lines
from that command, followed by the full log path. Installation stops on failure;
use the resume instructions after correcting the problem. The same log is kept
when the installer restarts itself after a code update. A later invocation
creates a new log. Interactive SSH and sudo steps remain visible.

#### Resume an interrupted installation

If installation fails, fix the reported problem and run:

```bash
./install.sh --resume
```

Resume restores the saved hostname, IP, CA path, proxy choice and any selected
node addresses/SSH username. It also remembers `--local-checkout` if selected.
Existing account credentials and tokens are kept;
SSH/sudo passwords must be provided again when needed. `--advanced` cannot be
combined with `--resume`, so resuming never prompts to rotate credentials.

Preflight, dependency installation and access checks run again. An unchanged
Master that passes the HTTPS health check skips the Docker rebuild. Changes to
application sources or saved configuration, or a failed health check, cause the
server stage to run again. Node deployment is retried through the same host
attachment helper; it is not skipped based solely on an old success marker.

The last stage and non-secret answers are stored in a private sidecar file next
to the checkout, for example `~/linux-central-management.install-progress`.
The file is read as data, never executed. `./install.sh --resume --check` checks
the saved endpoint without changing progress or installing anything. Run without
`--resume` for the normal installation/update workflow.

#### Join from the managed host without SSH access from the Master

In **Connect a Linux host**, select **Create join command**. Paste the command into
a shell on the new node. It requires `curl`, Python 3 and sudo, and supports
systemd hosts on amd64/x86_64 or arm64/aarch64. SSH password authentication and a
Master SSH key are not required. The previous SSH-based method remains available
under **Alternatively: install from the Master using SSH**.

The command expires after 15 minutes and can enroll exactly one host. Keep it
private; use **Revoke unused command** to cancel it. Creating another command in
the same view revokes the previous unused command. Tokens are stored as hashes,
consumed atomically and exchanged for a new per-agent credential. Enrollment
cannot replace an existing host identity or overwrite an installed agent.

The initial public bootstrap download permits an untrusted TLS certificate only
because the command checks its SHA-256 digest from the authenticated UI before
executing it with sudo. No enrollment token is sent during that download. The
verified bootstrap embeds the Master's CA and agent binary hashes; subsequent
health, binary and enrollment requests validate HTTPS certificates and do not
follow redirects. A checksum mismatch stops execution; generate a new command
if the Master was upgraded since the command was created.

The node installs a prebuilt agent, its systemd service and private credentials,
then sends inventories. If Console is enabled on the Master, enrollment also
issues a server certificate and an individual Console token. The node's firewall
permits Console from the resolved Master IPv4 address; routing/NAT must still
allow Master-to-node port 18080. Console continues to prompt for the local user's
credentials. It is not an outbound reverse tunnel.

Update the Master using `install.sh` before using enrollment. The Docker build
now uses the repository root and produces both agent architectures. The installer
mounts the required Master CA certificate and terminal signing CA into the server
container under `/run/fleet-enrollment`; it also supplies the Master IPv4 address.
Enrollment commands can use that address to bootstrap DNS and add a managed
`/etc/hosts` entry on the node. The fallback is also written to any cloud-init
hosts templates so it survives boot-time regeneration of `/etc/hosts` without
disabling cloud-init's hosts management. The terminal signing key remains on
the Master. No shared agent or shared Console token is distributed to new nodes.

After a local installation error, retry the same command to finish a saved
incomplete enrollment. The bootstrap can retry a lost redemption response with
the same locally generated credential before the enrollment expires. Use the
[agent update workflow](#agent-updates-over-https) for completed installations.

An existing reverse proxy must overwrite `X-Real-IP` with the connecting node's
address. The supplied nginx and Caddy configurations already do this; enrollment
does not use a client-supplied `X-Forwarded-For` prefix for certificate identities.

### Automated VM enrollment with cloud-init

Set `FLEET_PUBLIC_URL` to the Master HTTPS URL in `deploy/docker/.env`. The
installer sets this value automatically. Generate a high-entropy token on the
provisioning system and set its SHA-256 digest as `FLEET_PROVISIONING_TOKEN_SHA256`
on the Master. Recreate the server container after updating its environment.
Store the bearer token itself in the provisioning system's secret store.

For example, generate a local provisioning token once with
`(umask 077; openssl rand -hex 32 > provisioner.token)`. Compute the digest with
`tr -d '\n' < provisioner.token | sha256sum` and copy the first field to the Master.
Immediately before creating each VM, fetch its user data from the provisioning
system. The example uses `jq` and bash:

```bash
set -euo pipefail
umask 077
printf 'header = "Authorization: Bearer %s"\n' "$(cat provisioner.token)" |
  curl --fail --silent --show-error --cacert master-ca.crt --config - --request POST \
    'https://fleet.example.internal/provisioning/enrollments' |
  jq -er '.user_data' > user-data.yaml
```

Pass `user-data.yaml` as that instance's cloud-init user data. Use a separate
response for each VM and keep it out of reusable templates, source control and
provisioning logs. A hypervisor or cloud platform may retain a copy of user data.
The VM's one-time code expires after 15 minutes. The long-lived provisioning
token can issue codes only and stays on the provisioning system. An administrator
can also request cloud-init data with `POST /onboarding/enrollments?cloud_init=true`
using their existing session and CSRF token.

Use a cloud-init image with systemd and repository access for the required
packages. On first boot, cloud-init passes the code through a private file and
removes that temporary copy. The bootstrap validates the Master CA and its own
checksum before sending the code. Check `cloud-init status --long` on the VM and
look for its inventory in the Master UI. If the VM is created after expiry,
request fresh user data for that instance.

#### Guided SSH and sudo checks

For SSH attachment, run `./add-host.sh` or explicitly set `ATTACH_HOSTS` when
running the installer. Standalone SSH attachment requires Ansible and Go on the
Master. On Debian and Ubuntu, `install.sh` installs them when `ATTACH_HOSTS` is
set. Both attachment methods use the same checks:

- Check that the admin node can reach SSH on the host (port 22).
- Verify SSH access. OpenSSH asks you to verify a new host's fingerprint;
  changed host keys are never accepted automatically.
- If needed, offer to run `ssh-copy-id` and create a dedicated Ed25519 key.
  Encrypted keys should be loaded into an SSH agent with `ssh-add`.
- Test sudo before deploying the agent. Password-protected sudo is supported;
  the sudo password may differ from the SSH password. The selected hosts must
  accept the supplied sudo credential; add hosts separately if passwords differ.
- Configure the internal CA and Master name mapping, then verify the host can
  reach the Master's `/health` endpoint with certificate validation enabled.
  Ubuntu/Debian and Red Hat family CA trust stores are supported.
- Start the agent and, when Console is enabled, check its TLS endpoint from the
  admin node. OS login in Console still uses the managed user's own credentials.

For scripted runs, prepare trusted SSH host keys in advance. Optional
`FLEET_SSH_IDENTITY` selects a private key; `ANSIBLE_BECOME_PASS` supplies a sudo
password, and `ANSIBLE_PASS` remains available for SSH password authentication.
Passwords are passed to Ansible through a private temporary JSON file that is
removed on exit, rather than command-line arguments or saved configuration.
Missing access in an unattended run stops with an actionable error.

#### Console authentication

Console prompts for the managed machine's username and password using its local
`login`/PAM service on both Ubuntu/Debian and Red Hat family hosts. The account
must be permitted by that machine's PAM policy; signing into the management UI
does not sign you into the operating system.

This is independent of admin-node communication: deployment can continue to use
SSH keys, and agent communication continues to use its configured tokens and TLS.
SSH password authentication does not need to be enabled for Console.

New deployments set `FLEET_TERMINAL_BACKEND=login`. Existing `auto` settings also
use local login after updating the agent binary and restarting `fleet-agent`.
An explicit `FLEET_TERMINAL_BACKEND=ssh` remains an optional SSH backend and obeys
the target's SSH authentication policy. Before enabling it, add the verified
public SSH host key for the agent's target address to the agent machine's system
`/etc/ssh/ssh_known_hosts`. The agent rejects unknown and changed host keys. To
use local Console authentication, set `FLEET_TERMINAL_BACKEND=login`.

For a Linux account that uses public-key authentication, open **My settings**
in the portal and save the account's OpenSSH public key. Administrators have
two key slots and other users have one. In the host's **Console**, choose
**Use SSH key**, enter the Linux username and select the matching private key
file. The browser uses the file locally to sign the SSH authentication request.
Use a trusted portal HTTPS certificate. OpenSSH Ed25519 and RSA private keys
in the default OpenSSH format work with or without AES-256-CTR encryption.

The portal opens this session to the managed host's SSH service on port 22.
The public key must already be authorized for the Linux account, for example
through the existing approved SSH key deployment workflow. The portal never
adds a user's key to a host automatically.

Before allowing SSH Console sessions for a host, have an administrator verify
its SSH host key from the host console. Add the verified key type and base64
value from `/etc/ssh/ssh_host_ed25519_key.pub` to `console-known-hosts` in the
Master's enrollment PKI directory, prefixed by the host's Fleet agent ID.
For example, the file contains a line in this format:

```text
node-example ssh-ed25519 AAAA…
```

The usual installer directory is `/etc/fleet-pki/enrollment`. Keep the file
root-owned. An update to the host's SSH key requires updating the verified pin.
When running the portal directly from source, build the local signing asset
with `npm ci` and `npm run build:console`.

#### Reverse proxy choices

If nginx installation is accepted, the installer configures HTTPS and proxies
the application to:

```text
http://127.0.0.1:18000
```

If nginx installation is declined, the installer still creates the internal
CA and application certificate and prints the paths required by your reverse
proxy. The default paths are:

```text
CA certificate:     /etc/fleet-pki/fleet-ca.crt
Server certificate: /etc/fleet-pki/fleet-server.crt
Server private key: /etc/fleet-pki/fleet-server.key
Upstream:           http://127.0.0.1:18000
```

Configure HTTPS in the chosen reverse proxy, then run `./add-host.sh` after the
health endpoint is reachable with a valid certificate.

#### Open the application

After installation, open the hostname selected during setup:

```text
https://fleet.example.internal/
```

The installer uses an internal CA by default. Import
`/etc/fleet-pki/fleet-ca.crt` into the browser or operating-system trust store
to remove certificate warnings. Trust the CA certificate, not an individual
server certificate, so server certificates can be renewed without updating
every client.

Log in with the bootstrap account. Active Directory/LDAP and OIDC can then be
configured under **Settings**.

## Add More Hosts Later

Run this on the admin node:

```bash
cd ~/linux-central-management
./add-host.sh
```

The helper asks for the new host addresses and SSH credentials, then:

- updates `hosts` and `ansible/inventory.yml`;
- builds and installs `fleet-agent`;
- installs the internal CA on the managed host;
- ensures the application hostname resolves to the admin node when an IP
  fallback is configured, including cloud-init hosts templates for persistence
  across reboots;
- verifies HTTPS trust before starting the agent;
- when terminal access is enabled, issues an IP-SAN terminal certificate and
  configures the agent's native WSS listener on TCP port `18080`.

`add-host.sh` does not install nginx on managed hosts.

#### SSH sudo profiles and Ansible passwords

The Restricted sudo profile allows package index refresh (`apt-get update` or
`dnf`/`yum makecache`) and `systemctl reboot`, each with exact arguments. The
agent migrates its original restricted sudoers entries on startup after an
agent update. Review customized entries and permissions granted by other local
sudoers rules separately.

The `user_access.yml` playbook accepts an optional password via a private UI or
CLI prompt. For unattended runs pass `user_password` in a protected variables
file using `-e @private-vars.yml`. Leaving the password blank preserves an
existing user's password. Rotate any credentials that were printed to task
output by older versions.

## Update an Existing Installation

Run the installed copy of the installer on the admin node:

```bash
cd ~/linux-central-management
./install.sh --upgrade
```

### Verify the new image before switching

Use `./install.sh --upgrade --local-checkout` to install the code already
checked out on the host. The installer needs Docker Compose with support
for `config --format json` and `up --wait --wait-timeout`.

The installer builds under a temporary tag and starts that image in a private
Compose project. It runs migrations against a fresh PostgreSQL 16 database in
memory and checks the expected version, runtime user, `/health` and `/login`.
The check has no published ports, live database credentials or deployment
mounts. It removes the test containers and network when it finishes. If the
check fails, the running services and their image tag stay in place. Check
the installer log, correct the problem and run `./install.sh --resume`.

A direct Compose build also checks that the runtime user can import the
application. Use the installer for the full startup check. The installer
still checks the real deployment after switching because the isolated
database cannot reproduce the live data or proxy configuration.

### Check the release and recovery point

From a checkout with the new installer, run these independent commands as needed.

```bash
./install.sh --check-updates
./install.sh --doctor
./install.sh --backup
```

The version check compares the checkout version with GitHub's latest stable
release. Diagnostics check the running server's database schema, HTTPS response,
certificate lifetime and signing keys, and summarize recent agent heartbeats.
They do not change the configuration.

For the bundled database, the installer creates a recovery point before
changing portal settings on upgrade. The database must be running. It restores
a custom-format dump to an isolated PostgreSQL container with no network,
checks the migration revision and queries the host and job tables. Failed
verification stops the upgrade. Fix the issue and use `--resume`.

The root-only directory `/var/backups/linux-guardian` stores authenticated
AES-256-GCM `.gdb` snapshots containing the database, deployment settings,
Compose file, CA and signing material. Keep an independent off-host copy and
escrow `/etc/linux-guardian/recovery/key` separately. Losing this key makes
the archives unreadable. Run `./install.sh --backup` immediately to create
the first snapshot and key. Earlier `verified-*` directories are unencrypted
and require separate protection.

Bundled deployments enable `linux-guardian-backup.timer` at 03:45 host
time with up to 15 minutes of jitter. The last seven successful daily copies
are retained. Manual and upgrade points and tagged rollback images require
manual retention management. Set `FLEET_DAILY_BACKUP=false` during setup
or upgrade to disable the timer.

- `./install.sh --doctor` checks the WebSocket handshake and the timer,
  and warns about low space and missing recent backups.
- `./install.sh --support-bundle` writes only check names and outcomes to a
  private archive in the current directory. Review before sharing.
- `./install.sh --repair` starts Docker and the database, then rebuilds
  the portal from the current checkout. Review local edits first.
- `./install.sh --rollback` reverts the application image and settings
  from the latest upgrade point while keeping the live database. Failed
  upgrades attempt this automatically after a verified snapshot and before
  HTTPS readiness. A changed migration revision blocks automatic rollback.
  The source checkout stays at the target version.
- `./install.sh --list-backups` lists snapshot filenames. Use
  `./install.sh --restore FILENAME` on the same host and checkout path,
  with the database running and the saved Docker image still available.
  This is a local recovery tool. It needs the original key, Compose project
  and PKI layout. It verifies a separate database before switching and leaves
  the former database as `guardian_saved_…`. Review writes since the backup
  before confirming. The portal is stopped during the switch.
- `./install.sh --uninstall` backs up the running portal, removes Compose
  containers and an unchanged managed proxy site, then disables the timer.
  Volumes, keys, settings, packages, firewall changes and backups remain.
  Restore and uninstall require confirmation or an explicit `--yes`.

For a custom `DATABASE_URL`, set `FLEET_BACKUP_HOOK` to the absolute path of
a program that backs up and verifies the external database, portal configuration
and keys. It runs under the invoking account in `deploy/docker`. A nonzero exit
stops installation. Only use a trusted program.

### Select the application version

Use `--version vX.Y.Z` for a specific tag or `--channel development` to follow
`main`. The default for the official repository is `--channel stable`. It
resolves GitHub's latest release over HTTPS and stops on an invalid response.
Use `--channel preview` for a published prerelease. Tagged downloads
require a matching commit SHA and GitHub's verified commit signature via
the GitHub API. This trusts GitHub. To require an independently pinned
OpenPGP signer instead, import the signing key and set
`FLEET_SIGNER_FINGERPRINT` to the full signing fingerprint of a signed
annotated tag. Unsigned or unverifiable tags stop installation. Development
branches and `--local-checkout` rely on your own source review.

The update process is the same whether `install.sh` is started inside the
repository or downloaded again with `curl`. For an existing checkout it:

1. checks that tracked files have no local modifications;
2. runs `git fetch origin --prune`;
3. fetches the configured release tag or development branch;
4. checks out a detached release tag or fast-forwards the branch;
5. when new commits were downloaded, restarts once using the updated
   `install.sh`;
6. preserves existing configuration and secrets; rotation is offered only in
   advanced mode;
7. replaces the Compose services only after the new image passes its startup check;
8. with `UPDATE_AGENTS=true`, queues HTTPS updates for compatible registered
   agents after the Master health check passes.

Updates fetch from the checkout's configured `origin`.

The portal container runs as UID and GID `10001`. The build sets read
permissions for this group inside the image even if the checkout used
`umask 077`. Source files and secrets on the host keep their permissions.
Use the installer when
upgrading an existing deployment so it prepares the enrollment directory and
the existing Ansible log directory for this user. For a manually managed
Compose deployment, grant GID `10001` traversal on the read-only enrollment
mount and read access to its signing keys. Give UID `10001` write access to
the Ansible log mount. Keep the enrollment keys readable only by the owner
and that group.

If you use portal-driven Ansible, configure `SSH_DIR` in
`deploy/docker/.env` with a dedicated directory for its SSH identity.
Make the directory accessible to UID `10001` and give that UID ownership of
the private key with mode `0600`. The directory is mounted read-only at
`/home/fleet/.ssh`. Update any explicit `ANSIBLE_PRIVATE_KEY_FILE` from the
old `/root/.ssh` path to the new mount path. The default installation uses
HTTPS and mounts an empty SSH directory.

To update the portal and queue signed upgrades for registered agents from the stable release, run

```bash
UPDATE_AGENTS=true ./install.sh --channel stable
```

### Agent updates over HTTPS

`UPDATE_AGENTS=true` or `UPDATE_AGENTS=https` queues the amd64 and arm64 builds
from the running Master release. Follow the reported `job_id` in **Jobs**.
To start with selected hosts, use the administrator endpoint `POST /agent-updates`
with a JSON body such as `{"agent_ids":["node-example"]}`. It returns queued,
already-pending, unsupported and unknown hosts. Agents take work when they poll.
If the Master changes builds before a node downloads a queued artifact, schedule
a fresh job for the current build after the earlier job reports failure.

The installer creates an Ed25519 signing key in the Master's enrollment PKI
directory. Back up `update-signing.key` with the Master. The join bootstrap and
SSH attachment helper provision the public key at
`/etc/fleet-agent/update-signing.pub`. Agents verify the signed manifest, artifact
size and SHA-256 before installing. The systemd update service keeps the previous
binary and restores it if the replacement fails to start or authenticate with the
Master. Host identity and credentials remain in their existing files.

This requires a root-run `fleet-agent.service`, the standard binary path and the
current Master signing key. Use the migration helper once for agents installed
before HTTPS updates were added.

#### Migrate an existing agent to HTTPS updates

Update the Master first. On each existing node, run the following from its local
console or through the VM platform's existing provisioning system. Use the same
Master HTTPS URL and CA that the agent already trusts. The helper requires
Python 3, OpenSSL 3 and a running agent with an individual token.

```sh
sudo sh -ec '
  umask 077
  script=$(mktemp)
  trap '\''rm -f "$script"'\'' EXIT
  curl --proto "=https" --fail --silent --show-error \
    --cacert /etc/fleet-agent/master-ca.crt \
    "${1%/}/agent/releases/migrate.py" -o "$script"
  python3 "$script" migrate-https
' fleet-migrate https://fleet.example.internal
```

The helper reads the running service's ID and token file, verifies the signed
release and pins the Master signing key. It replaces the binary and confirms
that the same agent registers HTTPS update support. The agent token, environment,
systemd unit, and CA and Console files are retained. A failed restart or
registration restores the previous executable and removes a signing pin added
during that attempt. A successful rerun reports `already_enabled`. The migrated
agent can take its next update from the normal HTTPS job queue.

### Legacy agent updates over SSH

Run `UPDATE_AGENTS=ssh ./install.sh` to use the legacy transport.

Agent discovery uses the Master's database, including hosts joined through
**Connect a Linux host**. SSH uses saved inventory usernames, ports and keys;
`ANSIBLE_USER` supplies the fallback username (otherwise the saved installation
user or current user). `FLEET_SSH_IDENTITY` can select a private key. The Master
must already have trusted SSH host keys, key-based access and passwordless sudo
(or root access). Enrollment alone does not establish this SSH access. Missing
access is reported per host; the installer does not weaken SSH host-key checks,
change sudo policy or ask for every node's password during an update.

Updates compare SHA-256 hashes, so a new build with the same displayed release
number is still installed. The updater verifies the running agent's identity
before writing, replaces only its binary, restarts it and checks that the new
process remains active. IDs, tokens, certificates, Console settings and service
configuration are retained. A failed restart triggers restoration of the previous
binary, retained as `/opt/fleet-agent/fleet-agent.previous`.

Four hosts are processed concurrently by default. Offline/unreachable hosts or
failed updates do not stop updates to other hosts; the installer exits nonzero
with **Master ready; agent updates pending**, plus diagnostics in
`agent-update-results.json`. Re-run `./install.sh --resume` after fixing access or
bringing hosts online: it remembers the installation ref, skips an unchanged
healthy Master rebuild and skips agents already running the matching binary.
An active process check does not prove application compatibility; failed agents
are never reported as updated. Custom binary paths and inactive agent services
are left unchanged and reported for review.

To update only the portal, run `./install.sh --channel stable`.
Set `AGENT_UPDATE_WORKERS=1` for sequential agent updates (maximum: 16).

If tracked files contain local changes, the installer stops before updating.
Review and commit or stash those changes, then rerun it. It never performs a
hard reset or silently overwrites local work.

To update from another directory, the download command is also supported:

```bash
curl --proto '=https' -fL -o install.sh https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh
# Review the downloaded installer before running it.
sh install.sh
```

Existing secrets and the internal CA are preserved unless rotation is
explicitly selected. Newly issued Console certificates use a separate CA.
Upgrades from a shared issuer retain the old public CA in the Console trust
bundle for existing agents. The portal CA private key is excluded from the
enrollment mount. After all old Console certificates have been renewed, clear
`FLEET_LEGACY_TERMINAL_CA` in the root `.env` and rerun the installer.

## Non-interactive Defaults

The installer is interactive when a terminal is available. Common values can
also be supplied through environment variables.

### Supported setup variables

- `FLEET_HOSTNAME` — application hostname without a scheme or path;
- `FLEET_SERVER_IP` — admin node IPv4 address;
- `FLEET_CA_CERT` — internal CA certificate path;
- `INSTALL_NGINX` — `yes` or `no`;
- `INSTALL_CHECK_ONLY` — `true` for preflight only (equivalent to `--check`);
- `INSTALL_ADVANCED` — `true` to include advanced questions;
- `ATTACH_HOSTS` — one or more initial managed-host IP addresses or hostnames,
  separated by spaces or commas;
- `ANSIBLE_USER` — SSH user for initial attachment and fallback user for agent updates;
- `FLEET_SSH_IDENTITY` — private key for SSH attachment and agent updates;
- `UPDATE_AGENTS` — `true` or `https` to queue signed HTTPS updates, `ssh` for the
  legacy transport, default `false`;
- `AGENT_UPDATE_WORKERS` — concurrent SSH updates, default `4` (range 1–16);
- `INSTALL_DIR` — repository/install directory, defaulting to
  `~/linux-central-management`;
- `INSTALL_REF` — explicit Git ref, overriding automatic stable selection;
- `REPO_URL` — Git URL for a new clone, defaulting to
  `https://github.com/impsik/linux-central-management.git`. The installer uses
  the existing checkout's `origin` for updates. An SSH remote requires a Git key.
  Use `--local-checkout` to install a prepared checkout directly.

### Install the admin node without attaching an agent

```bash
curl -fsSL https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh | \
  FLEET_HOSTNAME=fleet.example.internal \
  FLEET_SERVER_IP=192.0.2.10 \
  INSTALL_NGINX=yes \
  sh
```

### Install the admin node and attach the first agent

Prepare SSH key access from the admin node to the managed host first. Then run:

```bash
curl -fsSL https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh | \
  FLEET_HOSTNAME=fleet.example.internal \
  FLEET_SERVER_IP=192.0.2.10 \
  INSTALL_NGINX=yes \
  ATTACH_HOSTS=192.0.2.21 \
  ANSIBLE_USER=fleet-admin \
  sh
```

This example installs the control plane on `192.0.2.10` and deploys
`fleet-agent` to `192.0.2.21` over SSH as `fleet-admin`. The SSH user must have
working `sudo` access. With key-based SSH and passwordless sudo, no host-login
password prompt is required.

Multiple initial agents can be supplied as one quoted value:

```bash
curl -fsSL https://raw.githubusercontent.com/impsik/linux-central-management/main/install.sh | \
  FLEET_HOSTNAME=fleet.example.internal \
  FLEET_SERVER_IP=192.0.2.10 \
  INSTALL_NGINX=yes \
  ATTACH_HOSTS='192.0.2.21 192.0.2.22 server23.example.internal' \
  ANSIBLE_USER=fleet-admin \
  sh
```

The bootstrap admin password is still generated securely when no existing
password is configured. The installer displays a newly generated password in
its final summary only on an interactive terminal. Browser terminal access remains an explicit opt-in in the
standard installer and is not enabled by non-interactive defaults.

Review `install.sh` before unattended production use. Secret rotation and host
attachment deliberately retain confirmation steps where appropriate.

Set `NO_COLOR=1` to disable colored installer log levels.

## Important Files

- `deploy/docker/.env` — server settings and secrets;
- `.env` — helper and agent-deployment values;
- `hosts` — Ansible host list used by deployment scripts;
- `ansible/inventory.yml` — inventory used by the application and helpers;
- `/etc/fleet-pki/` — internal CA and application TLS material;
- `/etc/nginx/sites-available/fleet` — installer-managed nginx site, when
  nginx setup is selected;
- `install.sh` — admin-node installer;
- `add-host.sh` — managed-host attachment helper.

Keep `.env` files and all private keys private. The CA private key should be
backed up securely and must not be copied to managed hosts.

## Security Notes

- Prefer a proper internal DNS name over an IP address for the application.
- Restrict the web UI and agent-management ports with firewall rules suitable
  for the management network.
- Keep `AGENT_SHARED_TOKEN`, `AGENT_TERMINAL_TOKEN`, `MFA_ENCRYPTION_KEY`, and
  `POSTGRES_PASSWORD` secret.
- Keep `AGENT_SHARED_TOKEN_ALLOW_RUNTIME=false` and
  `AGENT_SHARED_TOKEN_ALLOW_REBIND=false` after agents are enrolled.
- Keep `AGENT_HMAC_REQUIRED=true` except during a controlled legacy-agent
  migration.
- Keep `DB_AUTO_CREATE_TABLES=false` and apply schema changes through Alembic
  migrations in non-development deployments.
- MFA is required for privileged users by default.
- Two-person approval is enabled by default for configured high-risk actions,
  including full package upgrades and security campaigns.
- Browser terminal access is powerful and disabled by default. Enable it only
  when required and restrict TCP port `18080` on managed hosts to the admin
  node.
- Cron jobs are created manually. Review their timezone, next-run time, target
  hosts, and maintenance window before enabling disruptive actions.

Additional deployment guidance is available in
[`docs/security-baseline.md`](security-baseline.md).

## Testing the installer on disposable VMs

Edit the modules under `installer/`. Run `python3 scripts/build-installer.py`
and commit the generated `install.sh`. CI checks that the download matches.

On a dedicated x86-64 KVM host with libvirt, virt-install, cloud-localds,
OpenSSH, Git and qemu-img, supply local trusted qcow2 images. Use an isolated
DHCP network with outbound HTTPS. The default libvirt network is `default`.
Each image needs cloud-init with NoCloud, sudo and an SSH server.
The harness starts one transient VM at a time and uses a separate writable
overlay with an ephemeral, pinned SSH host key.

~~~bash
VM_DISK_DIR=/var/lib/libvirt/images VM_NETWORK=default \
  scripts/test-installer-vms.sh /images/ubuntu.qcow2 /images/rocky.qcow2
~~~

By default the test installs the committed HEAD, reruns the upgrade path,
and reboots the VM. It verifies both containers recover automatically, checks
HTTPS login, the database probe and CA keys, exercises daily recovery and rolls
back. Set `FROM_REF` to a previous commit with `--express` and `--doctor`
support to test a cross-version upgrade. Use `VM_FIRMWARE=bios` for
BIOS-only images. Run from a reviewed checkout. Do not supply production
disks. The harness disables usage reporting on test portals.
