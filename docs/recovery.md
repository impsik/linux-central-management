# Portal disaster recovery

Run the backup on the Docker host. The portal container only reads a status file.
The default job expects PostgreSQL 16, database and owner fleet, the standard PKI
paths and a dedicated restic repository. Do not mix portals in one repository.

1. Install restic and Python 3.11+ on the host. Copy scripts/guardian_backup.py
   and scripts/guardian_restore.py to /usr/local/lib/guardian as root-owned files.
2. Create /etc/guardian-backup with mode 0700. Put a generated restic password
   in password (0600). Keep another copy, the destination credentials and the
   matching Guardian source revision in separate offline escrow. Test access
   without relying on the portal. A lost password makes backups unusable.
3. Put these variables in /etc/guardian-backup/settings (0600). Use absolute paths.

       RESTIC_REPOSITORY=sftp:backup@storage:/data/guardian
       RESTIC_PASSWORD_FILE=/etc/guardian-backup/password
       GUARDIAN_ENV=/opt/linux-central-management/deploy/docker/.env
       GUARDIAN_DB_CONTAINER=docker-db-1

   Configure root SSH with a pinned host key and a dedicated SFTP-only identity.
   GUARDIAN_SFTP optionally specifies a full restic sftp.command. For NFS use
   a directory path plus GUARDIAN_MOUNT pointing to the exact mount point.
   For S3 use s3:https://storage.example/bucket/prefix with AWS_ACCESS_KEY_ID
   and AWS_SECRET_ACCESS_KEY. Use independent storage snapshots or object retention
   against loss of the backup host. A second guest on the same hypervisor is a lab setup.
4. Initialize the repository once. If using GUARDIAN_SFTP add
   -o "sftp.command=$GUARDIAN_SFTP" to direct restic commands.

       set -a
       . /etc/guardian-backup/settings
       set +a
       restic init
       install -d -m755 /var/lib/guardian-recovery
       install -m644 deploy/recovery/guardian-backup.* /etc/systemd/system/
       systemctl daemon-reload
       systemctl enable --now guardian-backup.timer
       systemctl start guardian-backup.service

The nightly job at 00:30 Europe/Tallinn backs up the database, environment,
enrollment and TLS keys, default Ansible credentials and local agent configuration.
It downloads the exact encrypted snapshot, verifies the files, restores the dump
in a disposable network-isolated database and compares the migration revision.
Only then does retention run (last 3 plus 14 daily, 8 weekly, 6 monthly).
Dashboard availability is the last probe, not a continuous connection test.
This does not back up guest application data, external identity providers, playbooks
outside Git, custom file locations, SSH host keys or hypervisor configuration.

## Recover to a clean, isolated host

Keep agents and outbound automation disconnected. Install matching Docker, restic,
Python and source versions, load escrow credentials and retrieve the exact ID with
restic snapshots. Never restore an untrusted repository. Run as root.

    python3 /usr/local/lib/guardian/guardian_backup.py --recover SNAPSHOT_ID /root/recovery

The target must not exist. Rehearsal does not overwrite the live system.
Review the manifest and verify the host and job counts. Restore portal.env to
deploy/docker/.env (0600), pki to /etc/fleet-pki, ansible-ssh to /etc/linux-guardian/
and fleet to /etc/nginx/sites-available/. Preserve ownership and permissions.
Install the local agent separately and re-enroll it if its token is unavailable.
With a **new empty** database volume, from deploy/docker run

    docker compose up -d --wait db
    docker compose exec -T db pg_restore -U fleet -d fleet --no-owner --exit-on-error < /root/recovery/database.dump

Review pending jobs and automation policies before enabling any workers. Start
the matching server and reverse proxy, validate TLS and MFA, check inventory,
then allow one test agent to reconnect before reopening access. Never run two
active portals with the same keys. Protect and remove the plaintext staging
directory after sign-off. Reconfigure the nightly service and verify a new backup.

## Application checks and controlled rollback

Host → **Health checks** shows agent results and snapshot status. An administrator
can run the probes. The portal cannot send target addresses or arbitrary scripts
to the agent. Store this example as /etc/fleet-agent/patch-health.json (root,
0600, root-owned directory, no group or world write).

```json
{
  "checks": [
    {"name":"API","type":"https","target":"internal.example","port":443,"path":"/ready","contains":"ready"},
    {"name":"Certificate","type":"tls","target":"internal.example","port":443,"minimum":14},
    {"name":"Resolver","type":"dns","target":"internal.example"},
    {"name":"Web service","type":"systemd","target":"nginx.service"},
    {"name":"Listen socket","type":"tcp","port":443},
    {"name":"Free space","type":"disk","path":"/var","minimum":10}
  ]
}
```

Select at most 12 checks, each with a unique name. HTTP and HTTPS probes require a
2xx response without redirects. Optional substring matching examines the first
64 KiB. TLS validates the system trust chain and hostname, minimum is days.
Disk minimum is percent available. The postgres and mysql types run SELECT 1
with locally configured Unix socket access and installed clients. The script
type uses a fixed executable basename under /etc/fleet-agent/checks. The directory
and executable must be root-owned and non-writable by others. Use reviewed,
read-only probes that finish in five seconds without background children.
No response bodies or script outputs are included in check results.

The local checks guard package changes and scheduled CVE patches. Direct terminal
commands and Ansible tasks are outside the package dispatcher. A green check
does not guarantee transactional consistency or replace an application backup.

## External snapshot worker

Use only with a tested recovery procedure. Never map the live portal, its database
or the recovery worker to its own restore target. Snapshot reversion loses **all**
changes after snapshot creation. Keep one worker per VM. Start with a disposable,
stateless machine during a maintenance window. Take the VM out of other automation
before enrolling it. Use a separate machine with narrowly scoped hypervisor
permissions. The portal receives no access to the hypervisor or Docker socket.

1. Complete a successful portal recovery rehearsal within the last 36 hours.
   Install agent 1.6.0 and set local checks. Install scripts/guardian_snapshot.py
   and scripts/guardian_worker.py together on the independent management machine.
2. Generate a different token per VM using 32 or more random bytes. Put its
   SHA-256 hex digest (of the exact token string without newline) under the VM's
   agent ID in /var/lib/guardian-recovery/hosts.json on the portal host.
   Use an atomic replacement, root ownership and read access for UID 10001.
   Example shape: `{"node-…":"<64 lowercase hex characters>"}`. This file
   activates the gate. Keep a copy with your recovery configuration and restore
   it **before** restarting automation. An empty object protects no hosts.
3. Save a private configuration on the worker host, readable only by the worker
   account (0600). A probe URL must be a fixed administrator-approved HTTPS
   endpoint with a trusted CA. Use the VM's own endpoint, not a load balancer
   that could return results from a healthy neighbor.

```json
{
  "portal":"https://portal.example",
  "ca":"/etc/guardian-worker/portal-ca.crt",
  "agent_id":"node-…",
  "key":"<unique worker token>",
  "backend":"libvirt",
  "resource":"pilot-vm",
  "workload":"stateless",
  "auto_rollback":true,
  "checks":[{"url":"https://pilot.example/health","contains":"ready","ca":"/etc/guardian-worker/app-ca.crt"}]
}
```

4. Install deploy/recovery/guardian-worker@.service on the worker. Use
   /etc/guardian-worker/pilot.json and start guardian-worker@pilot.service.
   Check the journal, run a small upgrade and verify snapshot creation, guest
   service checks and external verification. Verify rollback in an isolated VM.
5. The worker polls every four seconds. It blocks installation if pre-flight
   fails. It verifies the external checks after package execution. A failure
   with automatic rollback enabled triggers one restore, clock synchronization
   for KVM, a fresh agent check-in and another HTTPS check. The original job
   stays failed after successful rollback. The snapshot is removed after
   verification. With automatic rollback disabled, or on ambiguous restoration,
   review is required. Preserve the snapshot and investigate before allowing
   more protected changes. Administrators can unlock the queue in Health checks
   with **Acknowledge recovery review** after checking the VM. Do not retry a protected job in place. The portal
   notification center displays blocked, restored and review outcomes.

KVM uses libvirt internal snapshots and needs suitable qcow2 disks, a connected
QEMU guest agent and working `virsh domtime DOMAIN --now` (including hwclock
inside the guest). Verify clock synchronization before scheduling. Proxmox qm
and vSphere govc command adapters are experimental and require local tooling
and credentials. ZFS only covers the specified dataset. LVM and Btrfs need
site-specific executable adapters /etc/guardian-worker/lvm or btrfs receiving
the action (create, restore, delete), resource and snapshot name. Storage
adapters and non-stateless machines require application_policy set to true and
a trusted /etc/guardian-worker/application hook accepting resource, snapshot name
and before-/after- action. It must coordinate application backup, quiescing,
mounts, reactivation and consistency verification as appropriate, and fail closed.
Use only snapshot-capable, isolated resources. Never assume a VM snapshot
safely reverses transactions in a distributed database.
