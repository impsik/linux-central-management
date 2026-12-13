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
