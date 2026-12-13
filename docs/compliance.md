# Linux Guardian compliance checks

Open **Tools → Compliance**. Administrators can scan online hosts immediately or
enable a schedule. Other users see only hosts in their existing scope. The six
checks report configuration signals. They do not certify compliance with a
benchmark or change configuration, packages, services or reboot policy.

## Reading the results

| Check | What counts as a pass |
| --- | --- |
| SSH root login | The default configuration from `sshd -T` has PermitRootLogin set to no. |
| SSH password authentication | PasswordAuthentication is no in the same output. User-specific Match conditions and keyboard-interactive access are outside this check. |
| Firewall | firewalld reports active or UFW reports active. Rules and alternative backends are outside this check. |
| Automatic installation | On APT, unattended-upgrades is installed, periodic upgrades are configured for 1 or always, periodic tasks are not explicitly disabled with 0, and the upgrade timer is active. On RPM, the dedicated DNF install timer is active. A generic active DNF timer alone gives an unknown result. |
| Audit | auditd.service is active. |
| Time | timedatectl reports the clock synchronized. |

The score counts only passes. An exception suppresses an alert for one host
and one check for 1–90 days. The failure and reason remain in the admin view.
Give a non-sensitive reason when granting or revoking. The action is audited.
A failed scan or a sample at least 36 hours old makes current results unknown.
A change compares the last two successful samples. Daily history uses the last
successful sample per scanned host per UTC day in the preceding 30 days.
Old observations are pruned on later scans. Normal job logs have their own
retention rules.

## Operating the monitor

Automatic scans are off on installation. Choose hourly, 6, 12 or 24 hours
and save. The first run is due immediately. The portal checks every 30 seconds,
skips offline hosts, agents below 1.7.0 and pending checks, and advances the
next run from the actual dispatch time. Turning it off leaves in-flight jobs
alone. Dashboard notifications cover failed checks, failed scans and overdue
samples. A machine never scanned has no overdue sample. Check **Unknown**
for coverage gaps. These schedules are independent of CVE patch policy.

## Audit exports

Administrators can select local dates for up to 32 days and 10,000 combined
audit and OIDC events. The export excludes raw event payloads and includes
account names, target identifiers and exception reasons. Protect the downloads.
The ZIP contains those events, a **current** fleet report, a manifest with
SHA-256 digests and its Ed25519 signature. The date range applies to events only.
The signature authenticates the exported bytes. It cannot prove the original
records were complete or unchanged before export.

Obtain the trusted public key from the administrator separately. With Python
and the project's cryptography dependency installed, verify offline with

```sh
python3 scripts/verify-evidence.py guardian-evidence.zip evidence-signing.pub
```

## Upgrade from 1.6

Back up PostgreSQL and portal keys before updating. The standard installer
creates a dedicated evidence-signing.key and evidence-signing.pub in the
enrollment PKI directory. For an existing Docker deployment without that key,
run the following as root in the host's FLEET_ENROLLMENT_PKI_DIR. Keep the
private key out of source control and preserve the public key for old reports.

```sh
set -eu
umask 077
test ! -e evidence-signing.key
openssl genpkey -algorithm ED25519 -out evidence-signing.key
chgrp 10001 evidence-signing.key
chmod 0640 evidence-signing.key
openssl pkey -in evidence-signing.key -pubout -out evidence-signing.pub
chmod 0644 evidence-signing.pub
```

Upgrade the server and apply Alembic through 20261213_04. Upgrade agents
through the signed HTTPS workflow before activating the schedule. If the
evidence key is unavailable, signed downloads fail closed. JSONL remains
available. Before rollback disable automatic scans and export evidence.
Downgrading to 20261213_01 discards scan history, exceptions and the schedule.
Restore a verified database backup if those records need to be recovered.
