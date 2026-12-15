# Patch automation

Start in **Automation → CVE patch policy → Dry run**. Inspect the host list, distribution evidence, exclusions and **Why?** before granting installation access. A preview still queries package metadata. Saving a different policy replaces pending automatic jobs. Manually created schedules and work already running are independent.

## CVSS controls and dry runs

- **Minimum CVSS threshold** is inclusive, accepts tenths from 0 to 10 and defaults to 0 for existing and new policies. At 4.0, a scored finding of 3.7 stays visible as **Below minimum threshold** without an installation time. The floor takes priority over all risk profiles, KEV and EPSS. With a positive floor, a vendor rating without a numeric score goes to manual review or the profile's report-only setting.
- **Immediate CVSS threshold** controls timing for eligible scored findings outside risk profiles. A score equal to this threshold qualifies for immediate installation. If the minimum is higher, it still takes precedence.
- Choose **Use risk levels** to prepare a default profile for hosts without a specific profile. The editable defaults are Critical (9.0–10.0) immediately, High (7.0–8.9) nightly, Medium (4.0–6.9) weekly on Sunday, Low (under 4.0) report only and unrated findings for review. Choose **Edit risk levels** to adjust the existing default. Remove the default profile to use the immediate threshold again. Save to apply the changes.
- In **Dry run**, “Would install” describes a simulated decision. The policy creates no installation jobs. The counts above the table reflect loaded host/CVE pairs matching the search. Select a count to see those rows, then select it again to clear the filter. Review the time column for maintenance restrictions.
- The minimum and dry run only affect this policy. Independent [CVE watches](cve-watchlist.md) and manual schedules can still install software. An update targeting one CVE may also resolve another CVE in the same package.

## Decisions and windows

- A distribution must offer a fixed candidate for an installed package. The advisory feeds supplement that evidence. An absent score is unknown.
- The default threshold of 9 applies to immediate installation. Lower rated findings use the next nightly start. With minimum 0 and vendor-only ratings, Critical is immediate and other ratings are nightly. Unrated findings require review.
- **Risk profiles** override the threshold for numeric scores. Select specific hosts or one fallback profile. A host can belong to one explicit profile. Select the lower bound, action and target hours of each band. Targets are advisory, measured from first observation in the current report series. Resetting the policy or losing a finding resets this clock.
- Weekly actions use the selected weekday and the policy's nightly time and time zone. System maintenance restrictions still apply. Review and report-only actions create no automatic install job. Use Host Inventory for manual review and installation.
- Permanent exclusions accept one CVE per line. **Temporary exceptions** apply to a single host. Record a reason and a future date using browser time. The server records the administrator. The next scan after expiration re-evaluates the finding. Exceptions suppress targeted work. An upgrade of a shared dependency can still fix a related CVE.
- Only hosts approved in Apply mode can receive automatic work. Never use a profile as the approval list. Clearing the last approval pauses automatic scans and installations after saving.

## Verification and staged rollout

Agents from 1.0.3 can combine up to 32 CVEs with the same host, package set and start time. Each member needs independent confirmation. An altered transaction plan stops the group before installation. If verification fails after installation, review the run and history. Re-running a scan does not roll back packages.

From 1.2.0 the scheduled CVE agent checks free space on /, /var and /usr (at least 512 MiB each), package-manager consistency, repository plans, new failed systemd services and affected service restarts. The package manager handles its own transaction locks. The space check is a minimum and does not predict every transaction size. The optional local file `/etc/fleet-agent/patch-health.json` can add a loopback HTTP check and an external backup verification requirement.

```json
{"http_port":8080,"http_path":"/health","max_backup_age_hours":24}
```

Install it as a root-owned file only on hosts that expose the chosen health endpoint. Only 2xx passes, redirects are refused. Configure the backup verifier to touch `/var/lib/fleet-agent/backup-verified` **only after successful verification**. The marker is evidence supplied by that verifier. Omit unused settings. The portal does not create VM snapshots.

**Staged rollout** is optional. It requires updated agents. The first matching agent IDs in sorted order form the canary wave per start time. Later waves wait for earlier jobs, health and reboot confirmation and a configured observation interval. A zero failure allowance stops progression on the first failure. Re-evaluate the cause before rescheduling. Delayed jobs can expire when the original window closes. A concurrency limit of one serializes hosts within a wave. Use separate maintenance times for independent applications.

## Data sources and privacy

### Distribution metadata

Open **Operations Dashboard → Portal performance** as an administrator. The
panel refreshes every five seconds while visible. CPU is expressed per core and
memory is resident process memory. An offline worker has no current readings.
The panel also lists active jobs and shows the last sync result and next start.

The bundled deployment assigns metadata imports to `feed-worker`. It shares the
portal image and uses PostgreSQL, without access to the Docker socket, SSH keys
or enrollment keys. Its default limit is half a core. Set `CVE_WORKER_CPUS` in
`deploy/docker/.env` and run `docker compose up -d` in that directory to change
the limit. The limit covers the worker, not PostgreSQL or the HTTP server.
Standalone installations retain the in-process scheduler.

- **Managed releases only** includes offline hosts. A single feed covers hosts
  with the same supported release. Unknown APT releases are flagged. RPM hosts
  continue to use DNF. Choose **All supported releases** for cross-release queries.
  Inactive feeds stay in the database with their previously imported data.
- The initial default is a five-minute delay (`CVE_SYNC_INITIAL_DELAY_SECONDS`)
  then 12 hours between runs (`CVE_SYNC_INTERVAL_SECONDS`). Alternatively choose
  **Daily at a set time**, an IANA zone such as `Europe/Tallinn`, and **Save schedule**.
  Spring clock gaps shift the start forward. A repeated hour runs only once.
  An overdue sync runs once when the worker returns.
- Use **Sync now** after enrolling a new distribution to avoid waiting for the
  next scheduled run. This action refreshes metadata only. Watchlist checks,
  patch policies, maintenance windows and reboot rules remain independent.
- The first import after migration `20261215_00` builds a persistent fingerprint
  for each release. Unchanged downloads skip parsing when the stored package
  count matches. A failed import keeps the last committed data. Allow temporary
  disk space for both compressed files and extracted references.

Run `docker compose logs feed-worker` for details. Keep `CVE_SYNC_ENABLED=true`
to continue synchronization. The dashboard schedule is stored in PostgreSQL
(migration `20261215_01`) across worker restarts.

### Optional risk signals

Set `POLICY_PUBLIC_FEEDS=true` on the portal server to opt into background enrichment. Recreate the server container after changing environment settings. External providers can see the portal's outbound IP and requested CVE identifiers. The queries contain no hostnames, agent IDs, package inventories or credentials. Disable for disconnected deployments.

- [Red Hat Security Data](https://access.redhat.com/security/data) for verified RPM CVSS v3 scores, [NVD](https://nvd.nist.gov/developers/vulnerabilities) for supplementary primary scores. A numeric distribution score wins.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for known exploitation and [FIRST EPSS](https://api.first.org/epss/) for probability. Missing data is unknown. A missing KEV entry does not imply absence of exploitation.
- Signals are displayed by default when configured. Separate checkboxes and percentage thresholds determine escalation. They only accelerate fixes already eligible for nightly or weekly installation. The existing maintenance restrictions remain in force.
- The background worker processes bounded batches, refreshes the cache after 12 hours and ignores data older than 36 hours. The decision list displays at most 1,000 findings per scan.

## Dashboard and delivery

Administrators see the preceding 24 hours of policy work on Operations Dashboard. **Daily PDF** generates a fresh local report. The trend chart starts with the first snapshot. A daily snapshot runs at or after 07:00 in the policy time zone and covers the previous 24 hours. An offline portal can miss a day. Compliance measures scoped scanned hosts without actionable findings. Unknown coverage is not proof of compliance.

No recipient is enabled by default. Configure only the channels you operate in the portal's server environment. Store webhook URLs outside Git. Failed deliveries are recorded on the dashboard. The sender does not retry automatically.

| Setting | Delivery |
|---|---|
| POLICY_DIGEST_RECIPIENT, POLICY_DIGEST_SMTP | Email with a PDF including host names and recent errors, via a trusted SMTP relay. Remote relays require STARTTLS. |
| POLICY_DIGEST_WEBHOOK | HTTPS endpoint for aggregate JSON |
| POLICY_DIGEST_SLACK | Slack incoming HTTPS webhook for counts |
| POLICY_DIGEST_TEAMS | Use the configured TEAMS_WEBHOOK_URL for counts when true |
| POLICY_DIGEST_SYSLOG | Write aggregate JSON to the local syslog socket. Forward it to SIEM through your logging infrastructure. |

Use the same version of server and agents. Apply the Alembic migration first. Upgrade agents through signed HTTPS releases. Recheck the mode, approved hosts, feed availability and scheduled work before leaving the portal unattended.

## Verifying the APT path

Run `bash tests/apt-transactions.sh` from the checkout on an amd64 Linux development host with Docker, Go, dpkg-deb and dpkg-scanpackages. It downloads Debian 12, 13, forky and sid and Ubuntu 24.04 and 26.04 base images. All package transactions use disposable containers with networking disabled. The fixture supplies two test advisories, packages, a dependency and simulated service status. The actual agent uses APT and dpkg to check holds, install a pinned candidate and verify both fixes. These tests do not exercise a live advisory provider, service restarts or reboots.

Debian matches source names and source versions, including when a binary has a rebuild suffix such as `+b1`. Ubuntu uses binary packages. Sid images sometimes report forky in os-release. At registration, the agent prefers the suite from local Debian APT metadata when it identifies a single rolling suite. With mixed repositories the portal uses the OS codename and the agent verifies each candidate against its actual origin before installation. Ubuntu derivatives can have different package versions and security feeds. Package inventory support alone does not imply full advisory coverage.
