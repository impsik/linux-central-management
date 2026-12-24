# Portal UI regression tests

The Brave runner creates a new local lab for each run. Its internal Docker bridge connects a clean PostgreSQL 16 database, the server, a feed worker and three temporary KVM guests. The guests have no default route. The portal uses a per-run certificate authority, an MFA administrator and its own agent credentials. No deployment volumes are attached. Telemetry is off. Console, account management and Ansible use real agents on the guests. The Ansible user is separate from the setup account and has no sudo privileges.

The runner requires Linux x86-64, a local Docker daemon, system libvirt with KVM and UEFI firmware, virsh, qemu-img, cloud-localds, OpenSSL, OpenSSH, certutil, Poppler tools, Brave, a compatible driver, Python 3.10+, pytest and Selenium. Allow at least 3 GiB of RAM for the guests plus room for Brave and the containers. Provide **clean standalone qcow2 cloud images** with cloud-init, systemd and SSH. Use trusted OS images only. The workstation run used Ubuntu 24.04 and Rocky Linux 9. The Ubuntu guests use a local empty APT repository to test the refresh workflow offline. These tests do not check vendor repository availability.

## Manual run

Build the image from the repository root or use a trusted local server image.

```bash
docker pull postgres:16
docker build -f server/Dockerfile -t guardian-ui:local .
export GUARDIAN_UI_IMAGE=guardian-ui:local
export GUARDIAN_UI_UBUNTU_IMAGE=/path/to/ubuntu-cloud.qcow2
export GUARDIAN_UI_RPM_IMAGE=/path/to/rocky-cloud.qcow2
bash scripts/test-portal-ui.sh
```

The runner uses `~/.local/bin/selenium-python` if available. Override it with `GUARDIAN_UI_PYTHON`. Use `GUARDIAN_UI_BROWSER` and `GUARDIAN_UI_DRIVER` for alternative binary locations. Pass pytest arguments such as `-k user_management` for a focused run.

The lab generates the login, test targets, SSH keys and certificates. Direct pytest execution without the lab fails before fixtures can create accounts or insert data. The runner tears down the VMs, containers, network and temporary files on normal exit and handled failures. A workstation crash or SIGKILL can prevent cleanup. Check the run's network ID in `lab.json` before inspecting leftover objects. Never use a global Docker or VM cleanup command.

The AD tests use a simulated directory inside a disposable server, including concurrent first logins, HTTP 401 and 502 errors, and LDAP retries. Feed synchronization, CVE visibility and reboot scenarios have their own short-lived databases. The performance test measures the lab server and worker. The scheduler checks use a sample feed and can wait up to two minutes for the next run.

## Run automatically after deployment

The workstation timer checks the running Compose server container and the deployment's HTTPS health endpoint. A new container triggers the suite. The runner compares the server image configuration and layer digests with its local cache. If needed, it transfers the immutable server image over SSH. It never uses the deployed portal for Selenium logins, agent jobs or fixture setup.

Create `~/.config/linux-guardian/selenium.env` with absolute paths and the following settings. The SSH account needs noninteractive access to the relevant Compose status, Docker inspect and image save commands and the read-only post-run check described below. Keep SSH host verification enabled. Set `GUARDIAN_UI_CA` for a private deployment CA. An optional `GUARDIAN_UI_IMAGE` supplies an existing local image if its fingerprint matches the deployment.

```ini
GUARDIAN_UI_REPO_DIR=/path/to/linux-central-management
GUARDIAN_UI_URL=https://fleet.example.internal
GUARDIAN_UI_CA=/path/to/fleet-ca.crt
GUARDIAN_UI_PORTAL_SSH=observer@fleet.example.internal
GUARDIAN_UI_PORTAL_COMPOSE_DIR=/path/to/linux-central-management/deploy/docker
GUARDIAN_UI_UBUNTU_IMAGE=/path/to/ubuntu-cloud.qcow2
GUARDIAN_UI_RPM_IMAGE=/path/to/rocky-cloud.qcow2
```

Remove legacy portal-password and TOTP credential overrides from the test service. The timer only needs the deployment settings above.

```bash
install -d ~/.config/systemd/user
install -m 0644 deploy/systemd/linux-guardian-selenium.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now linux-guardian-selenium.timer
```

Use `bash scripts/test-portal-after-update.sh --rerun` in the configured environment to repeat the run. The same lock prevents parallel deployment checks. The latest completed results are in `~/.local/state/linux-guardian/selenium/automatic/latest/` by default. See `results.txt`, `junit.xml`, `lab.json` and `ansible-access.txt`. A failed, missing or skipped test prevents a successful full report. The configuration variable `GUARDIAN_UI_DEPLOYMENT_REPORT_DIR` changes the report directory.

### Deployment isolation check

After the lab exits, even when a browser test fails, the automatic runner runs
`scripts/portal_isolation.py` in the original server container using
`docker exec -i <container-id> python -I -B - --probe`. Only run the automatic
service from a trusted checkout. Its SSH account needs permission for this
command. The standalone lab command does not access the deployment.

Install `defusedxml` for the workstation’s `python3` interpreter (for example,
`python3-defusedxml` on Debian or Ubuntu). The runner rejects DTDs and XML
entities when reading the JUnit report.

The check uses the portal's configured PostgreSQL connection in a read-only
transaction. It checks for case-insensitive `gqa` prefixes in identity fields,
historical snapshots, jobs and their output, notifications, reports and both
audit tables. The probe returns only per-table counts in `portal-isolation.json`.
Matching rows fail the check. It never deletes records. If access fails or
counts are incomplete, the run fails with a verification error.

The final JUnit case `deployment.test_portal_has_no_gqa_records_after_teardown`
is separate from the 105 required browser tests. A full run therefore reports
at least 106 cases. See `results.txt` for the data and audit totals.

## CVE policy scenarios

The automatic runner expects at least 105 browser test cases and rejects skipped tests. Update the minimum in `scripts/portal_isolation.py` when the suite grows.

Run `bash scripts/test-portal-ui.sh -k test_cve_patch_policy` to check the policy UI. The dry-run and scheduling scenarios pass sample RPM advisories through the portal planner in disposable databases. Warning and progress scenarios use synthetic job history. They do not require a specific enrolled host, recent installations or pending jobs on the deployed portal.

## Reboot windows

Run `bash scripts/test-portal-ui.sh -k reboot_windows` on the configured Brave workstation.
The tests use disposable portal instances and a synthetic pending kernel patch. They check
team selection, cancellation, explicit immediate permission, postponement and rescheduling.
Two simulated hosts exercise bulk confirmation, reboot probes and dispatch at the next
window. The tests advance the scheduler clock and submit agent events to check boot
and service verification. A separate case checks that immediate permission applies
only after a new critical fix.
No automatic browser test should restart a live server. For an approved live check, use a
test host with a pending verified patch, select only that host and name services known to
be active. Compare boot ID and kernel before and after the window, confirm service health
in **Scheduled reboots**, and restore the original reboot schedule.
