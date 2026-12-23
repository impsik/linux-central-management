# Portal UI regression tests

Run the Selenium suite against a test portal with Brave and a portal account that can see the selected host. The runner uses the existing `selenium-python` installation when available. Other installations need Python, Selenium, pytest, a Chromium-based browser and its compatible driver. With a private CA, install `certutil` and give the runner the CA certificate.

```bash
export GUARDIAN_UI_URL=https://fleet.example.internal
export GUARDIAN_UI_USER=qa-operator
export GUARDIAN_UI_HOST_IP=192.0.2.24
export GUARDIAN_UI_CA=/path/to/fleet-ca.crt
export GUARDIAN_UI_FIXTURE_SSH=qa-admin@192.0.2.24
bash scripts/test-portal-ui.sh
```

The runner prompts for the portal password. An unattended runner can inject `GUARDIAN_UI_PASSWORD` through its environment. Set `GUARDIAN_UI_LOGIN=local` for a local portal account and run once under each role that needs coverage. Use `GUARDIAN_UI_BROWSER` and `GUARDIAN_UI_DRIVER` when selecting browser and driver binaries explicitly. Set `GUARDIAN_UI_CVE` to a CVE with patch history visible to the test account if the default CVE-2026-66046 is absent.

With an Active Directory test account, the suite checks first-submission login in a fresh Brave profile and then in two fresh profiles with overlapping requests. Each profile must receive HTTP 200 on its only AD login request and establish an authenticated session. Local-account runs skip these AD-specific checks.

With `GUARDIAN_UI_PORTAL_SSH`, the suite also starts disposable containers from the running portal image for AD error and recovery checks. The simulated directory rejects the wrong password once and the browser receives HTTP 401. For a persistent connection failure, the lookup succeeds, then both user bind attempts go to a closed port and the browser receives HTTP 502. For a transient connection failure, the first user bind fails at the closed port and the server retry reaches the simulated directory. The browser sends one login request. It receives HTTP 200 and opens a session with the correct password, or receives HTTP 401 with the wrong password. The suite also checks that a successful server retry after LDAP returns `busy` gives the browser HTTP 200 on its only request. These checks use a temporary database and settings inside the fixture.

The suite signs in through the portal and exercises the main navigation, settings, admin access, all host action views and reports. It checks CVE exports, keyboard navigation in Packages, and Hosts filtering, saved views, and maintenance targets. The Hosts tests use isolated inventory records to verify selections across pages and filters, cancel a security update from its preview, verify the scheduled job form and an inventory job’s targets, and check keyboard navigation, Ansible configuration and owner scope in the host actions panel. They also verify that selection and maintenance controls stay usable while scrolling on desktop and narrow layouts. The Automation test creates and cancels a one-host inventory job scheduled a week ahead. The Security test uploads and deletes a temporary public key. Package installation, reboot, firewall changes and rollout are outside this suite.

The maintenance backlog update test supplies a due action in Brave and runs a real update check on the configured online host. It verifies that the agent succeeds and the action disappears from the backlog. The synthetic due action changes only the browser's response during the test, so the test can run with fresh or stale inventory.

The optional SSH fixture creates and removes a uniquely named, unprivileged Linux account for the Lock/Unlock and Console tests. The SSH connection needs a trusted host key, public-key authentication and noninteractive sudo for the fixture commands. The browser performs the lock and unlock and verifies that Console returns to the login prompt after each logout. The test reads the Linux account status over SSH to verify the Lock/Unlock result. With the fixture unset, pytest skips the live Lock/Unlock test. To run the live Console test against an existing test account, provide `GUARDIAN_UI_CONSOLE_USER` and inject `GUARDIAN_UI_CONSOLE_PASSWORD` through the environment.

Set `GUARDIAN_UI_PORTAL_SSH` to the test portal's SSH destination to cover maintenance jobs, restart statuses, scoped roles and selected CVE exports. The fixture uses the test portal's server container to create temporary local accounts and simulated agents, then removes them at teardown. Use `GUARDIAN_UI_PORTAL_COMPOSE_DIR` when the Compose directory differs from `~/linux-central-management/deploy/docker`. The fixture checks that SSH and HTTPS target the same machine. Install Poppler (`pdftotext` and `pdftoppm`) on the test workstation for the selected-download tests.

Results include a text report, JUnit XML and screenshots for UI failures outside credential and terminal tests. The runner prints the report location and exits nonzero if a test fails. Additional pytest arguments work as usual, including `-k user_management` for a focused run.

## Portal performance and CVE synchronization

Run `bash scripts/test-portal-ui.sh -k portal_performance` for the three performance checks. The live test uses an administrator session to check the two CPU and memory readings, the worker quota, the jobs panel and automatic refresh on the deployed Compose portal. Leave the external feed worker enabled.

For scheduling, Brave connects to a temporary copy of the running image on the test portal through the existing SSH fixture. The copy uses a private database and a sample feed in place of vendor downloads. The application scheduler runs in real time. The checks cover saving a daily time in a different time zone, reloading the page, the actual scheduled start and the next day’s run, rejection of an invalid zone, and **Sync now** in interval mode. Allow up to two minutes for the scheduled start. The live portal’s sync schedule is never edited.

## Run the full suite after a test portal update

Install the user service and timer on the Brave workstation. They check the configured test portal about once a minute and run the full suite when its running Compose server container changes and the HTTPS health check succeeds. The first activation tests the current healthy container. An unchanged container keeps its existing report. To repeat the suite for that container with the same reporting and locking, run `bash scripts/test-portal-after-update.sh --rerun` in the configured runner environment.

Create `~/.config/linux-guardian/selenium.env` as a systemd environment file. Set the test variables from the examples above, including both `GUARDIAN_UI_PORTAL_SSH` and `GUARDIAN_UI_FIXTURE_SSH`, and set `GUARDIAN_UI_REPO_DIR` to the workstation checkout. Set `GUARDIAN_UI_PORTAL_COMPOSE_DIR` to the Compose directory on the test portal and `GUARDIAN_UI_BROWSER` to the Brave binary when using a custom installation. The workstation needs noninteractive SSH and sudo for the test fixtures. The password goes in an encrypted systemd user credential.

```bash
install -d -m 0700 ~/.config/linux-guardian
install -d ~/.config/systemd/user
systemd-ask-password -n "Test portal password" |
  systemd-creds encrypt --user --name=portal-password - ~/.config/linux-guardian/portal-password.cred
install -m 0644 deploy/systemd/linux-guardian-selenium.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now linux-guardian-selenium.timer
```

Open `~/.local/state/linux-guardian/selenium/automatic/latest/results.txt` for the latest completed attempt. The same directory contains `junit.xml` and any failure screenshots. Older runs have separate directories with their container IDs. Set `GUARDIAN_UI_DEPLOYMENT_REPORT_DIR` to choose a different report location. A skipped test makes the automatic suite incomplete. The timer runs while the workstation and its systemd user manager are available.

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
