# Automatic update management

Upgrade the portal and agents to 2.9.3 or later. Signed per-agent HTTPS reports
describe the last observed timer state and installation settings. In **Hosts**,
select one or more machines, open **Update management**, review all listed
targets (including selections hidden by filters), choose a mode and confirm.
With no selection the dialog shows all visible hosts. Only admins can save changes.

| Mode | Native installation | Guardian package jobs |
| --- | --- | --- |
| Original settings | Unmodified | Existing policies, watches and manual actions remain in effect |
| OS managed | Uses current OS settings | Blocks automatic jobs, permits manual package jobs |
| Guardian managed | Temporarily skips supported scheduled installers when covered | Uses the existing Apply policy, exceptions and schedules |
| Monitoring only | Uses current OS settings | Blocks automatic and manual package jobs. Inventory and checks continue |

**Restore original settings** removes the mode restriction and releases any active
hold. Neither OS managed nor restore installs a missing updater, enables a disabled
timer or overwrites administrator files. Existing jobs in progress can finish.
These controls govern Guardian package jobs. They do not restrict independent
administrators, interactive shell commands, Ansible, custom cron scripts or
third-party management tools.

## Before handing over installation

Check that the policy covers your required advisories. A CVE policy with a
minimum score or exceptions can patch fewer packages than the OS would.
The dashboard warns when an active native installer overlaps with an Apply
policy or an installation watch. It also warns if neither a native installer
nor a healthy general Apply policy covers the host. Individual watches and
manual schedules can still cover specific fixes. A watch alone does not qualify as replacement
coverage. Save an Apply policy for the host and wait for a successful scan.
Dry run, stale evidence, an inactive policy owner, missing approval, a failed
repository check and report-only profiles prevent handover. A blocked target
rejects the entire request. Review per-host status after saving.

## Detection and recovery

Agents check APT periodic settings, unattended-upgrade availability and
apt-daily-upgrade.timer. DNF automatic install timers, generic timers with
apply_updates, DNF5 defaults and host overrides are distinguished from
download, notification and metadata refresh timers.

Agents report about once a minute. With healthy coverage, root agents place
a short-lived ExecCondition in the installing service's runtime drop-in
directory under /run/systemd/system. APT metadata refresh and DNF makecache
are independent. No permanent timer or repository files are changed. A
timer can therefore remain active while the installation service is paused.
The next successful report releases the hold if coverage is lost. After
ten minutes without renewal the condition allows subsequent OS runs even
if the portal or agent is offline. Reboot clears runtime drop-ins. A skipped
run is not replayed. A new valid check can renew the hold.

To hand a machine back, select Restore original settings before removing it.
Wait for the agent to confirm and check Timer details. On a disconnected
host the last lease expires locally. Changes appear in the audit log under
`updates.mode`.
