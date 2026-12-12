# Firewall management

[Update the portal and agents](installation.md#update-an-existing-installation) together.
The standard root agent and systemd are required for automatic recovery. Older
agents reject protected actions. Scanning is still available.

## Test access and confirm within 60 seconds

When you add, edit or remove rules, or enable or disable a firewall, each host
saves its configuration and starts an independent local watchdog before applying
the change. Select **Edit** beside a supported rule to change its source, action
and port or service. The two steps of an edit share one backup.

1. Open a **new** connection to the affected service from the intended client.
   An existing SSH session can remain open even if new connections fail.
2. Select **Access works · Keep changes** for that host while the timer is
   running. Wait for the agent to acknowledge the confirmation.
3. If access fails, select **Revert now** or let the timer expire. Closing the
   tab does not confirm the change. The agent starts recovery after 60 seconds
   without confirmation, even when the portal is unreachable. Scan again to
   verify the result after reconnecting.

The agent serializes changes on each host. Avoid concurrent edits from other
tools during the confirmation window. Recovery restores UFW user rules for
both IP families or the affected firewalld zones' services, ports and rich
rules, plus the previous firewall state. Custom runtime configuration outside
these stores can be lost when stopping firewalld. Keep an independent access
path for hosts using custom policies.

## Choose a port or a firewall profile

Use **Rule type → Port** to allow or deny a numeric port and protocol. For
example, to allow TCP port `1122`, select Port, enter `1122` and choose TCP.
The profile field is disabled and is not sent in this mode.

**Firewall profile / service** uses a named profile already defined by the
host's firewall: a UFW application profile or a firewalld service. This is not a
free-form rule description or the name of a systemd service. A profile named
`cockpit` may exist in firewalld but be absent in UFW; in that case UFW reports
that no matching profile exists. Profile mode uses the ports defined by that
profile, rather than a custom port from the form. Profiles must exist on every
selected host. Adding a rule does not start the application or enable an
inactive firewall.

## Enable firewalls across hosts

1. Open **Firewall management** and click **Scan hosts**.
2. Select the hosts to manage, or use **Select all**.
3. Click **Enable selected** and confirm the host list.

Only selected hosts with a supported, inactive firewall are submitted. No port
or service input is needed for activation. The server checks service-management
permission, host visibility and online state again before creating a job.

The agent enables UFW, or starts firewalld and enables it at boot. Existing
firewall rules take effect; application ports need appropriate allow rules.
Results show success and failure counts, host-specific errors, and hosts skipped
because they became unavailable. The table refreshes after the job and keeps host selections. If a job is
still running or its result could not be confirmed, scan again before retrying.

## Disable firewalls across hosts

Scan the hosts, select those with an active firewall, and click **Disable
selected**. The confirmation lists only the hosts whose firewalls will stop.
Inactive hosts are skipped by this action. No port or service input is needed.

The agent runs UFW's disable command, or stops and disables the firewalld service.
It verifies that the selected firewall is inactive before reporting success.
Saved rules remain visible and available for **Enable selected**. Runtime-only
firewalld rules are not saved by disabling and may disappear when it stops. Disabling stops host
firewall protection and turns off its configured automatic startup; it does not
mask firewalld or prevent an administrator or another service from starting it.
The same service-management permissions, host scope, job results and audit trail
apply as for enabling.

## Remove specific rules from one or several hosts

1. Scan hosts and select the host(s) to manage.
2. Click **Remove rules…** to open their rules, grouped by host.
3. Check only the rules to remove and click **Remove selected rules**.
   Unchecked rules and hosts without checked rules remain unchanged. Cancel or
   Escape closes the dialog without submitting a job.

The dialog shows the original rule, including source, direction and IPv6 details,
plus the firewalld zone. Both allow and deny rules can be selected. Port, Service
and Source inputs in the main toolbar are not used for this operation. Removing
SSH or Console allows may interrupt Master access; keep those rules unless that
is intentional. There is a limit of 100 rules per host and 500 per operation.

Agents re-read the rules before deleting and verify the result afterwards. UFW
active rules are removed by exact numbered identity in descending order; a stale
list or unexpected post-deletion state fails with instructions to scan again.
When UFW is inactive, the agent lists saved user rules and removes the exact
saved command. A generic saved rule can represent both IPv4 and IPv6; active
numbered rows represent each separately. Removing saved rules leaves UFW off. Firewalld removes the exact port,
service or rich rule in the displayed zone from runtime and permanent
configuration where present, without a reload affecting unrelated runtime rules.
For inactive firewalld, only permanent configuration is changed.

A failure can leave earlier removals applied. Inspect the per-host error and
rescan before retrying; a successful command that did not remove the selected
rule is not reported as success. Rules edited independently on the node during
an operation can cause it to stop with a verification error.

## Understand saved rules and effective access

Adding Allow or Deny appends a rule; it does not replace opposite rules, reorder
existing UFW rules, start an application, or turn on the firewall. Existing rule
order and policy still determine access. Remove conflicting rules explicitly.
A repeated add reports that the rule is already present. A deletion that cannot
be verified fails rather than claiming that the rule was removed.

Rules can be added or removed while the firewall is off. They are saved for the
next activation and are not enforced until then. Firewalld changes update both
runtime and permanent configuration when active, without a reload that would
discard unrelated runtime rules. The view labels runtime-only and saved entries.
It covers the default firewalld zone's ports, services and rich rules; other
zones and custom policies are not represented as a complete effective ruleset.

The host's individual Firewall view uses the same job/result handling as fleet
management and removes the exact displayed rule, including its source and zone.

## Keep Master access available

Before activating an inactive firewall, the agent discovers the node's SSH
ports, including systemd SSH sockets, and the Console port when Console is
enabled. It prepares inbound TCP allows for those ports from the Master's IP
addresses. UFW rules are placed before ordinary user rules; firewalld rules are
prepared in permanent configuration before its service starts. Existing rules
and zone bindings are retained.

By default, Master addresses come from the node's `FLEET_SERVER_URL`. If that URL
resolves to a reverse proxy or load balancer, or NAT changes the source address,
set `FLEET_MANAGEMENT_IPS` in the node's agent environment to the addresses the
node actually sees for Master SSH and Console connections. It accepts explicit
IPv4/IPv6 addresses separated by commas or whitespace, not subnets. Restart the
agent after changing its environment. This override replaces the addresses
derived from the URL.

Activation stops with an explanation if management access cannot be determined,
both supported firewall managers are installed but inactive, or unsupported
custom rules could override the management exceptions. Resolve the reported
configuration on that node before retrying. Activation does not install a
missing firewall manager or replace a custom network policy.

These exceptions cover Master access. Administrators connecting from other
addresses and applications listening on other ports still need their own allow
rules. Prepared management rules may remain if a later activation step fails;
inspect the job output and firewall configuration before retrying.
