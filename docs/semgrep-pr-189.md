# Semgrep review for PR #189

The [baseline scan](https://github.com/impsik/linux-central-management/actions/runs/47408149188/job/145304120329)
reported 43 matches on `ef508fa`. File locations below refer to that revision.
Four matches led to security changes. The other 39 were false positives for
the reported risks, including one numeric parse that was simplified.

## Confirmed security issues

| Baseline location | Issue | Resolution |
| --- | --- | --- |
| `agent/cmd/fleet-agent/main.go:1923` | Package detail requests could pass a user-controlled option to the package manager. | Validate the package operand at the portal and agent. End option processing on RPM and DNF lookups. |
| `agent/internal/terminal.go:237` | The optional SSH Console backend disabled SSH host authentication. | Require a trusted host key and pass the username and target as separate SSH operands. The default local-login backend uses PAM. |
| `server/Dockerfile:35` | Uvicorn and migrations ran as root with host directory mounts. | Run both as UID and GID 10001, remove Compose capabilities, deny privilege escalation, and give the service restricted access to enrollment and Ansible directories. |
| `server/app/templates/fleet-phase3.js:88` | Version patterns were compiled as arbitrary regular expressions, with incorrect wildcard translation. | Match literal characters, `*` and `?` directly, without compiling a regular expression. |

## False positives

The Go rule flags dynamically selected executable arguments without proving a
path from remote input to the executable. The normal system tools in this table
are resolved from fixed names or paths through the installed service's local
environment. None of these 16 matches chooses a program from a job payload.

| Baseline location | Matches | Reason |
| --- | ---: | --- |
| `agent/cmd/fleet-agent/cve_auto_patch.go:216` | 1 | Fixed RPM frontends and constant service-restart probe arguments. |
| `agent/cmd/fleet-agent/firewall_enable.go:38` | 1 | Callers select firewall and discovery tools in code. Rule operands come from parsed IP addresses and ports or validated zone names. |
| `agent/cmd/fleet-agent/main.go:1219,2180,2231` | 3 | Cleanup selects programs and the two shell scripts in code. Advisory and update checks choose a known RPM frontend and fixed subcommands and flags. |
| `agent/cmd/fleet-agent/reboot_status.go:47` | 1 | Fixed RPM frontends and constant reboot probe arguments. |
| `agent/internal/cve.go:271` | 1 | Fixed RPM frontends and a regex-checked CVE ID passed as one option value. |
| `agent/internal/cve_debian_rolling.go:112` | 1 | Both callers select `apt-cache` in code. Package operands on this path come from validated installed package names and APT metadata. |
| `agent/internal/package_history_rpm.go:255,308` | 2 | Fixed RPM frontends and Python paths. The Python script is a constant and history IDs are parsed as positive integers before being passed as arguments. |
| `agent/internal/package_manager.go:50,59` | 2 | Callers select `apt-get` or a known RPM frontend. Package operations separate package operands from flags. The version probe uses a fixed flag. |
| `agent/internal/terminal.go:153,164,166,216` | 4 | Console resolves fixed local utilities. Its optional agetty login helper points to the installed agent executable. Local login and hostname discovery use fixed arguments. |
| `server/app/routers/ui.py:25` | 1 | The helper builds a same-origin redirect Location using a constant path and URL-encoded query parameter. There is no HTML rendering at this sink. |
| `server/app/static/js/xterm.js:1` | 1 | The flagged interpolation constructs an ANSI terminal response consumed by `triggerDataEvent`. It never constructs HTML. Verified the bundle bytes against the upstream xterm 5.3.0 npm tarball before adding the annotation. CI verifies the annotated asset's checksum. |
| `server/app/templates/fleet-firewall-management-ui.js:4` | 4 | The encoder replaces every occurrence of all five HTML syntax characters, with ampersand encoded first. The flagged intermediate calls are part of the same chain used for HTML text and quoted attributes. |
| `server/app/templates/fleet-phase3.js:5` | 4 | Same complete HTML text and quoted-attribute encoder. |
| `server/app/templates/fleet-reports-ui.js:4` | 4 | Same complete HTML text and quoted-attribute encoder. |
| `server/app/templates/fleet-service-management-ui.js:4` | 4 | Same complete HTML text and quoted-attribute encoder. |
| `server/app/templates/fleet-user-management-ui.js:4` | 4 | Same complete HTML text and quoted-attribute encoder. |
| `server/app/templates/fleet-phase3-modals.js:302` | 1 | The value is converted to a number and clamped for a chart. The raw display string goes through the HTML encoder. The parser now trims precisely one trailing percent sign. |

Exceptions use rule-specific annotations at the reviewed locations. The two
remediated Go calls still match the generic dynamic-command rule and are
annotated with their new validation. CI fails on a remaining unsuppressed
Semgrep match.
