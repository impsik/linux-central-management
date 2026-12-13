package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"
)

// No agent job may select a command, argument, host or path. Only the six
// allowlisted verdicts leave the machine, never command output or configuration.
type baselineProbe func(string, ...string) (string, bool)

func verdict(value string, good string, bad ...string) string {
	if value == good {
		return "pass"
	}
	for _, v := range bad {
		if value == v {
			return "fail"
		}
	}
	return "unknown"
}

func baseline(run baselineProbe) map[string]string {
	result := map[string]string{"root_login": "unknown", "ssh_password": "unknown", "firewall": "unknown", "automatic_updates": "unknown"}
	if conf, ok := run("sshd", "-T"); ok {
		for _, line := range strings.Split(conf, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			switch fields[0] {
			case "permitrootlogin":
				result["root_login"] = verdict(fields[1], "no", "yes", "without-password", "prohibit-password", "forced-commands-only")
			case "passwordauthentication":
				result["ssh_password"] = verdict(fields[1], "no", "yes")
			}
		}
	}
	active := func(unit string) string {
		out, ok := run("systemctl", "is-active", unit)
		if !ok && out != "inactive" && out != "failed" {
			return "unknown"
		}
		return verdict(out, "active", "inactive", "failed")
	}
	result["audit"] = active("auditd.service")
	result["time_sync"] = "unknown"
	if sync, ok := run("timedatectl", "show", "--property=NTPSynchronized", "--value"); ok {
		result["time_sync"] = verdict(sync, "yes", "no")
	}
	fw := active("firewalld.service")
	if fw == "pass" {
		result["firewall"] = "pass"
	} else if out, ok := run("ufw", "status"); ok {
		result["firewall"] = verdict(strings.SplitN(out, "\n", 2)[0], "Status: active", "Status: inactive")
	} else if out, ok := run("systemctl", "show", "-p", "LoadState", "--value", "firewalld.service"); ok && out == "loaded" {
		result["firewall"] = fw
	}
	if apt, ok := run("apt-config", "shell", "AUTO", "APT::Periodic::Unattended-Upgrade", "PERIODIC", "APT::Periodic::Enable"); ok {
		result["automatic_updates"] = "fail"
		if !strings.Contains(apt, "PERIODIC='0'") && (strings.Contains(apt, "AUTO='1'") || strings.Contains(apt, "AUTO='always'")) {
			if status, ok := run("dpkg-query", "-W", "-f=${db:Status-Status}", "unattended-upgrades"); ok && status == "installed" {
				result["automatic_updates"] = active("apt-daily-upgrade.timer")
			}
		}
	} else if _, ok := run("rpm", "-q", "rpm"); ok {
		result["automatic_updates"] = "fail"
		for _, unit := range []string{"dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer"} {
			state := active(unit)
			// Generic timers can be configured to download only.
			if state == "pass" && unit == "dnf-automatic-install.timer" {
				result["automatic_updates"] = "pass"
				break
			}
			if state != "fail" {
				result["automatic_updates"] = "unknown"
			}
		}
	}
	return result
}

func baselineReport(parent context.Context, ev JobEvent) JobEvent {
	ctx, cancel := context.WithTimeout(parent, 24*time.Second)
	defer cancel()
	checks := baseline(func(cmd string, args ...string) (string, bool) {
		step, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		c := exec.CommandContext(step, cmd, args...)
		c.Env = []string{"LC_ALL=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
		out, err := c.Output()
		return strings.TrimSpace(string(out)), err == nil
	})
	b, _ := json.Marshal(checks)
	ev.Status = "success"
	ev.Stdout = string(b)
	return ev
}
