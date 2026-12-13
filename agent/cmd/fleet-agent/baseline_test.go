package main

import (
	"strings"
	"testing"
)

func TestSecurityBaseline(t *testing.T) {
	for _, apt := range []bool{false, true} {
		got := baseline(func(cmd string, args ...string) (string, bool) {
			switch cmd {
			case "sshd":
				return "permitrootlogin prohibit-password\npasswordauthentication no\nhostkey <redacted>", true
			case "timedatectl":
				return "yes", true
			case "ufw":
				return "Status: inactive", apt
			case "apt-config":
				return "AUTO='1'", apt
			case "dpkg-query":
				return "installed", apt
			case "rpm":
				return "rpm", !apt
			case "systemctl":
				if apt && strings.Contains(args[len(args)-1], "firewalld") {
					return "inactive", false
				}
				return "active", true
			}
			return "", false
		})
		if len(got) != 6 || got["root_login"] != "fail" || got["ssh_password"] != "pass" || got["automatic_updates"] != "pass" || (got["firewall"] == "fail") != apt {
			t.Fatal(got)
		}
	}
	for _, v := range baseline(func(string, ...string) (string, bool) { return "", false }) {
		if v != "unknown" {
			t.Fatal(v)
		}
	}
}
