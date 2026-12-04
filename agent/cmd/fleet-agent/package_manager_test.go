package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageActionsUseNativeCommands(t *testing.T) {
	bin := t.TempDir()
	for name, body := range map[string]string{
		"rpm":     "exit 0",
		"dnf":     "printf 'dnf %s\\n' \"$*\"",
		"apt-get": "printf 'apt-get %s\\n' \"$*\"",
		"sudo":    "shift; exec \"$@\"",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	for _, tt := range []struct{ manager, action, want string }{
		{"rpm", "upgrade", "dnf -y makecache\ndnf -y upgrade -- bind-libs.x86_64\n"},
		{"rpm", "install", "dnf -y makecache\ndnf -y install -- bind-libs.x86_64\n"},
		{"rpm", "reinstall", "dnf -y makecache\ndnf -y reinstall -- bind-libs.x86_64\n"},
		{"rpm", "remove", "dnf -y remove -- bind-libs.x86_64\n"},
		{"dpkg", "upgrade", "apt-get update\napt-get -y install --only-upgrade -- bash:amd64\n"},
		{"dpkg", "install", "apt-get update\napt-get -y install -- bash:amd64\n"},
		{"dpkg", "reinstall", "apt-get update\napt-get -y install --reinstall -- bash:amd64\n"},
		{"dpkg", "remove", "apt-get -y remove -- bash:amd64\n"},
	} {
		t.Run(tt.manager+"/"+tt.action, func(t *testing.T) {
			pkg := "bash:amd64"
			if tt.manager == "rpm" {
				pkg = "bind-libs.x86_64"
			}
			out, _, code, err := runPackageAction(context.Background(), tt.manager, tt.action, []string{pkg})
			if code != 0 || out != tt.want {
				t.Fatalf("unexpected package command: %q, exit %d, error %s", out, code, err)
			}
		})
	}

	for _, manager := range []string{"dpkg", "rpm"} {
		out, _, code, err := runPackageAction(context.Background(), manager, "dist-upgrade", nil)
		frontend, upgrade := "apt-get", "dist-upgrade"
		if manager == "rpm" {
			frontend, upgrade = "dnf", "upgrade"
		}
		if code != 0 || !strings.Contains(out, frontend+" -y "+upgrade+"\n") ||
			!strings.Contains(out, frontend+" -y autoremove\n") {
			t.Fatalf("unexpected full upgrade: %q, exit %d, error %s", out, code, err)
		}
	}
}
