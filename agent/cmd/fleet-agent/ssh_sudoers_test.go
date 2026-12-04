package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestrictedSudoersRequiresExactArguments(t *testing.T) {
	rule := fleetSudoersRule("operator", "B")
	commands, ok := strings.CutPrefix(strings.TrimSpace(rule), "operator ALL=(root) NOPASSWD: NOSETENV: ")
	if !ok {
		t.Fatalf("unexpected policy prefix in %q", rule)
	}
	for _, command := range strings.Split(commands, ", ") {
		_, args, ok := strings.Cut(command, " ")
		if !ok || (args != "update" && args != "makecache" && args != "reboot") {
			t.Fatalf("unexpected rule command %q", command)
		}
	}
	for _, username := range []string{"ALL", "root", "-operator", "ops team"} {
		if validFleetSSHUsername(username) {
			t.Fatalf("accepted reserved or invalid username %q", username)
		}
	}
}

func TestMigrateRestrictedSudoersOnlyReplacesLegacyRule(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/visudo"); os.IsNotExist(err) {
		t.Skip("visudo is unavailable")
	}
	dir := t.TempDir()
	legacy := fleetSudoersPath(dir, "operator")
	custom := fleetSudoersPath(dir, "custom")
	full := fleetSudoersPath(dir, "admin")
	backup := filepath.Join(dir, "fleet-operator.bak")
	for name, content := range map[string]string{
		legacy: "operator" + legacyRestricted,
		custom: "custom" + legacyRestricted + "# customized\n",
		full:   fleetSudoersRule("admin", "A"),
		backup: "operator" + legacyRestricted,
	} {
		if err := os.WriteFile(name, []byte(content), 0440); err != nil {
			t.Fatal(err)
		}
	}
	link := fleetSudoersPath(dir, "link")
	if err := os.Symlink(legacy, link); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := migrateRestrictedSudoers(context.Background(), dir); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		legacy: fleetSudoersRule("operator", "B"),
		custom: "custom" + legacyRestricted + "# customized\n",
		full:   fleetSudoersRule("admin", "A"),
		backup: "operator" + legacyRestricted,
	} {
		data, err := os.ReadFile(name)
		if err != nil || string(data) != want {
			t.Fatalf("%s: got %q, err=%v", name, data, err)
		}
	}
	if target, err := os.Readlink(link); err != nil || target != legacy {
		t.Fatalf("symlink changed: target=%q, err=%v", target, err)
	}
	info, err := os.Stat(legacy)
	if err != nil || info.Mode().Perm() != 0440 {
		t.Fatalf("unexpected migrated rule mode: %v, err=%v", info, err)
	}
}
