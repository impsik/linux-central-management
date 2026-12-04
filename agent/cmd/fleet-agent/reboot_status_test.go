package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRebootHintFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reboot-required")
	if result := rebootHintFromFile(path); result == nil || *result {
		t.Fatal("missing hint should report that a reboot is not required")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if result := rebootHintFromFile(path); result == nil || !*result {
		t.Fatal("present hint should require a reboot")
	}
}

func TestRPMRebootProbe(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	for _, test := range []struct {
		name, output string
		exit         string
		want         *bool
	}{
		{"required", "Reboot is required to fully utilize these updates.", "1", boolPointer(true)},
		{"not required", "Reboot should not be necessary.", "0", boolPointer(false)},
		{"missing plugin", "No such command: needs-restarting", "1", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			script := "#!/bin/sh\nprintf '%s\\n' '" + test.output + "'\nexit " + test.exit + "\n"
			if err := os.WriteFile(filepath.Join(bin, "dnf"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			result := detectRebootNeed(context.Background(), "rpm")
			if result.CheckedAt.IsZero() {
				t.Fatal("expected a check timestamp")
			}
			if (result.Required == nil) != (test.want == nil) || (test.want != nil && *result.Required != *test.want) {
				t.Fatalf("unexpected reboot requirement: %v", result.Required)
			}
		})
	}
}

func boolPointer(value bool) *bool { return &value }
