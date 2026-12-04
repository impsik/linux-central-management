package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

type rebootCheck struct {
	Required  *bool     `json:"reboot_required"`
	CheckedAt time.Time `json:"checked_at"`
}

func detectRebootNeed(ctx context.Context, manager string) rebootCheck {
	check := rebootCheck{CheckedAt: time.Now().UTC()}
	switch manager {
	case "dpkg":
		check.Required = rebootHintFromFile("/run/reboot-required")
		if check.Required != nil && !*check.Required {
			// Debian can signal a new kernel through needrestart without a marker file.
			probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(probeCtx, "needrestart", "-b", "-k")
			if output, err := cmd.Output(); err == nil {
				for _, line := range strings.Split(string(output), "\n") {
					if line == "NEEDRESTART-KSTA: 2" || line == "NEEDRESTART-KSTA: 3" ||
						line == "NEEDRESTART-UCSTA: 2" {
						required := true
						check.Required = &required
						break
					}
				}
			}
		}
	case "rpm":
		frontend := internal.RPMFrontend()
		if frontend == "" {
			return check
		}
		probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// RPMFrontend selects dnf, dnf5, or yum. All probe arguments are fixed.
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		cmd := exec.CommandContext(probeCtx, frontend, "-C", "needs-restarting", "-r")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		output, err := cmd.CombinedOutput()
		if probeCtx.Err() == nil {
			check.Required = rpmRebootHint(output, err)
		}
	}
	return check
}

func rebootHintFromFile(path string) *bool {
	_, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil
	}
	required := err == nil
	return &required
}

func rpmRebootHint(output []byte, err error) *bool {
	if err == nil {
		required := false
		return &required
	}
	var exit *exec.ExitError
	// DNF also returns 1 for plugin errors. Accept a positive hint only when the
	// plugin confirms it, so a missing plugin or broken RPM database stays unknown.
	if errors.As(err, &exit) && exit.ExitCode() == 1 && strings.Contains(string(output), "Reboot is required") {
		required := true
		return &required
	}
	return nil
}
