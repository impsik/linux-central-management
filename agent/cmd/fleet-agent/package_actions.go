package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

func runPackageJob(ctx context.Context, client *http.Client, serverURL, token string, job *Job) (string, string, int, string) {
	manager := internal.DetectPackageManager()
	if job.Type == "cve-upgrade" {
		switch manager {
		case "dpkg":
			return runAptCVEUpgrade(ctx, client, serverURL, token, job.CVE, job.Packages)
		case "rpm":
			return internal.UpgradeRPMCVE(ctx, job.CVE, job.Packages)
		default:
			return "", "", 1, "no supported package manager found"
		}
	}
	if job.Type == "dist-upgrade" {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		return runPackageAction(ctx, manager, job.Type, nil)
	}
	return runPackageAction(ctx, manager, strings.TrimPrefix(job.Type, "pkg-"), job.Packages)
}

func runPackageAction(ctx context.Context, manager, action string, packages []string) (string, string, int, string) {
	var frontend, operation string
	var refresh, args []string
	options := []string{"-y"}
	switch manager {
	case "dpkg":
		frontend, refresh = "apt-get", []string{"update"}
		// In the background, keep dpkg's stdout and stderr on separate pipes.
		options = append(options, "-o", "Dpkg::Use-Pty=0")
		switch action {
		case "upgrade":
			args = []string{"install", "--only-upgrade"}
		case "reinstall":
			args = []string{"install", "--reinstall"}
		default:
			args = []string{action}
		}
		operation = strings.Join(args, " ")
	case "rpm":
		frontend = internal.RPMFrontend()
		if frontend == "" {
			return "", "", 1, "dnf or yum is required for RPM package actions"
		}
		refresh = []string{"-y", "makecache"}
		operation = action
		if action == "dist-upgrade" {
			operation = "upgrade"
		}
		args = []string{operation}
	default:
		return "", "", 1, "no supported package manager found"
	}

	fullUpgrade := action == "dist-upgrade"
	if !fullUpgrade && len(packages) == 0 {
		return "", "", 0, ""
	}
	var stdout, stderr bytes.Buffer
	run := func(args []string) error {
		cmd := internal.PackageCommand(ctx, frontend, args...)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		return cmd.Run()
	}
	if action != "remove" {
		if err := run(refresh); err != nil {
			return stdout.String(), stderr.String(), 1, fmt.Sprintf("%s %s failed: %v", frontend, strings.Join(refresh, " "), err)
		}
	}
	args = append(options, args...)
	if !fullUpgrade {
		args = append(append(args, "--"), packages...)
	}
	if err := run(args); err != nil {
		code := 1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
		return stdout.String(), stderr.String(), code, fmt.Sprintf("%s %s failed: %v", frontend, operation, err)
	}
	if fullUpgrade {
		fmt.Fprintf(&stdout, "\n\n[INFO] %s autoremove output:\n", frontend)
		if err := run(append(options, "autoremove")); err != nil {
			fmt.Fprintf(&stderr, "\n[WARN] %s autoremove failed: %v\n", frontend, err)
		}
	}
	return stdout.String(), stderr.String(), 0, ""
}
