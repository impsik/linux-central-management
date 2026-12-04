package main

import (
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
	switch manager {
	case "dpkg":
		frontend, refresh = "apt-get", []string{"update"}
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
	var output []byte
	if action != "remove" {
		var err error
		output, err = internal.PackageCommand(ctx, frontend, refresh...).CombinedOutput()
		if err != nil {
			return string(output), "", 1, fmt.Sprintf("%s %s failed: %v", frontend, strings.Join(refresh, " "), err)
		}
	}
	args = append([]string{"-y"}, args...)
	if !fullUpgrade {
		args = append(append(args, "--"), packages...)
	}
	out, err := internal.PackageCommand(ctx, frontend, args...).CombinedOutput()
	output = append(output, out...)
	if err != nil {
		code := 1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
		return string(output), "", code, fmt.Sprintf("%s %s failed: %v", frontend, operation, err)
	}
	if fullUpgrade {
		out, err := internal.PackageCommand(ctx, frontend, "-y", "autoremove").CombinedOutput()
		if err != nil {
			output = fmt.Appendf(output, "\n\n[WARN] %s autoremove failed: %v\n", frontend, err)
		} else {
			output = fmt.Appendf(output, "\n\n[INFO] %s autoremove output:\n", frontend)
		}
		output = append(output, out...)
	}
	return string(output), "", 0, ""
}
