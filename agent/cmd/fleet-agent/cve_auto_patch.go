package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

type cveAutoPatchResult struct {
	PreflightOK       bool         `json:"preflight_ok"`
	HealthOK          bool         `json:"health_ok"`
	VerifiedCVEs      []string     `json:"verified_cves,omitempty"`
	Outcome           string       `json:"outcome"`
	Summary           string       `json:"summary"`
	Manager           string       `json:"manager"`
	Packages          []string     `json:"packages,omitempty"`
	Waiting           []string     `json:"waiting,omitempty"`
	RestartedServices []string     `json:"restarted_services,omitempty"`
	ManualServices    []string     `json:"manual_services,omitempty"`
	InstalledAt       *time.Time   `json:"installed_at,omitempty"`
	RebootCheck       *rebootCheck `json:"reboot_check,omitempty"`
	RebootBootID      string       `json:"reboot_boot_id,omitempty"`
}

func runCVEAutoPatch(ctx context.Context, client *http.Client, serverURL, token, cve string, deadline int64, manager string, related ...string) (cveAutoPatchResult, string, error) {
	return runPatchPlan(ctx, client, serverURL, token, cve, deadline, manager, nil, related...)
}

func runPatchPlan(ctx context.Context, client *http.Client, serverURL, token, cve string, deadline int64, manager string, watch *internal.WatchFeed, related ...string) (result cveAutoPatchResult, transactionLog string, err error) {
	result.Outcome = "no_change"
	result.Manager = manager
	if deadline <= time.Now().Unix() {
		return result, "", errors.New("the scheduled maintenance window expired")
	}
	ctx, cancel := context.WithTimeout(ctx, 38*time.Minute)
	defer cancel()

	if len(related) > 31 {
		return result, "", errors.New("too many related CVEs")
	}
	checks := make(map[string]func() bool)
	expected := 0
	kernelTransaction := false
	var install func() (string, error)
	var verify func() ([]string, error)
	switch result.Manager {
	case "dpkg":
		var plan internal.AptCVEPlan
		if watch != nil {
			var evidence internal.WatchEvidence
			plan, evidence, err = internal.PlanWatchAPT(ctx, watch, cve)
			if err == nil && evidence.State != "available" {
				result.Outcome, result.Summary = "awaiting_fix", "Watch recheck: "+evidence.State
				return result, "", nil
			}
		} else {
			plan, err = internal.PlanAptCVE(ctx, client, serverURL, token, cve)
		}
		if err != nil {
			return result, "", err
		}
		result.Waiting = plan.Waiting
		if !plan.Known {
			result.Outcome, result.Summary = "awaiting_fix", "No CVE data for this distribution release"
			return result, "", nil
		}
		if len(plan.Updates) > 0 {
			for _, id := range related {
				other, err := internal.PlanRelatedAptCVE(ctx, client, serverURL, token, id)
				if err != nil || len(other.Waiting) > 0 || !sameAptTargets(plan.Updates, other.Updates) {
					return result, "", fmt.Errorf("grouped APT plan changed for %s; rescan required", id)
				}
				checks[id] = func() bool {
					names, err := internal.VerifyAptCVE(ctx, other.Updates)
					return err == nil && len(names) == len(other.Updates)
				}
			}
			expected = len(plan.Updates)
			kernelTransaction = slices.ContainsFunc(plan.Updates, internal.AptCVEUpdate.IncludesKernel)
			install = func() (string, error) {
				output, detail, err := installAptCVEUpdates(ctx, plan.Updates, true)
				return output + detail, err
			}
			verify = func() ([]string, error) {
				return internal.VerifyAptCVE(ctx, plan.Updates)
			}
		}
	case "rpm":
		plan, err := internal.PlanRPMCVE(ctx, cve, true)
		if err != nil {
			return result, "", err
		}
		if plan.Status == "unknown" {
			result.Outcome, result.Summary = "awaiting_fix", "No applicable fix reported by enabled RPM repositories"
			return result, "", nil
		}
		if len(plan.Packages) > 0 {
			for _, id := range related {
				other, err := internal.PlanRPMCVE(ctx, id, false)
				if err != nil || !samePackages(plan.Packages, other.Packages) {
					return result, "", fmt.Errorf("grouped RPM plan changed for %s; rescan required", id)
				}
				checks[id] = func() bool {
					current, err := internal.PlanRPMCVE(ctx, id, false)
					return err == nil && current.Status == "fix_installed"
				}
			}
			expected = len(plan.Packages)
			kernelTransaction = watch != nil && internal.KernelAdvisory(plan.Packages)
			install = func() (string, error) {
				output, detail, code, message := internal.UpgradeRPMCVE(ctx, cve, plan.Packages, related...)
				if code != 0 {
					return output + detail, errors.New(message)
				}
				return output + detail, nil
			}
			verify = func() ([]string, error) {
				current, err := internal.PlanRPMCVE(ctx, cve, false)
				if err != nil {
					return nil, err
				}
				if current.Status != "fix_installed" {
					return nil, errors.New("RPM advisory verification did not confirm the fix")
				}
				return plan.Packages, nil
			}
		}
	default:
		return result, "", errors.New("CVE auto-patching is supported on APT and DNF hosts")
	}

	if install == nil {
		result.Summary = "No applicable upgrade"
		if len(result.Waiting) > 0 {
			result.Outcome, result.Summary = "awaiting_fix", "No candidate containing the published fix"
		} else {
			// A later scheduled check can finish restart work left by an earlier patch.
			check := detectRebootNeed(ctx, result.Manager)
			result.RebootCheck = &check
			if stale, scanErr := staleCVEServices(ctx, result.Manager); scanErr == nil {
				for _, unit := range stale {
					if cveServiceRequiresHostReboot(unit) {
						result.ManualServices = append(result.ManualServices, unit)
					}
				}
			}
			markCVERebootRequirement(&result)
		}
		return result, "", nil
	}

	before, scanErr := staleCVEServices(ctx, result.Manager)
	if deadline <= time.Now().Unix() {
		return result, "", errors.New("the scheduled maintenance window expired before installation")
	}
	transactionLog, err = install()
	installedAt := time.Now().UTC()
	check := detectRebootNeed(ctx, result.Manager)
	result.RebootCheck = &check
	if err != nil {
		return result, transactionLog, fmt.Errorf("package transaction failed: %w", err)
	}

	result.Packages, err = verify()
	if err == nil && (strings.Contains(transactionLog, "\n0 upgraded, 0 newly installed, 0 to remove") ||
		strings.Contains(transactionLog, "Nothing to do")) {
		result.Packages = nil
		result.Summary = "Fix already present by the time the package transaction ran"
		return result, transactionLog, nil
	}
	if err != nil || len(result.Packages) == 0 {
		result.Outcome = "unconfirmed"
		result.Summary = "No package change could be confirmed"
		if err == nil {
			err = errors.New(result.Summary)
		}
		return result, transactionLog, err
	}
	result.Outcome, result.Summary = "applied", "CVE fixes installed"
	result.InstalledAt = &installedAt
	if kernelTransaction && len(result.Packages) == expected {
		// Some installations do not provide /run/reboot-required or needs-restarting.
		required := true
		result.RebootCheck.Required = &required
	}
	for _, id := range related {
		if checks[id]() {
			result.VerifiedCVEs = append(result.VerifiedCVEs, id)
		}
	}
	defer func() { markCVERebootRequirement(&result) }()
	if len(result.Waiting) > 0 {
		result.Summary = "Available CVE fixes installed; other affected packages are still waiting for a fix"
	}

	if err = maintainPatchedServices(ctx, &result, before, scanErr); err != nil {
		return result, transactionLog, err
	}
	if len(result.VerifiedCVEs) != len(related) {
		return result, transactionLog, errors.New("some grouped CVEs remain unverified")
	}
	if len(result.Packages) < expected {
		return result, transactionLog, errors.New("some selected packages could not be verified at the fixed version")
	}
	return result, transactionLog, nil
}

func maintainPatchedServices(ctx context.Context, result *cveAutoPatchResult, before []string, scanErr error) error {
	if scanErr != nil {
		return fmt.Errorf("pre-install service scan: %w", scanErr)
	}
	after, err := staleCVEServices(ctx, result.Manager)
	if err != nil {
		return fmt.Errorf("post-install service scan: %w", err)
	}
	result.RestartedServices, result.ManualServices = restartCVEServices(ctx, before, after)
	if len(result.RestartedServices) > 0 {
		remaining, verifyErr := staleCVEServices(ctx, result.Manager)
		if verifyErr != nil {
			return fmt.Errorf("service restart verification failed: %w", verifyErr)
		}
		result.RestartedServices = slices.DeleteFunc(result.RestartedServices, func(unit string) bool {
			if !slices.Contains(remaining, unit) {
				return false
			}
			result.ManualServices = append(result.ManualServices, unit)
			return true
		})
	}

	if len(result.ManualServices) > 0 {
		return fmt.Errorf("host reboot required to restart services: %s", strings.Join(result.ManualServices, ", "))
	}
	return nil
}

func installAptCVEUpdates(ctx context.Context, updates []internal.AptCVEUpdate, listRestarts bool) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	args := []string{"-y", "--only-upgrade", "--no-remove", "-o", "Dpkg::Use-Pty=0", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "--"}
	for _, update := range updates {
		args = append(args, update.Package+"="+update.Version)
	}
	cmd := internal.PackageCommand(ctx, "apt-get", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive")
	if listRestarts {
		cmd.Env = append(cmd.Env, "NEEDRESTART_MODE=l")
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	return string(output), stderr.String(), err
}

func runAptCVEUpgrade(ctx context.Context, client *http.Client, serverURL, token, cve string, packages []string) (string, string, int, string) {
	plan, err := internal.PlanAptCVE(ctx, client, serverURL, token, cve)
	if err != nil {
		return "", "", 1, err.Error()
	}
	var updates []internal.AptCVEUpdate
	for _, update := range plan.Updates {
		if slices.Contains(packages, update.Package) {
			updates = append(updates, update)
		}
	}
	if len(updates) == 0 || len(updates) != len(packages) {
		return "", "", 1, "the selected packages no longer match the available APT fixes; check the CVE again"
	}
	output, stderr, err := installAptCVEUpdates(ctx, updates, false)
	if err != nil {
		return output, stderr, 1, err.Error()
	}
	confirmed, err := internal.VerifyAptCVE(ctx, updates)
	if err != nil {
		return output, stderr, 1, err.Error()
	}
	if len(confirmed) != len(updates) {
		return output, stderr, 1, "some selected packages could not be verified at the fixed version"
	}
	return output, stderr, 0, ""
}

var serviceUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@\\-]*\.service$`)

func staleCVEServices(ctx context.Context, manager string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	switch manager {
	case "dpkg":
		cmd := exec.CommandContext(ctx, "needrestart", "-b")
		output, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		return parseCVEServices(string(output), true), nil
	case "rpm":
		frontend := internal.RPMFrontend()
		if frontend == "" {
			return nil, errors.New("DNF executable not found")
		}
		// RPMFrontend selects dnf, dnf5, or yum. All probe arguments are fixed.
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		cmd := exec.CommandContext(ctx, frontend, "-q", "-C", "needs-restarting", "--services")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		output, err := cmd.Output()
		services := parseCVEServices(string(output), false)
		var exit *exec.ExitError
		// DNF5 exits 1 when it finds services. DNF4 uses exit 0.
		if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1 && len(services) > 0) {
			return nil, fmt.Errorf("%w: %s", err, string(output))
		}
		return services, nil
	default:
		return nil, errors.New("unsupported package manager")
	}
}

func parseCVEServices(output string, needrestart bool) []string {
	var result []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if needrestart {
			value, ok := strings.CutPrefix(line, "NEEDRESTART-SVC:")
			if !ok {
				continue
			}
			line = strings.TrimSpace(value)
		}
		if serviceUnit.MatchString(line) {
			result = append(result, line)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func cveServiceRequiresHostReboot(unit string) bool {
	// Let the system manager stop and start core services in dependency order.
	switch unit {
	case "fleet-agent.service", "dbus.service", "dbus-broker.service", "docker.service", "containerd.service",
		"reboot.service", "shutdown.service", "poweroff.service", "halt.service", "kexec.service",
		"rescue.service", "emergency.service":
		return true
	}
	return strings.HasPrefix(unit, "user@") || strings.HasPrefix(unit, "systemd-")
}

func markCVERebootRequirement(result *cveAutoPatchResult) {
	if len(result.ManualServices) > 0 {
		required := true
		result.RebootCheck = &rebootCheck{Required: &required, CheckedAt: time.Now().UTC()}
	}
	if result.RebootCheck != nil && result.RebootCheck.Required != nil && *result.RebootCheck.Required {
		result.RebootBootID, _ = currentCVEBootID()
	}
}

func restartCVEServices(ctx context.Context, before, after []string) (restarted, manual []string) {
	for _, unit := range after {
		if !serviceUnit.MatchString(unit) || slices.Contains(before, unit) {
			continue
		}
		if cveServiceRequiresHostReboot(unit) {
			manual = append(manual, unit)
			continue
		}
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			restartCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = exec.CommandContext(restartCtx, "systemctl", "try-restart", "--", unit).Run()
			cancel()
			if err == nil {
				err = cveServiceIsActive(ctx, unit)
			}
			if err == nil || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			manual = append(manual, unit)
		} else {
			restarted = append(restarted, unit)
		}
	}
	return restarted, manual
}

func cveAutoPatchEvent(ctx context.Context, client *http.Client, serverURL, token string, job *Job, event JobEvent) JobEvent {
	result, output, err := checkedPatch(ctx, client, serverURL, token, job)
	code := 0
	event.Status = "success"
	if err != nil {
		code = 1
		event.Status, event.Error = "failed", err.Error()
		if result.Outcome == "no_change" {
			result.Outcome = "failed"
		}
	}
	data, _ := json.Marshal(result)
	event.Stdout, event.Stderr, event.ExitCode = string(data), output, &code
	return event
}

func samePackages(a, b []string) bool {
	left, right := slices.Clone(a), slices.Clone(b)
	slices.Sort(left)
	slices.Sort(right)
	return len(left) > 0 && slices.Equal(left, right)
}

func sameAptTargets(a, b []internal.AptCVEUpdate) bool {
	names := func(plan []internal.AptCVEUpdate) []string {
		result := make([]string, 0, len(plan))
		for _, target := range plan {
			result = append(result, target.Package+"="+target.Version)
		}
		return result
	}
	return samePackages(names(a), names(b))
}
