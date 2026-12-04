package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

type autoremovePlan struct {
	Manager     string `json:"manager"`
	Count       int    `json:"count"`
	Plan        string `json:"plan"`
	Fingerprint string `json:"fingerprint"`
}

var (
	aptRemovalTotal  = regexp.MustCompile(`(?m)^0 upgraded, 0 newly installed, ([0-9]+) to remove and [0-9]+ not upgraded\.$`)
	aptRemovalLine   = regexp.MustCompile(`(?m)^[ \t]+[A-Za-z0-9][A-Za-z0-9+.:_-]* \([^)\r\n]+\)$`)
	dnfRemovalStart  = regexp.MustCompile(`(?m)^[ \t]*Removing(?: unused dependencies| dependent packages)?:[ \t]*$`)
	dnfSummary       = regexp.MustCompile(`(?m)^Transaction Summary:?[ \t]*$`)
	dnfRemovalTotal  = regexp.MustCompile(`(?mi)^[ \t]*(?:Remove |Removing:)[ \t]*([0-9]+)[ \t]+packages?[ \t]*$`)
	autoremovePrompt = regexp.MustCompile(`(?m)^(?:Do you want to continue\? \[[Yy]/[Nn]\]|Is this ok \[[Yy]/[Nn]\]:)[ \t]*$`)
)

func parseAutoremovePlan(manager, output string) (autoremovePlan, error) {
	plan := autoremovePlan{Manager: manager}
	output = strings.ReplaceAll(output, "\r\n", "\n")
	if manager == "apt" {
		const header = "The following packages will be REMOVED:"
		total := aptRemovalTotal.FindStringSubmatchIndex(output)
		if total == nil {
			return plan, errors.New("APT did not report a removal-only transaction")
		}
		count, err := strconv.Atoi(output[total[2]:total[3]])
		if err != nil {
			return plan, err
		}
		if count == 0 {
			return plan, nil
		}
		start := strings.LastIndex(output[:total[0]], header)
		if start < 0 || strings.Contains(output[:total[0]], "essential packages will be removed") {
			return plan, errors.New("APT did not report a safe removal list")
		}
		items := strings.TrimSpace(output[start+len(header) : total[0]])
		lines := strings.Count(items, "\n") + 1
		if lines != count || len(aptRemovalLine.FindAllString(output[start+len(header):total[0]], -1)) != count {
			return plan, errors.New("could not verify all packages in the APT removal plan")
		}
		plan.Count, plan.Plan = count, strings.TrimSpace(output[start:total[0]])
	} else {
		if dnfHasNoRemovals(output) {
			return plan, nil
		}
		start := dnfRemovalStart.FindStringIndex(output)
		summary := dnfSummary.FindStringIndex(output)
		if start == nil || summary == nil || summary[0] <= start[1] {
			return plan, errors.New("DNF did not report a removal transaction")
		}
		afterSummary := strings.TrimLeft(output[summary[1]:], " \t\n-=─━")
		totalLine, rest, _ := strings.Cut(afterSummary, "\n")
		total := dnfRemovalTotal.FindStringSubmatch(totalLine)
		if total == nil {
			return plan, errors.New("DNF did not report a removal-only summary")
		}
		for _, line := range strings.Split(rest, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Is this ok ") {
				break
			}
			if line != "" && !strings.HasPrefix(line, "Freed space:") &&
				!strings.HasPrefix(line, "After this operation,") &&
				!strings.HasPrefix(line, "Total size of outbound packages is ") {
				return plan, errors.New("DNF did not report a removal-only summary")
			}
		}
		count, err := strconv.Atoi(total[1])
		if err != nil || count < 1 {
			return plan, errors.New("invalid count in DNF removal plan")
		}
		items := 0
		for _, line := range strings.Split(output[start[0]:summary[0]], "\n") {
			if dnfRemovalStart.MatchString(line) || strings.Trim(line, " \t-=─━") == "" {
				continue
			}
			if len(strings.Fields(line)) < 5 || (!strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t")) {
				return plan, errors.New("could not verify all packages in the DNF removal plan")
			}
			items++
		}
		if items != count {
			return plan, errors.New("could not verify all packages in the DNF removal plan")
		}
		plan.Count = count
		plan.Plan = strings.TrimSpace(output[start[0]:summary[1]]) + "\n" + strings.TrimSpace(totalLine)
	}
	hash := sha256.Sum256([]byte(manager + "\n" + plan.Plan))
	plan.Fingerprint = hex.EncodeToString(hash[:])
	return plan, nil
}

func dnfHasNoRemovals(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if line = strings.TrimSpace(line); line == "Nothing to do." || line == "Nothing to do" {
			return true
		}
	}
	return false
}

func autoremoveCommand(ctx context.Context, manager string, preview bool) (*exec.Cmd, error) {
	var args []string
	switch manager {
	case "apt":
		args = []string{"apt-get", "-V", "-o", "APT::Get::Assume-Yes=false", "-o", "APT::Get::Assume-No=false",
			"-o", "APT::Get::Purge=false", "-o", "APT::Get::allow-remove-essential=false", "autoremove"}
		if preview {
			args = append(args, "--assume-no")
		}
	case "dnf":
		frontend := internal.RPMFrontend()
		if frontend == "" {
			return nil, errors.New("DNF is not available")
		}
		args = []string{frontend, "-C", "--color=never", "--setopt=assumeyes=False", "--setopt=assumeno=False", "autoremove"}
		if preview {
			args = append(args, "--assumeno")
		}
	default:
		return nil, errors.New("this host does not support package autoremove")
	}
	cmd := internal.PackageCommand(ctx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "COLUMNS=240", "TERM=dumb", "DEBIAN_FRONTEND=noninteractive")
	return cmd, nil
}

func runPackageAutoremove(ctx context.Context, job *Job) (string, error) {
	preview := job.Type == "pkg-autoremove-preview"
	deadline := time.Unix(job.ConfirmBeforeUnix, 0)
	if !preview && (job.PlanFingerprint == "" || !time.Now().Before(deadline)) {
		return "", errors.New("autoremove confirmation expired. Run a new preview")
	}
	manager := map[string]string{"dpkg": "apt", "rpm": "dnf"}[internal.DetectPackageManager()]
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd, err := autoremoveCommand(ctx, manager, preview)
	if err != nil {
		return "", err
	}
	if !preview {
		return confirmAutoremove(cmd, manager, job.PlanFingerprint, deadline)
	}
	output, commandErr := cmd.CombinedOutput()
	if len(output) > 256*1024 {
		return "", errors.New("package manager output exceeded the autoremove limit")
	}
	// Both managers exit with a nonzero result after a forced No.
	stamp := string(output)
	if commandErr != nil && !(strings.Contains(stamp, "\nAbort.") || strings.Contains(stamp, "Operation aborted")) {
		return stamp, fmt.Errorf("%s preview failed: %w", manager, commandErr)
	}
	plan, err := parseAutoremovePlan(manager, stamp)
	if err != nil {
		return stamp, err
	}
	encoded, err := json.Marshal(plan)
	return string(encoded), err
}

func confirmAutoremove(cmd *exec.Cmd, manager, fingerprint string, deadline time.Time) (string, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", err
	}

	var log strings.Builder
	var confirmationErr error
	answered := false
	buffer := make([]byte, 4096)
	for {
		n, readErr := stdout.Read(buffer)
		log.Write(buffer[:n])
		if log.Len() > 256*1024 {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return log.String(), errors.New("package manager output exceeded the autoremove limit")
		}
		if !answered {
			if prompt := autoremovePrompt.FindStringIndex(log.String()); prompt != nil {
				plan, err := parseAutoremovePlan(manager, log.String()[:prompt[0]])
				switch {
				case err != nil:
					confirmationErr = err
				case plan.Fingerprint != fingerprint:
					confirmationErr = errors.New("the removal plan changed. Run a new preview")
				case !time.Now().Before(deadline):
					confirmationErr = errors.New("autoremove confirmation expired. Run a new preview")
				}
				answer := "n\n"
				if confirmationErr == nil {
					answer = "y\n"
				}
				if _, err := io.WriteString(stdin, answer); err != nil && confirmationErr == nil {
					confirmationErr = err
				}
				_ = stdin.Close()
				answered = true
			}
		}
		if readErr != nil {
			if readErr != io.EOF && confirmationErr == nil {
				confirmationErr = readErr
			}
			break
		}
	}
	commandErr := cmd.Wait()
	if confirmationErr != nil {
		return log.String(), confirmationErr
	}
	if !answered {
		return log.String(), errors.New("the package manager did not ask for confirmation. Run a new preview")
	}
	if commandErr != nil {
		return log.String(), fmt.Errorf("%s autoremove failed: %w", manager, commandErr)
	}
	return log.String(), nil
}
