package internal

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var debBinaryName = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]+(?::[a-z0-9][a-z0-9-]*)?$`)
var debReleaseVersion = regexp.MustCompile(`^[0-9][0-9a-zA-Z.+:~-]*$`)

type AptCVEUpdate struct {
	image, imageVersion string
	Package             string
	Version             string
	installed           string
	source              string
	release             string
	fixed               string
}

type AptCVEPlan struct {
	Updates []AptCVEUpdate
	Waiting []string
	Known   bool
}

func PlanAptCVE(ctx context.Context, client *http.Client, serverURL, token, cve string) (AptCVEPlan, error) {
	return planAptCVE(ctx, client, serverURL, token, cve, RollingDebianCVERelease(), true)
}

// PlanRelatedAptCVE reuses the index refreshed by the primary CVE.
func PlanRelatedAptCVE(ctx context.Context, client *http.Client, serverURL, token, cve string) (AptCVEPlan, error) {
	return planAptCVE(ctx, client, serverURL, token, cve, RollingDebianCVERelease(), false)
}

func planAptCVE(ctx context.Context, client *http.Client, serverURL, token, cve, rollingRelease string, refresh bool) (AptCVEPlan, error) {
	plan := AptCVEPlan{}
	if !cveIDPattern.MatchString(cve) {
		return plan, fmt.Errorf("invalid CVE identifier")
	}
	if rollingRelease != "" {
		return planRollingDebianCVE(ctx, client, serverURL, token, cve, rollingRelease, refresh)
	}
	definitions, err := fetchDebCVE(ctx, client, serverURL, token, cve)
	if err != nil || len(definitions) == 0 {
		return plan, err
	}
	plan.Known = true
	installed, err := getInstalledDebPackages(ctx)
	if err != nil {
		return plan, fmt.Errorf("query installed Debian packages: %w", err)
	}
	debian := readOSReleaseMap()["ID"] == "debian"
	targets := aptCVETargets(ctx, installed, definitions, debian, &plan)
	if len(targets) == 0 {
		return plan, nil
	}
	if refresh {
		if err := refreshAptIndex(ctx); err != nil {
			return plan, err
		}
	}
	holds, err := aptHeldPackages(ctx)
	if err != nil {
		return plan, err
	}
	for _, target := range targets {
		base, _, _ := strings.Cut(target.Package, ":")
		if holds[base] || holds[target.Package] {
			plan.Waiting = append(plan.Waiting, target.Package)
			continue
		}
		version, err := aptCVECandidate(ctx, target)
		if err != nil {
			return plan, err
		}
		if version == "" {
			plan.Waiting = append(plan.Waiting, target.Package)
			continue
		}
		target.Version = version
		plan.Updates = append(plan.Updates, target)
	}
	return plan, nil
}

func aptHeldPackages(ctx context.Context) (map[string]bool, error) {
	output, err := aptCommand(ctx, "apt-mark", "showhold")
	if err != nil {
		return nil, err
	}
	holds := make(map[string]bool)
	for _, name := range strings.Fields(output) {
		holds[name] = true
	}
	return holds, nil
}

func refreshAptIndex(ctx context.Context) error {
	refreshCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := PackageCommand(refreshCtx, "apt-get", "-o", "APT::Update::Error-Mode=any", "update")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("APT package index refresh failed: %w\n%s", err, output)
	}
	return nil
}

func aptCVETargets(ctx context.Context, installed []installedDebPackage, definitions map[string]any, debian bool, plan *AptCVEPlan) []AptCVEUpdate {
	var targets []AptCVEUpdate
	for _, pkg := range installed {
		if !debBinaryName.MatchString(pkg.name) {
			continue
		}
		name, _, _ := strings.Cut(pkg.name, ":")
		version := pkg.version
		source := ""
		if debian && pkg.source != "" && pkg.sourceVersion != "" {
			name, source, version = pkg.source, pkg.source, pkg.sourceVersion
		}
		record, _ := definitions[name].(map[string]any)
		if record["status"] == "not-affected" {
			continue
		}
		fixed := cveFixedVersion(definitions[name])
		if fixed == "" || fixed == "not-affected" || fixed == "DNE" {
			continue
		}
		if fixed == "0" || !debReleaseVersion.MatchString(fixed) {
			plan.Waiting = append(plan.Waiting, pkg.name)
			continue
		}
		if isDebVersionAffected(ctx, version, fixed) {
			targets = append(targets, AptCVEUpdate{Package: pkg.name, installed: pkg.version, source: source, fixed: fixed})
		}
	}
	return targets
}

func aptCVECandidate(ctx context.Context, target AptCVEUpdate) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "apt-cache", "policy", target.Package)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("APT candidate lookup for %s: %w", target.Package, err)
	}
	candidate := ""
	for _, line := range strings.Split(string(output), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "Candidate:"); ok {
			candidate = strings.TrimSpace(value)
			break
		}
	}
	if !debReleaseVersion.MatchString(candidate) ||
		exec.CommandContext(ctx, "dpkg", "--compare-versions", candidate, "gt", target.installed).Run() != nil {
		return "", nil
	}
	version := candidate
	if target.source != "" {
		cmd := exec.CommandContext(ctx, "apt-cache", "show", target.Package+"="+candidate)
		output, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("APT source version lookup for %s: %w", target.Package, err)
		}
		version = aptCandidateSourceVersion(string(output), target.Package, candidate, target.source)
	}
	if version == "" || exec.CommandContext(ctx, "dpkg", "--compare-versions", version, "ge", target.fixed).Run() != nil {
		return "", nil
	}
	return candidate, nil
}

func aptCandidateSourceVersion(output, binary, version, source string) string {
	base, _, _ := strings.Cut(binary, ":")
	stanza, _, _ := strings.Cut(output, "\n\n")
	for _, line := range strings.Split(stanza, "\n") {
		if value, ok := strings.CutPrefix(line, "Source: "); ok {
			fields := strings.Fields(value)
			if len(fields) == 0 || fields[0] != source {
				return ""
			}
			if len(fields) == 2 {
				return strings.Trim(fields[1], "()")
			}
			return version
		}
	}
	if base == source {
		return version
	}
	return ""
}

func VerifyAptCVE(ctx context.Context, updates []AptCVEUpdate) ([]string, error) {
	packages, err := getInstalledDebPackages(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify installed Debian packages: %w", err)
	}
	byName := make(map[string]installedDebPackage, len(packages))
	for _, pkg := range packages {
		byName[pkg.name] = pkg
	}
	confirmed := make([]string, 0, len(updates))
	for _, update := range updates {
		pkg := byName[update.Package]
		if update.image != "" && byName[update.image].version != update.imageVersion {
			continue
		}
		version := pkg.version
		if update.source != "" {
			if pkg.source != update.source {
				continue
			}
			version = pkg.sourceVersion
		}
		if version != "" && exec.CommandContext(ctx, "dpkg", "--compare-versions", version, "ge", update.fixed).Run() == nil {
			confirmed = append(confirmed, update.Package)
		}
	}
	return confirmed, nil
}
