package internal

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func RollingDebianCVERelease() string {
	release := readOSReleaseMap()
	if release["ID"] == "debian" {
		switch release["VERSION_CODENAME"] {
		case "forky", "sid":
			return release["VERSION_CODENAME"]
		}
	}
	return ""
}

func planRollingDebianCVE(ctx context.Context, client *http.Client, serverURL, token, cve, release string, refresh bool) (AptCVEPlan, error) {
	var plan AptCVEPlan
	definitions := make(map[string]map[string]any, 2)
	for _, suite := range []string{"forky", "sid"} {
		records, err := fetchDebCVEForRelease(ctx, client, serverURL, token, cve, suite)
		if err != nil {
			return plan, err
		}
		definitions[suite] = records
		plan.Known = plan.Known || len(records) > 0
	}
	if !plan.Known {
		return plan, nil
	}
	installed, err := getInstalledDebPackages(ctx)
	if err != nil {
		return plan, err
	}
	var relevant []installedDebPackage
	for _, pkg := range installed {
		if debBinaryName.MatchString(pkg.name) && (definitions["forky"][pkg.source] != nil || definitions["sid"][pkg.source] != nil) {
			relevant = append(relevant, pkg)
		}
	}
	if len(relevant) == 0 {
		return plan, nil
	}
	if refresh {
		if err := refreshAptIndex(ctx); err != nil {
			return plan, err
		}
	}
	policy, err := aptPolicy(ctx)
	if err != nil {
		return plan, err
	}
	origins := debianRollingOrigins(policy)
	holds, err := aptHeldPackages(ctx)
	if err != nil {
		return plan, err
	}
	for _, pkg := range relevant {
		packagePolicy, err := aptPolicy(ctx, pkg.name)
		if err != nil {
			return plan, err
		}
		candidate, suite := rollingDebianCandidate(packagePolicy, origins, release)
		if suite == "" {
			plan.Waiting = append(plan.Waiting, pkg.name)
			continue
		}
		record, _ := definitions[suite][pkg.source].(map[string]any)
		if record["status"] == "not-affected" {
			continue
		}
		fixed := cveFixedVersion(record)
		if record["status"] != "released" || !debReleaseVersion.MatchString(fixed) || fixed == "0" {
			plan.Waiting = append(plan.Waiting, pkg.name)
			continue
		}
		if !isDebVersionAffected(ctx, pkg.sourceVersion, fixed) {
			continue
		}
		base, _, _ := strings.Cut(pkg.name, ":")
		if holds[base] || holds[pkg.name] || exec.CommandContext(ctx, "dpkg", "--compare-versions", candidate, "gt", pkg.version).Run() != nil {
			plan.Waiting = append(plan.Waiting, pkg.name)
			continue
		}
		stanza, err := aptCommand(ctx, "apt-cache", "show", pkg.name+"="+candidate)
		if err != nil {
			return plan, err
		}
		sourceVersion := aptCandidateSourceVersion(stanza, pkg.name, candidate, pkg.source)
		if sourceVersion == "" || exec.CommandContext(ctx, "dpkg", "--compare-versions", sourceVersion, "ge", fixed).Run() != nil {
			plan.Waiting = append(plan.Waiting, pkg.name)
			continue
		}
		plan.Updates = append(plan.Updates, AptCVEUpdate{
			Package: pkg.name, Version: candidate, source: pkg.source, fixed: fixed, release: suite,
		})
	}
	return plan, nil
}

func aptCommand(ctx context.Context, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Callers select apt-cache in code and use validated package names as operands.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", tool, strings.Join(args, " "), err)
	}
	return string(output), nil
}

func aptPolicy(ctx context.Context, packages ...string) (string, error) {
	return aptCommand(ctx, "apt-cache", append([]string{"policy"}, packages...)...)
}

// Match the repository lines in a package policy to the Release metadata in
// the full APT policy. A suite name on its own is also used by third parties.
func debianRollingOrigins(policy string) map[string]string {
	origins := make(map[string]string)
	repository := ""
	for _, line := range strings.Split(policy, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "release" {
			values := make(map[string]string)
			for _, field := range strings.Split(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "release")), ",") {
				key, value, ok := strings.Cut(field, "=")
				if ok {
					values[key] = value
				}
			}
			if repository != "" && values["o"] == "Debian" && (values["n"] == "sid" || values["n"] == "forky") {
				origins[repository] = values["n"]
			}
			repository = ""
		} else if _, err := strconv.Atoi(fields[0]); err == nil {
			repository = strings.Join(fields[1:], " ")
		}
	}
	return origins
}

func rollingDebianCandidate(policy string, origins map[string]string, preferred string) (string, string) {
	candidate, suite := "", ""
	inCandidate := false
	for _, line := range strings.Split(policy, "\n") {
		line = strings.TrimSpace(line)
		if version, ok := strings.CutPrefix(line, "Candidate:"); ok {
			candidate = strings.TrimSpace(version)
			if !debReleaseVersion.MatchString(candidate) {
				return "", ""
			}
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "*** "))
		if len(fields) == 2 {
			if _, err := strconv.Atoi(fields[1]); err == nil && debReleaseVersion.MatchString(fields[0]) {
				if inCandidate && fields[0] != candidate {
					break
				}
				inCandidate = candidate != "" && fields[0] == candidate
				continue
			}
		}
		if !inCandidate || len(fields) < 2 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil || fields[1] == "/var/lib/dpkg/status" {
			continue
		}
		origin := origins[strings.Join(fields[1:], " ")]
		if origin == "" {
			return candidate, ""
		}
		if suite == "" || origin == preferred {
			suite = origin
		}
	}
	return candidate, suite
}

// Debian testing and unstable images can share the same VERSION_CODENAME.
// Override it only if the local index identifies a single Debian rolling suite.
// Mixed hosts still resolve every candidate from its repository before patching.
func DebianInventorySuite(ctx context.Context, fallback string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	policy, err := aptPolicy(ctx)
	if err != nil {
		return fallback
	}
	return inventorySuite(policy, fallback)
}

func inventorySuite(policy, fallback string) string {
	var only string
	for _, suite := range debianRollingOrigins(policy) {
		if only != "" && only != suite {
			return fallback
		}
		only = suite
	}
	if only != "" {
		return only
	}
	return fallback
}
