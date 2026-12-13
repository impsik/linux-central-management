package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// CheckCVE uses the distribution's CVE data and returns a JSON patch plan.
func CheckCVE(ctx context.Context, client *http.Client, serverURL, token, cve string) (string, string, int, string) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if !cveIDPattern.MatchString(cve) {
		return "", "", 1, "invalid CVE identifier"
	}
	switch DetectPackageManager() {
	case "rpm":
		return checkRpmCVEViaUpdateinfo(ctx, cve)
	case "dpkg":
	default:
		return "", "", 1, "no supported package manager found"
	}

	rollingRelease := RollingDebianCVERelease()
	plan, err := planAptCVE(ctx, client, serverURL, token, cve, rollingRelease, false)
	if err != nil {
		return "", "", 1, err.Error()
	}
	source := "fleet-server-db"
	if rollingRelease != "" {
		source = "debian-security-tracker"
	}
	packages := make([]string, 0, len(plan.Updates))
	for _, update := range plan.Updates {
		if update.release != "" {
			packages = append(packages, fmt.Sprintf("%s (candidate:%s, Debian %s, fixed:%s)", update.Package, update.Version, update.release, update.fixed))
		} else {
			packages = append(packages, fmt.Sprintf("%s (candidate:%s, fixed:%s)", update.Package, update.Version, update.fixed))
		}
	}
	switch {
	case len(packages) > 0:
		return cveResult(cve, source, "patch_available", "the APT candidate contains the published fix", packages, nil)
	case len(plan.Waiting) > 0:
		return cveResult(cve, source, "awaiting_fix", "no confirmed fixed APT candidate for some installed packages", packages, nil)
	case plan.Known:
		return cveResult(cve, source, "no_update", "no installed packages match a published fix", packages, nil)
	default:
		return cveResult(cve, source, "unknown", "no CVE data for this distribution release", packages, nil)
	}
}

func fetchDebCVE(ctx context.Context, client *http.Client, serverURL, token, cve string) (map[string]any, error) {
	return fetchDebCVEForRelease(ctx, client, serverURL, token, cve, cveReleaseKey())
}

func fetchDebCVEForRelease(ctx context.Context, client *http.Client, serverURL, token, cve, release string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	query := url.Values{"distro_codename": {release}}
	endpoint := strings.TrimRight(serverURL, "/") + "/patching/cve/" + cve + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid Fleet server URL: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fleet server fetch failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fleet server returned %s", resp.Status)
	}

	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode server response: %w", err)
	}

	if data, ok := result["data"].(map[string]any); ok && result["distro_found"] == true {
		definitions, _ := data["packages"].(map[string]any)
		return definitions, nil
	}
	return nil, nil
}

func cveFixedVersion(raw any) string {
	switch value := raw.(type) {
	case string:
		return strings.TrimSpace(value)
	case map[string]any:
		for _, key := range []string{"version", "fixed_version", "patched_version"} {
			if fixed, ok := value[key].(string); ok && fixed != "" {
				return strings.TrimSpace(fixed)
			}
		}
	}
	return ""
}

func cveResult(cve, source, status, summary string, packages []string, advisories []string) (string, string, int, string) {
	payload := struct {
		CVE        string   `json:"cve"`
		Affected   bool     `json:"affected"`
		Status     string   `json:"status"`
		Summary    string   `json:"summary"`
		Source     string   `json:"source"`
		Packages   []string `json:"packages"`
		Advisories []string `json:"advisories,omitempty"`
	}{cve, len(packages) > 0 || status == "awaiting_fix", status, summary, source, packages, advisories}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", "", 1, err.Error()
	}
	return string(data), "", 0, ""
}

func readOSReleaseMap() map[string]string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return map[string]string{}
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "\"")
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func cveReleaseKey() string {
	osr := readOSReleaseMap()
	codename := strings.TrimSpace(strings.ToLower(osr["VERSION_CODENAME"]))
	if codename == "" {
		codename = strings.TrimSpace(strings.ToLower(osr["UBUNTU_CODENAME"]))
	}
	if codename != "" {
		return codename
	}
	id := strings.TrimSpace(strings.ToLower(osr["ID"]))
	version := strings.TrimSpace(strings.ToLower(osr["VERSION_ID"]))
	version = strings.Trim(version, "\"")
	if version != "" {
		if major, _, ok := strings.Cut(version, "."); ok {
			version = major
		}
	}
	if id != "" && version != "" {
		return id + "-" + version
	}
	if id != "" {
		return id
	}
	return ""
}

type installedDebPackage struct {
	name, version, source, sourceVersion string
}

func getInstalledDebPackages(ctx context.Context) ([]installedDebPackage, error) {
	cmd := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var packages []installedDebPackage
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 5 && fields[4] == "installed" {
			packages = append(packages, installedDebPackage{fields[0], fields[1], fields[2], fields[3]})
		}
	}
	return packages, nil
}

func isDebVersionAffected(ctx context.Context, current, fixed string) bool {
	return exec.CommandContext(ctx, "dpkg", "--compare-versions", current, "lt", fixed).Run() == nil
}

var rpmAdvisoryID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*[-:][0-9][A-Za-z0-9_:-]*$`)
var rpmAdvisoryNEVRA = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9+._-]*)-[^ /-]+-[^ /-]+\.([A-Za-z0-9_]+)$`)
var rpmPackageSelector = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)

func rpmCVEFrontend(ctx context.Context) (string, bool, error) {
	frontend := RPMFrontend()
	if frontend == "" {
		return "", false, fmt.Errorf("dnf or yum is required for RPM CVE operations")
	}
	dnf5, err := IsDNF5(ctx, frontend)
	if err != nil {
		return "", false, fmt.Errorf("%s --version: %w", frontend, err)
	}
	return frontend, dnf5, nil
}

func parseRpmCVEAdvisories(output string) ([]string, []string) {
	packages, advisories := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !rpmAdvisoryID.MatchString(fields[0]) {
			continue
		}
		for _, field := range fields[2:] {
			nevra := rpmAdvisoryNEVRA.FindStringSubmatch(field)
			if len(nevra) == 3 {
				packages[nevra[1]+"."+nevra[2]] = true
				advisories[fields[0]] = true
				break
			}
		}
	}
	pkgList, advisoryList := []string{}, []string{}
	for pkg := range packages {
		pkgList = append(pkgList, pkg)
	}
	for advisory := range advisories {
		advisoryList = append(advisoryList, advisory)
	}
	sort.Strings(pkgList)
	sort.Strings(advisoryList)
	return pkgList, advisoryList
}

func RPMSecurityUpdatePackages(output string) []string {
	packages, _ := parseRpmCVEAdvisories(output)
	return packages
}

type RPMCVECandidate struct {
	CVE      string   `json:"cve"`
	Severity string   `json:"severity"`
	Packages []string `json:"packages"`
}

func parseRPMCVECandidates(output string) []RPMCVECandidate {
	rank := map[string]int{"low": 1, "moderate": 2, "important": 3, "critical": 4}
	byCVE := make(map[string]*RPMCVECandidate)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !cveIDPattern.MatchString(fields[0]) {
			continue
		}
		severity, _, _ := strings.Cut(strings.ToLower(fields[1]), "/")
		start := 2
		if severity == "security" { // DNF5 has separate Type and Severity columns.
			severity, start = strings.ToLower(fields[2]), 3
		}
		for _, field := range fields[start:] {
			nevra := rpmAdvisoryNEVRA.FindStringSubmatch(field)
			if len(nevra) != 3 {
				continue
			}
			candidate := byCVE[fields[0]]
			if candidate == nil {
				candidate = &RPMCVECandidate{CVE: fields[0]}
				byCVE[fields[0]] = candidate
			}
			if rank[severity] > rank[candidate.Severity] {
				candidate.Severity = severity
			}
			candidate.Packages = append(candidate.Packages, nevra[1]+"."+nevra[2])
			break
		}
	}
	candidates := make([]RPMCVECandidate, 0, len(byCVE))
	for _, candidate := range byCVE {
		sort.Strings(candidate.Packages)
		candidate.Packages = slices.Compact(candidate.Packages)
		candidates = append(candidates, *candidate)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].CVE < candidates[j].CVE })
	return candidates
}

// DiscoverRPMCVEs lists fixes available in the host's enabled repositories.
func DiscoverRPMCVEs(ctx context.Context) (string, string, int, string) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	frontend, dnf5, err := rpmCVEFrontend(ctx)
	if err != nil {
		return "", "", 1, err.Error()
	}
	args := []string{"-q", "--refresh", "--setopt=*.skip_if_unavailable=False", "updateinfo", "list", "updates", "--security", "--with-cve"}
	if dnf5 {
		args = []string{"-q", "--refresh", "--setopt=*.skip_if_unavailable=False", "advisory", "list", "--updates", "--security", "--with-cve"}
	}
	// RPMFrontend selects a known executable and all discovery arguments are fixed.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.CommandContext(ctx, frontend, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		detail := ""
		if errors.As(err, &exit) {
			detail = string(exit.Stderr)
		}
		return "", detail, 1, fmt.Sprintf("%s CVE discovery failed: %v", frontend, err)
	}
	data, err := json.Marshal(parseRPMCVECandidates(string(out)))
	if err != nil || len(data) > 1024*1024 {
		return "", "", 1, "CVEs could not be encoded within the discovery output limit"
	}
	return string(data), "", 0, ""
}

func checkRpmCVEViaUpdateinfo(ctx context.Context, cve string) (string, string, int, string) {
	return queryRPMCVE(ctx, cve, true)
}

func queryRPMCVE(ctx context.Context, cve string, refresh bool) (string, string, int, string) {
	return queryRPMAdvisory(ctx, cve, refresh, nil)
}

func queryRPMAdvisory(ctx context.Context, cve string, refresh bool, installed *[]string) (string, string, int, string) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	frontend, dnf5, err := rpmCVEFrontend(ctx)
	if err != nil {
		return "", "", 1, err.Error()
	}
	for _, availability := range []string{"updates", "installed"} {
		args := []string{"-q", "--setopt=*.skip_if_unavailable=False"}
		if availability == "updates" && refresh {
			args = append(args, "--refresh")
		}
		if dnf5 {
			args = append(args, "advisory", "list", "--"+availability, "--cves="+cve)
		} else {
			args = append(args, "updateinfo", "list", availability, "--cve="+cve)
		}
		// The executable is selected by RPMFrontend. The validated CVE is an option value in its own argument.
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		cmd := exec.CommandContext(ctx, frontend, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		if err != nil {
			detail := ""
			if exit, ok := err.(*exec.ExitError); ok {
				detail = strings.TrimSpace(string(exit.Stderr))
			}
			return "", detail, 1, fmt.Sprintf("%s advisory lookup failed: %v", frontend, err)
		}
		packages, advisories := parseRpmCVEAdvisories(string(out))
		if len(advisories) == 0 {
			continue
		}
		if availability == "installed" {
			if installed != nil {
				*installed = packages
			}
			return cveResult(cve, frontend+"-updateinfo", "fix_installed", "installed advisory found; no applicable update reported", []string{}, advisories)
		}
		return cveResult(cve, frontend+"-updateinfo", "patch_available", "applicable update found in enabled RPM repositories", packages, advisories)
	}
	return cveResult(cve, frontend+"-updateinfo", "unknown", "no applicable fix reported by enabled RPM repositories", []string{}, nil)
}

type RPMCVEPlan struct {
	Installed []string
	Status    string
	Packages  []string
}

func PlanRPMCVE(ctx context.Context, cve string, refresh bool) (RPMCVEPlan, error) {
	var plan RPMCVEPlan
	if !cveIDPattern.MatchString(cve) {
		return plan, fmt.Errorf("invalid CVE identifier")
	}
	output, detail, code, message := queryRPMAdvisory(ctx, cve, refresh, &plan.Installed)
	if code != 0 {
		return plan, fmt.Errorf("%s: %s", message, detail)
	}
	err := json.Unmarshal([]byte(output), &plan)
	return plan, err
}

// UpgradeRPMCVE restricts the package-manager transaction to the chosen packages and CVE.
func UpgradeRPMCVE(ctx context.Context, cve string, packages []string, related ...string) (string, string, int, string) {
	if len(related) > 31 {
		return "", "", 1, "too many related CVEs"
	}
	for _, id := range related {
		if !cveIDPattern.MatchString(id) {
			return "", "", 1, "invalid related CVE identifier"
		}
	}
	if !cveIDPattern.MatchString(cve) || len(packages) == 0 {
		return "", "", 1, "a valid CVE and selected RPM packages are required"
	}
	for _, pkg := range packages {
		if !rpmPackageSelector.MatchString(pkg) {
			return "", "", 1, "invalid RPM package in CVE upgrade"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	frontend, dnf5, err := rpmCVEFrontend(ctx)
	if err != nil {
		return "", "", 1, err.Error()
	}
	// Separate advisories may require different releases of the same RPM.
	// Ask DNF to satisfy the entire approved set in one minimal transaction.
	approved := strings.Join(append([]string{cve}, related...), ",")
	args := []string{"-y", "--refresh", "--setopt=*.skip_if_unavailable=False", "upgrade-minimal", "--cve=" + approved, "--"}
	if dnf5 {
		args = []string{"-y", "--refresh", "--setopt=*.skip_if_unavailable=False", "upgrade", "--minimal", "--cves=" + approved, "--"}
	}
	cmd := PackageCommand(ctx, frontend, append(args, packages...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), stderr.String(), 1, fmt.Sprintf("%s targeted CVE upgrade failed: %v", frontend, err)
	}
	return string(out), stderr.String(), 0, ""
}
