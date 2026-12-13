package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// WatchFeed contains vendor source-package versions, never commands or package
// selectors. Only installed packages on the matching OS may become targets.
type WatchFeed struct {
	Release string            `json:"release"`
	Sources map[string]string `json:"sources"`
}
type WatchEvidence struct {
	State    string   `json:"state"`
	Detail   string   `json:"detail"`
	Packages []string `json:"packages,omitempty"`
	Kernel   string   `json:"kernel,omitempty"`
}

func ProbeWatch(ctx context.Context, cve string, feed *WatchFeed) (WatchEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	var ev WatchEvidence
	if !cveIDPattern.MatchString(cve) || feed == nil {
		return ev, errors.New("invalid watch")
	}
	switch DetectPackageManager() {
	case "rpm":
		plan, err := PlanRPMCVE(ctx, cve, true)
		if err != nil {
			return ev, err
		}
		ev.State, ev.Detail = "awaiting_advisory", "No applicable advisory in enabled RPM repositories"
		if plan.Status == "patch_available" && len(plan.Packages) > 0 {
			ev.State, ev.Detail, ev.Packages = "available", "DNF reports an applicable update", plan.Packages
		} else if plan.Status == "fix_installed" {
			ev.State, ev.Detail = "resolved", "Installed RPM advisory confirmed"
			ev.Packages = plan.Installed
			if !KernelAdvisory(plan.Installed) {
				return ev, nil
			}
			// An installed kernel advisory does not prove which kernel is running.
			output, err := exec.CommandContext(ctx, "rpm", "-q", "--last", "kernel-core").Output()
			if err != nil {
				return ev, errors.New("cannot verify running RPM kernel")
			}
			fields := strings.Fields(string(output))
			ev.Kernel = runningKernel()
			if len(fields) == 0 || ev.Kernel == "" || fields[0] != "kernel-core-"+ev.Kernel {
				ev.State, ev.Detail = "reboot_required", "Running kernel differs from latest installed kernel"
			}
		}
		return ev, nil
	case "dpkg":
		_, ev, err := PlanWatchAPT(ctx, feed, cve)
		return ev, err
	}
	return ev, errors.New("unsupported package manager")
}

func KernelAdvisory(packages []string) bool {
	for _, name := range packages {
		if strings.HasPrefix(name, "kernel-core.") || strings.HasPrefix(name, "kernel.") || strings.HasPrefix(name, "kernel-uek.") || strings.HasPrefix(name, "kernel-uek-core.") {
			return true
		}
	}
	return false
}

func (u AptCVEUpdate) IncludesKernel() bool { return u.image != "" }

func (feed *WatchFeed) debian() bool {
	switch feed.Release {
	case "bookworm", "trixie", "forky", "sid":
		return true
	}
	return false
}

func runningKernel() string {
	data, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(data))
}

func PlanWatchAPT(ctx context.Context, feed *WatchFeed, cve string) (AptCVEPlan, WatchEvidence, error) {
	var plan AptCVEPlan
	var ev WatchEvidence
	if feed == nil || feed.Release == "" || (feed.Release != cveReleaseKey() && feed.Release != RollingDebianCVERelease()) {
		return plan, ev, errors.New("distribution release changed")
	}
	installed, err := getInstalledDebPackages(ctx)
	if err != nil {
		return plan, ev, err
	}
	kernel := runningKernel()
	if kernel == "" {
		return plan, ev, errors.New("cannot identify running kernel")
	}
	if readOSReleaseMap()["ID"] == "ubuntu" && livepatchApplied(ctx, kernel, cve) {
		return AptCVEPlan{Known: true}, WatchEvidence{State: "resolved", Detail: "Canonical Livepatch confirms this CVE on the running kernel", Kernel: kernel}, nil
	}
	return watchAPT(ctx, feed, installed, kernel)
}

func watchAPT(ctx context.Context, feed *WatchFeed, installed []installedDebPackage, kernel string) (AptCVEPlan, WatchEvidence, error) {
	plan := AptCVEPlan{Known: true}
	ev := WatchEvidence{State: "not_affected", Detail: "No matching installed source package"}
	if len(feed.Sources) == 0 {
		ev.State, ev.Detail = "awaiting_advisory", "No vendor record for this release"
		return plan, ev, nil
	}
	// Kernel versions must be compared to modules for the running ABI. Ubuntu's
	// signed image and meta-package have different source versions.
	var targets []AptCVEUpdate
	var kernelFix, kernelSource string
	pending := false
	for _, p := range installed {
		base, _, _ := strings.Cut(p.name, ":")
		source := p.source
		if base == "linux-image-"+kernel && strings.HasPrefix(source, "linux-signed-") && feed.Sources["linux"] != "" && feed.debian() {
			source, p.sourceVersion = "linux", p.version
		}
		if base == "linux-image-"+kernel && strings.HasPrefix(source, "linux-signed") {
			source = "linux" + strings.TrimPrefix(source, "linux-signed")
			if feed.Sources[source] == "" {
				continue
			}
		}
		fixed, ok := feed.Sources[source]
		if !ok || !debBinaryName.MatchString(p.name) {
			continue
		}
		isKernel := source == "linux" || strings.HasPrefix(source, "linux-hwe-") || strings.HasPrefix(base, "linux-modules-") || strings.HasPrefix(base, "linux-image-")
		if isKernel {
			if base != "linux-modules-"+kernel && base != "linux-image-"+kernel {
				continue
			}
			ev.Kernel = kernel
		}
		if p.sourceVersion == "" {
			return plan, ev, errors.New("missing installed source version")
		}
		ev.Packages = append(ev.Packages, p.name)
		ev.State, ev.Detail = "resolved", source+" "+p.sourceVersion+" meets vendor fix "+fixed
		if fixed == "pending" || !debReleaseVersion.MatchString(fixed) || fixed == "0" {
			pending = true
			continue
		}
		if atLeast(ctx, p.sourceVersion, fixed) {
			continue
		}
		if !isDebVersionAffected(ctx, p.sourceVersion, fixed) {
			return plan, ev, errors.New("failed to compare source versions")
		}
		if isKernel {
			kernelFix, kernelSource = fixed, source
		} else {
			targets = append(targets, AptCVEUpdate{Package: p.name, installed: p.version, source: source, fixed: fixed})
		}
	}
	if pending {
		ev.State, ev.Detail = "awaiting_vendor", "Affected source installed · waiting for a vendor fix"
	}
	if kernelFix != "" {
		ev.Detail = "Running " + kernel + " · vendor fix " + kernelFix
		for _, p := range installed {
			base, _, _ := strings.Cut(p.name, ":")
			if !strings.HasPrefix(base, "linux-image-") || base == "linux-image-"+kernel || !sameFlavour(kernel, base) {
				continue
			}
			if strings.HasPrefix(p.source, "linux-signed-") && kernelSource == "linux" && feed.debian() {
				p.source, p.sourceVersion = "linux", p.version
			}
			if p.sourceVersion != "" && (p.source == kernelSource || p.source == "linux-signed"+strings.TrimPrefix(kernelSource, "linux")) && atLeast(ctx, p.sourceVersion, kernelFix) {
				ev.State = "reboot_required"
				return plan, ev, nil
			}
		}
	}
	if len(targets) == 0 && kernelFix == "" {
		return plan, ev, nil
	}
	if err := refreshAptIndex(ctx); err != nil {
		return plan, ev, err
	}
	holds, err := aptHeldPackages(ctx)
	if err != nil {
		return plan, ev, err
	}
	for _, target := range targets {
		base, _, _ := strings.Cut(target.Package, ":")
		candidate, err := aptCVECandidate(ctx, target)
		if err != nil {
			return plan, ev, err
		}
		if candidate == "" || holds[base] || holds[target.Package] {
			plan.Waiting = append(plan.Waiting, target.Package)
			continue
		}
		target.Version = candidate
		plan.Updates = append(plan.Updates, target)
	}
	if kernelFix != "" {
		update, err := kernelMetaUpdate(ctx, installed, holds, kernel, kernelFix, kernelSource)
		if err != nil {
			return plan, ev, err
		}
		if update == nil {
			plan.Waiting = append(plan.Waiting, "linux-image")
		} else {
			plan.Updates = append(plan.Updates, *update)
		}
	}
	ev.State = "awaiting_repository"
	if len(plan.Updates) > 0 {
		ev.State = "available"
		ev.Detail = "Verified APT candidates"
		ev.Packages = nil
		for _, u := range plan.Updates {
			ev.Packages = append(ev.Packages, u.Package+"="+u.Version)
		}
	} else {
		ev.Detail = "No eligible candidate or package held · " + strings.Join(plan.Waiting, ", ")
	}
	return plan, ev, nil
}

func atLeast(ctx context.Context, installed, fixed string) bool {
	return debReleaseVersion.MatchString(installed) && exec.CommandContext(ctx, "dpkg", "--compare-versions", installed, "ge", fixed).Run() == nil
}

func kernelMetaUpdate(ctx context.Context, installed []installedDebPackage, holds map[string]bool, kernel, fixed, source string) (*AptCVEUpdate, error) {
	for _, p := range installed {
		name, _, _ := strings.Cut(p.name, ":")
		if !strings.HasPrefix(name, "linux-image-") || !debBinaryName.MatchString(p.name) || holds[name] || holds[p.name] {
			continue
		}
		if !strings.HasPrefix(p.source, "linux-meta") && p.source != "linux-signed-amd64" && p.source != "linux" {
			continue
		}
		if suffix := strings.TrimPrefix(name, "linux-image-"); suffix == "" || suffix[0] >= '0' && suffix[0] <= '9' {
			continue
		}
		target := AptCVEUpdate{Package: p.name, installed: p.version, fixed: "0"}
		candidate, err := aptCVECandidate(ctx, target)
		if err != nil {
			return nil, err
		}
		if candidate == "" {
			continue
		}
		sim, err := aptCommand(ctx, "apt-get", "-s", "--only-upgrade", "--no-remove", "install", "--", p.name+"="+candidate)
		if err != nil {
			return nil, fmt.Errorf("kernel simulation: %w", err)
		}
		for _, line := range strings.Split(sim, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "Inst" || !strings.HasPrefix(fields[1], "linux-image-") || fields[1] == name {
				continue
			}
			image := fields[1]
			version := strings.TrimPrefix(fields[2], "(")
			if !debBinaryName.MatchString(image) || !debReleaseVersion.MatchString(version) || holds[image] {
				continue
			}
			// Do not cross kernel flavours, even when several tracks are installed.
			if !sameFlavour(kernel, image) {
				continue
			}
			show, err := aptCommand(ctx, "apt-cache", "show", image+"="+version)
			if err != nil {
				return nil, err
			}
			if source == "linux" && strings.HasPrefix(p.source, "linux-signed-") && aptCandidateSourceVersion(show, image, version, p.source) != "" && atLeast(ctx, version, fixed) {
				target.Version, target.fixed, target.image, target.imageVersion = candidate, candidate, image, version
				return &target, nil
			}
			for _, src := range []string{source, "linux-signed" + strings.TrimPrefix(source, "linux")} {
				if atLeast(ctx, aptCandidateSourceVersion(show, image, version, src), fixed) {
					target.Version, target.fixed, target.image, target.imageVersion = candidate, candidate, image, version
					return &target, nil
				}
			}
		}
	}
	return nil, nil
}

func sameFlavour(kernel, image string) bool {
	parts := strings.SplitN(kernel, "-", 3)
	return len(parts) == 3 && strings.HasSuffix(image, "-"+parts[2])
}

// Accept a per-CVE Patched flag only for the current Ubuntu kernel, never a
// downloaded module or a CVE listed under a future boot kernel.
func livepatchApplied(ctx context.Context, kernel, cve string) bool {
	data, err := os.ReadFile("/proc/version_signature")
	fields := strings.Fields(string(data))
	if err != nil || len(fields) < 2 || fields[0] != "Ubuntu" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/snap/bin/canonical-livepatch", "status", "--verbose", "--format", "json").Output()
	return err == nil && livepatchConfirmed(output, kernel, fields[1], cve)
}

func livepatchConfirmed(data []byte, kernel, signature, cve string) bool {
	var report struct {
		Status []struct {
			Kernel    string
			Livepatch struct {
				State string
				Fixes []struct {
					Name    string
					Patched bool
				}
			}
		}
	}
	if json.Unmarshal(data, &report) != nil || len(report.Status) == 0 {
		return false
	}
	active := report.Status[0]
	if active.Kernel == "" || (active.Kernel != kernel && active.Kernel != signature) || !strings.EqualFold(active.Livepatch.State, "applied") {
		return false
	}
	for _, fix := range active.Livepatch.Fixes {
		if fix.Patched && strings.EqualFold(fix.Name, cve) {
			return true
		}
	}
	return false
}
