package internal

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

func DetectPackageManager() string {
	_, dpkgErr := exec.LookPath("dpkg-query")
	_, rpmErr := exec.LookPath("rpm")
	return selectPackageManager(readOSReleaseMap(), dpkgErr == nil, rpmErr == nil)
}

func selectPackageManager(release map[string]string, hasDpkg, hasRPM bool) string {
	family := nativePackageManager(release)
	if hasDpkg && (family == "dpkg" || (family == "" && !hasRPM)) {
		return "dpkg"
	}
	if hasRPM && (family == "rpm" || (family == "" && !hasDpkg)) {
		return "rpm"
	}
	return ""
}

func nativePackageManager(release map[string]string) string {
	for _, id := range strings.Fields(strings.ToLower(release["ID"] + " " + release["ID_LIKE"])) {
		switch id {
		case "debian", "ubuntu", "linuxmint", "pop", "raspbian", "kali", "devuan":
			return "dpkg"
		case "rhel", "redhat", "fedora", "centos", "rocky", "almalinux", "ol", "oracle", "amzn", "scientific", "suse", "opensuse":
			return "rpm"
		}
	}
	return ""
}

func RPMFrontend() string {
	for _, frontend := range []string{"dnf", "dnf5", "yum"} {
		if _, err := exec.LookPath(frontend); err == nil {
			return frontend
		}
	}
	return ""
}

func PackageCommand(ctx context.Context, frontend string, args ...string) *exec.Cmd {
	if os.Geteuid() == 0 {
		return exec.CommandContext(ctx, frontend, args...)
	}
	return exec.CommandContext(ctx, "sudo", append([]string{"-n", frontend}, args...)...)
}

func IsDNF5(ctx context.Context, frontend string) (bool, error) {
	if frontend == "dnf5" {
		return true, nil
	}
	cmd := exec.CommandContext(ctx, frontend, "--version")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(out))), "dnf5 "), err
}
