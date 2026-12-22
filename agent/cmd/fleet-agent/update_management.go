package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

// Never edit distribution configuration or disable a timer permanently.
// Only a fresh, per-service lease can skip a scheduled installer. Metadata
// downloads, manual package commands and already running jobs are unaffected.
const runtimeUnits = "/run/systemd/system"
const leaseName = "90-linux-guardian-update-lease.conf"

var installerUnits = []string{"apt-daily-upgrade", "dnf-automatic-install", "dnf-automatic", "dnf5-automatic"}

type updateSource struct {
	Timer    string `json:"timer"`
	Active   bool   `json:"active"`
	Enabled  bool   `json:"enabled"`
	Installs bool   `json:"installs"`
	Held     bool   `json:"held"`
}
type updateStatus struct {
	AgentID   string         `json:"agent_id"`
	Backend   string         `json:"backend"`
	Sources   []updateSource `json:"sources"`
	Error     string         `json:"error,omitempty"`
	CanManage bool           `json:"can_manage"`
}
type updateDirective struct {
	Hold bool `json:"hold"`
}

func updateCommand(command *exec.Cmd) (string, error) {
	command.Env = append(os.Environ(), "LC_ALL=C")
	out, err := command.Output()
	return strings.TrimSpace(string(out)), err
}

func aptAutomatic(out string) (bool, error) {
	flags := map[string]string{"Enable": "1", "Unattended-Upgrade": "0"}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		for key := range flags {
			if f[0] == "APT::Periodic::"+key {
				flags[key] = strings.Trim(f[1], "\";")
			}
		}
	}
	for _, v := range flags {
		if v == "0" || v == "false" {
			return false, nil
		}
		if v == "always" || v == "true" {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimRight(v, "dhms")); err != nil || n < 1 {
			return false, fmt.Errorf("unknown APT periodic interval")
		}
	}
	return true, nil
}

func dnfApply(root string, five bool) (bool, error) {
	paths := []string{"/etc/dnf/automatic.conf"}
	if five {
		paths = []string{"/usr/share/dnf5/dnf5-plugins/automatic.conf", "/usr/share/dnf5/dnf5-plugins/automatic.conf.d/*.conf", "/etc/dnf/dnf5-plugins/automatic.conf", "/etc/dnf/automatic.conf", "/etc/dnf/automatic.conf.d/*.conf"}
	}
	apply := false
	for _, pattern := range paths {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return false, err
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				return false, err
			}
			commands := false
			scanner := bufio.NewScanner(strings.NewReader(string(data)))
			for scanner.Scan() {
				line := strings.ToLower(strings.TrimSpace(strings.SplitN(strings.SplitN(scanner.Text(), "#", 2)[0], ";", 2)[0]))
				if strings.HasPrefix(line, "[") {
					commands = line == "[commands]"
					continue
				}
				k, v, ok := strings.Cut(line, "=")
				if ok && commands && strings.TrimSpace(k) == "apply_updates" {
					switch strings.TrimSpace(v) {
					case "true", "1", "yes", "on":
						apply = true
					case "false", "0", "no", "off":
						apply = false
					default:
						return false, fmt.Errorf("unknown DNF apply_updates setting")
					}
				}
			}
			if err := scanner.Err(); err != nil {
				return false, err
			}
		}
	}
	return apply, nil
}

func leasePath(root, unit string) string { return filepath.Join(root, unit+".service.d", leaseName) }

func leaseContent(unit string) string {
	// The path is compiled from installerUnits, never from portal input.
	// find prints nothing on expiry, missing file or reboot, allowing the OS job.
	return "[Service]\nExecCondition=:/bin/sh -c 'test -z \"$(/usr/bin/find " + leasePath(runtimeUnits, unit) + " -mmin -10 -print 2>/dev/null)\"'\n"
}

func leaseState(root, unit string) (bool, bool, error) {
	path := leasePath(root, unit)
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, false, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return false, false, fmt.Errorf("cannot verify %s lease", unit)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != leaseContent(unit) {
		return false, false, fmt.Errorf("refusing to overwrite custom %s override", unit)
	}
	return true, time.Since(fi.ModTime()) < 10*time.Minute, nil
}

func changeLease(root, unit string, hold bool) (bool, error) {
	exists, _, err := leaseState(root, unit)
	if err != nil {
		return false, err
	}
	path := leasePath(root, unit)
	if !hold {
		if !exists {
			return false, nil
		}
		if err := os.Remove(path); err != nil {
			return false, err
		}
		_ = os.Remove(filepath.Dir(path)) // only if empty
		return true, nil
	}
	if exists {
		now := time.Now()
		return false, os.Chtimes(path, now, now)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return false, err
	}
	_, err = f.WriteString(leaseContent(unit))
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(path)
		return false, fmt.Errorf("cannot create %s lease", unit)
	}
	return true, nil
}

func detectUpdates(ctx context.Context, id string) (updateStatus, error) {
	st := updateStatus{AgentID: id, Sources: []updateSource{}}
	manager := internal.DetectPackageManager()
	var aptEnabled bool
	switch manager {
	case "dpkg":
		st.Backend = "apt"
		if _, err := exec.LookPath("/usr/bin/unattended-upgrade"); err == nil {
			out, err := updateCommand(exec.CommandContext(ctx, "/usr/bin/apt-config", "dump"))
			if err != nil {
				return st, fmt.Errorf("APT configuration unavailable")
			}
			aptEnabled, err = aptAutomatic(out)
			if err != nil {
				return st, err
			}
		}
	case "rpm":
		st.Backend = "dnf"
	default:
		st.Backend = "unknown"
		return st, fmt.Errorf("unsupported package manager")
	}
	units := append([]string{"apt-daily", "dnf-makecache", "dnf-automatic-download", "dnf-automatic-notifyonly"}, installerUnits...)
	for _, unit := range units {
		if strings.HasPrefix(unit, "apt") != (manager == "dpkg") {
			continue
		}
		timer := unit + ".timer"
		out, err := updateCommand(exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "LoadState,ActiveState,UnitFileState,Unit", timer))
		if strings.Contains(out, "LoadState=not-found") {
			continue
		}
		if err != nil || !strings.Contains(out, "LoadState=") {
			return st, fmt.Errorf("cannot inspect %s", timer)
		}
		if (unit != "dnf-makecache" && unit != "apt-daily") && strings.Contains(out, "LoadState=loaded") && !strings.Contains(out, "Unit="+unit+".service") {
			return st, fmt.Errorf("custom service target for %s", timer)
		}
		if strings.HasPrefix(unit, "dnf5") {
			st.Backend = "dnf5"
		}
		installs := unit == "dnf-automatic-install" || (unit == "apt-daily-upgrade" && aptEnabled)
		if unit == "dnf-automatic" || unit == "dnf5-automatic" {
			installs, err = dnfApply("/", unit == "dnf5-automatic")
			if err != nil {
				return st, err
			}
		}
		_, held, err := leaseState(runtimeUnits, unit)
		if err != nil {
			return st, err
		}
		if held {
			loaded, err := updateCommand(exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "ExecCondition", unit+".service"))
			if err != nil || !strings.Contains(loaded, leasePath(runtimeUnits, unit)) {
				return st, fmt.Errorf("%s lease is not loaded", unit)
			}
		}
		st.Sources = append(st.Sources, updateSource{
			Timer: timer, Active: strings.Contains(out, "ActiveState=active"),
			Enabled: strings.Contains(out, "UnitFileState=enabled"), Installs: installs, Held: held,
		})
	}
	_, err := os.Stat("/usr/bin/find")
	st.CanManage = os.Geteuid() == 0 && err == nil
	return st, nil
}

func nativeBaseline(st updateStatus, err error) string {
	if err != nil {
		return "unknown"
	}
	for _, source := range st.Sources {
		if source.Installs && source.Active && !source.Held {
			return "pass"
		}
	}
	return "fail"
}

func reconcileUpdates(ctx context.Context, st updateStatus, hold bool) (bool, error) {
	changed := false
	var failure error
	for _, unit := range installerUnits {
		want := false
		for _, s := range st.Sources {
			if s.Timer == unit+".timer" && s.Installs && (s.Active || s.Enabled) {
				want = true
			}
		}
		modified, err := changeLease(runtimeUnits, unit, hold && want)
		if err != nil {
			failure = err
		}
		changed = changed || modified
	}
	if changed {
		if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "daemon-reload").Run(); err != nil {
			return changed, fmt.Errorf("systemd reload failed")
		}
	}
	return changed, failure
}

// A failed probe must not advertise partial timer information or authorize a hold.
func updateReport(id string, status updateStatus, err error) updateStatus {
	if err != nil {
		return updateStatus{AgentID: id, Backend: "unknown", Sources: []updateSource{}, Error: err.Error()}
	}
	return status
}

func observeUpdates(ctx context.Context, id string) updateStatus {
	status, err := detectUpdates(ctx, id)
	return updateReport(id, status, err)
}

func updateManagementLoop(client *http.Client, server, id string, token func() string) {
	if !strings.HasPrefix(server, "https://") {
		return
	}
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		st := observeUpdates(ctx, id)
		body, code := postJSON(client, server+"/agent/update-management", st, token())
		var directive updateDirective
		if code == http.StatusOK && json.Unmarshal(body, &directive) == nil && os.Geteuid() == 0 {
			changed, changeErr := reconcileUpdates(ctx, st, directive.Hold && st.CanManage)
			if changed || changeErr != nil {
				st = observeUpdates(ctx, id)
				if changeErr != nil {
					st.Error = changeErr.Error()
				}
				mustPostJSON(client, server+"/agent/update-management", st, token())
			}
		}
		cancel()
		time.Sleep(time.Minute)
	}
}
