package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

// Host-specific checks are configured locally. The controller cannot supply URLs or paths.
type patchHealth struct {
	Port        int    `json:"http_port"`
	Path        string `json:"http_path"`
	BackupHours int    `json:"max_backup_age_hours"`
}

func loadHealth() (patchHealth, error) {
	var config patchHealth
	data, err := os.ReadFile("/etc/fleet-agent/patch-health.json")
	if errors.Is(err, os.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return config, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if !json.Valid(data) || decoder.Decode(&config) != nil || config.Port < 0 || config.Port > 65535 || config.BackupHours < 0 || config.BackupHours > 8760 ||
		(config.Port > 0 && !strings.HasPrefix(config.Path, "/")) || (config.Port == 0 && config.Path != "") {
		return config, errors.New("invalid local patch health configuration")
	}
	return config, nil
}

func (cfg patchHealth) checkHTTP(ctx context.Context) error {
	if cfg.Port == 0 {
		return nil
	}
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d%s", cfg.Port, cfg.Path), nil)
	if err != nil {
		return errors.New("invalid local health path")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("local HTTP probe unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("local HTTP probe returned %d", resp.StatusCode)
	}
	return nil
}

func (cfg patchHealth) ready(ctx context.Context, manager string) error {
	if cfg.BackupHours > 0 {
		info, err := os.Stat("/var/lib/fleet-agent/backup-verified")
		if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) < 0 || time.Since(info.ModTime()) > time.Duration(cfg.BackupHours)*time.Hour {
			return errors.New("fresh local backup verification marker required")
		}
	}
	for _, path := range []string{"/", "/var", "/usr"} {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(path, &fs); err != nil {
			return err
		}
		if fs.Bavail*uint64(fs.Bsize) < 512<<20 {
			return fmt.Errorf("less than 512 MiB available on %s", path)
		}
	}
	var cmd *exec.Cmd
	switch manager {
	case "dpkg":
		cmd = internal.PackageCommand(ctx, "apt-get", "-s", "check")
	case "rpm":
		tool := internal.RPMFrontend()
		if tool == "" {
			return errors.New("no RPM frontend available")
		}
		cmd = internal.PackageCommand(ctx, tool, "check")
	default:
		return errors.New("unsupported package manager")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("package consistency check: %w: %.512s", err, out)
	}
	return cfg.checkHTTP(ctx)
}

func failedUnits(ctx context.Context) (map[string]bool, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--state=failed", "--plain", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, fmt.Errorf("read failed services: %w", err)
	}
	units := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && filepath.Ext(fields[0]) == ".service" {
			units[fields[0]] = true
		}
	}
	return units, nil
}

func checkedPatch(ctx context.Context, client *http.Client, serverURL, token string, job *Job) (cveAutoPatchResult, string, error) {
	manager := internal.DetectPackageManager()
	result := cveAutoPatchResult{Manager: manager, Outcome: "failed"}
	if job.RunBeforeUnix <= time.Now().Unix() {
		return result, "", errors.New("maintenance window expired")
	}
	cfg, err := loadHealth()
	if err != nil {
		return result, "", err
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err = cfg.ready(check, manager); err != nil {
		return result, "", fmt.Errorf("pre-flight: %w", err)
	}
	before, err := failedUnits(check)
	if err != nil {
		return result, "", err
	}
	result, output, err := runCVEAutoPatch(ctx, client, serverURL, token, job.CVE, job.RunBeforeUnix, manager, job.RelatedCVEs...)
	result.PreflightOK = true
	after, scanErr := failedUnits(ctx)
	for unit := range after {
		if !before[unit] {
			scanErr = errors.Join(scanErr, fmt.Errorf("new failed service: %s", unit))
		}
	}
	post := errors.Join(scanErr, cfg.checkHTTP(ctx))
	result.HealthOK = post == nil
	return result, output, errors.Join(err, post)
}
