package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	fleetSudoersDir    = "/etc/sudoers.d"
	fleetSudoersPrefix = "fleet-"
	legacyRestricted   = " ALL=(root) NOPASSWD: /usr/bin/apt, /usr/bin/apt-get, /bin/systemctl, /usr/sbin/reboot, /sbin/reboot\n"
)

func validFleetSSHUsername(username string) bool {
	return username != "" && username != "ALL" && username != "root" &&
		!strings.HasPrefix(username, "-") && shellEscape(username) == username
}

func fleetSudoersPath(dir, username string) string {
	return filepath.Join(dir, fleetSudoersPrefix+username)
}

func fleetSudoersRule(username, profile string) string {
	if profile == "A" {
		return username + " ALL=(ALL) NOPASSWD:ALL\n"
	}
	return username + " ALL=(root) NOPASSWD: NOSETENV: /usr/bin/apt-get update, /usr/bin/dnf makecache, /usr/bin/yum makecache, /usr/bin/systemctl reboot, /bin/systemctl reboot\n"
}

func installFleetSudoers(ctx context.Context, path, rule string) error {
	// Sudo ignores include filenames with dots. Validate the staged file before
	// making it visible with an atomic rename in the same directory.
	file, err := os.CreateTemp(filepath.Dir(path), ".fleet-sudoers-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.WriteString(rule); err != nil {
		return err
	}
	if err := file.Chmod(0440); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "/usr/sbin/visudo", "-cf", file.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("validate sudoers: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return os.Rename(file.Name(), path)
}

func migrateRestrictedSudoers(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		username, managed := strings.CutPrefix(entry.Name(), fleetSudoersPrefix)
		if !managed || !entry.Type().IsRegular() || !validFleetSSHUsername(username) {
			continue
		}
		path := fleetSudoersPath(dir, username)
		info, err := entry.Info()
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect %s: %w", path, err))
			continue
		}
		// Only migrate the exact, root-owned rule written by the old agent.
		if info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() != int64(len(username+legacyRestricted)) {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("read %s: %w", path, err))
			continue
		}
		if string(data) == username+legacyRestricted {
			if err := installFleetSudoers(ctx, path, fleetSudoersRule(username, "B")); err != nil {
				failures = append(failures, fmt.Errorf("replace %s: %w", path, err))
			}
		}
	}
	return errors.Join(failures...)
}
