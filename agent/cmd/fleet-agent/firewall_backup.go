package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Only the rule stores changed by portal actions are backed up. UFW rule
// order and family are significant; replaying "ufw show added" loses both.
type firewallBackup struct {
	Backend string
	Active  bool
	Enabled bool
	Files   map[string][]byte
	Rules   []FirewallRule
	Stores  []zoneStore
}

var ufwConfigFiles = []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf"}

type zoneStore struct {
	Zone      string
	Permanent bool
	Entries   map[string][]string
}

func captureFirewall(action string) (firewallBackup, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ops := systemFirewallOps()
	state, err := inspectFirewall(ctx, ops)
	b := firewallBackup{Backend: state.backend, Active: state.active}
	if err != nil {
		return b, err
	}
	if state.backend == "ufw" {
		b.Files = map[string][]byte{}
		for _, path := range ufwConfigFiles {
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return b, fmt.Errorf("cannot back up %s", path)
			}
			if b.Files[path], err = os.ReadFile(path); err != nil {
				return b, err
			}
		}
		b.Rules, err = savedUfwRules(ctx, ops)
		return b, err
	}
	if state.backend != "firewalld" {
		return b, errors.New("unsupported firewall")
	}
	out, _ := ops.run(ctx, "systemctl", "is-enabled", "firewalld")
	switch strings.TrimSpace(string(out)) {
	case "enabled":
		b.Enabled = true
	case "disabled":
	default:
		return b, errors.New("unsupported firewalld boot state")
	}
	cmd := "firewall-cmd"
	if !b.Active {
		cmd = "firewall-offline-cmd"
	}
	list := "--get-default-zone"
	if (action == "enable" && !b.Active) || (action == "disable" && b.Active) {
		list = "--get-zones"
	}
	zones, err := ops.privileged(ctx, cmd, list)
	if err != nil || len(strings.Fields(string(zones))) == 0 {
		return b, errors.New("cannot list firewalld zones")
	}
	for _, zone := range strings.Fields(string(zones)) {
		if !safeZone(zone) {
			return b, errors.New("unsupported firewalld zone")
		}
		for _, permanent := range []bool{true, false} {
			if !b.Active && !permanent {
				continue
			}
			store := zoneStore{Zone: zone, Permanent: permanent}
			store.Entries, err = store.read(ctx, ops, b.Active)
			if err != nil {
				return b, err
			}
			b.Stores = append(b.Stores, store)
		}
	}
	return b, nil
}

func (s zoneStore) command(ctx context.Context, ops firewallOps, active bool, option string) (string, error) {
	cmd := "firewall-cmd"
	args := []string{"--zone=" + s.Zone, option}
	if !active {
		cmd = "firewall-offline-cmd"
	} else if s.Permanent {
		args = append([]string{"--permanent"}, args...)
	}
	out, err := ops.privileged(ctx, cmd, args...)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", cmd, s.Zone, err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

var zoneKinds = []string{"service", "port", "rich-rule"}

func (s zoneStore) read(ctx context.Context, ops firewallOps, active bool) (map[string][]string, error) {
	entries := map[string][]string{}
	for _, kind := range zoneKinds {
		out, err := s.command(ctx, ops, active, "--list-"+kind+"s")
		if err != nil {
			return nil, err
		}
		if out == "" {
			continue
		}
		values := strings.Fields(out)
		if kind == "rich-rule" {
			values = strings.Split(out, "\n")
		}
		slices.Sort(values)
		entries[kind] = values
	}
	return entries, nil
}

func (s zoneStore) restore(ctx context.Context, ops firewallOps, active bool) error {
	current, err := s.read(ctx, ops, active)
	if err != nil || reflect.DeepEqual(current, s.Entries) {
		return err
	}
	// Restore missing access first. Never reload permanent settings over the
	// runtime store: e.g. a temporary ssh allow may exist only at runtime.
	for _, op := range []string{"add", "remove"} {
		wanted, existing := s.Entries, current
		if op == "remove" {
			wanted, existing = current, s.Entries
		}
		for _, kind := range zoneKinds {
			for _, value := range wanted[kind] {
				if !slices.Contains(existing[kind], value) {
					if _, err := s.command(ctx, ops, active, "--"+op+"-"+kind+"="+value); err != nil {
						return err
					}
				}
			}
		}
	}
	after, err := s.read(ctx, ops, active)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(after, s.Entries) {
		return fmt.Errorf("cannot verify restored zone %s", s.Zone)
	}
	return nil
}

func restoreFirewall(b firewallBackup) error {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	ops := systemFirewallOps()
	run := func(command string, args ...string) error {
		out, err := ops.privileged(ctx, command, args...)
		if err != nil {
			return fmt.Errorf("%s: %w: %s", command, err, out)
		}
		return nil
	}
	switch b.Backend {
	case "ufw":
		if !b.Active {
			if err := run("ufw", "--force", "disable"); err != nil {
				return err
			}
		}
		for _, path := range ufwConfigFiles {
			contents, ok := b.Files[path]
			if !ok {
				return fmt.Errorf("missing backup for %s", path)
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("unsafe UFW file %s", path)
			}
			if err := writeAgentUpdateBytes(path, info.Mode().Perm(), contents); err != nil {
				return err
			}
		}
		if b.Active {
			if err := run("ufw", "--force", "enable"); err != nil {
				return err
			}
		}
		rules, err := savedUfwRules(ctx, ops)
		if err != nil || !reflect.DeepEqual(rules, b.Rules) {
			return errors.New("cannot verify restored UFW rules")
		}
	case "firewalld":
		verb := "stop"
		if b.Active {
			verb = "start"
		}
		if err := run("systemctl", verb, "firewalld"); err != nil {
			return err
		}
		boot := "disable"
		if b.Enabled {
			boot = "enable"
		}
		if err := run("systemctl", boot, "firewalld"); err != nil {
			return err
		}
		for _, store := range b.Stores {
			if err := store.restore(ctx, ops, b.Active); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid firewall backup")
	}
	_, active, err := inspectFirewallManagers(ctx, ops)
	if err != nil || slices.Contains(active, b.Backend) != b.Active {
		return errors.New("cannot verify restored firewall state")
	}
	return nil
}
