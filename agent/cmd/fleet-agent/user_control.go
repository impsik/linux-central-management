package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A password lock alone is normal for an SSH key account. Never persist or
// report a password field. Remember only what our own lock needs to reverse.
type accountState struct {
	UID              int
	Shell            string
	Expiry           string
	PasswordDisabled bool
}

type localAccount struct {
	accountState
	canUnlockPassword bool
	emptyPassword     bool
}

func lockedPasswordStatus(status string) bool { return status == "L" || status == "LK" }

func passwordDisabled(field string) bool {
	return strings.HasPrefix(field, "!") || strings.HasPrefix(field, "*")
}

func parseAccount(name, passwd, shadow string) (localAccount, error) {
	p := strings.Split(strings.TrimSuffix(passwd, "\n"), ":")
	s := strings.Split(strings.TrimSuffix(shadow, "\n"), ":")
	if len(p) != 7 || len(s) != 9 || p[0] != name || s[0] != name {
		return localAccount{}, errors.New("invalid local account record")
	}
	uid, err := strconv.Atoi(p[2])
	if err != nil || uid < 1000 || uid == 65534 {
		return localAccount{}, errors.New("cannot change a system account")
	}
	// Removing exactly one lock marker must leave a usable hash, never an
	// empty password, another lock marker, or an account placeholder.
	field := s[1]
	canUnlock := strings.HasPrefix(field, "!$") && strings.Count(field, "$") >= 3
	return localAccount{accountState{uid, p[6], s[7], passwordDisabled(field)}, canUnlock, field == ""}, nil
}

func readLocalAccount(ctx context.Context, name string) (localAccount, error) {
	p, err := exec.CommandContext(ctx, "getent", "-s", "files", "passwd", name).Output()
	if err != nil {
		return localAccount{}, errors.New("local user not found")
	}
	s, err := exec.CommandContext(ctx, "getent", "-s", "files", "shadow", name).Output()
	if err != nil {
		return localAccount{}, errors.New("cannot read local account status")
	}
	return parseAccount(name, string(p), string(s))
}

func (a localAccount) guardianLocked() bool {
	return a.Expiry == "1" && a.Shell == "/usr/sbin/nologin" && a.PasswordDisabled
}

func unlockState(a localAccount, saved *accountState) (accountState, error) {
	if !a.guardianLocked() {
		return accountState{}, errors.New("no matching Guardian lock, check local account policy")
	}
	// Older agents set a fixed expiry and shell without saving the original.
	if saved == nil {
		saved = &accountState{UID: a.UID, Shell: "/bin/bash", PasswordDisabled: !a.canUnlockPassword}
	}
	if saved.UID != a.UID || saved.Shell == "" || !filepath.IsAbs(saved.Shell) {
		return accountState{}, errors.New("account changed since lock, check local account policy")
	}
	if !saved.PasswordDisabled && !a.canUnlockPassword {
		return accountState{}, errors.New("password changed since lock, refusing to enable password login")
	}
	return *saved, nil
}

var accountControlMu sync.Mutex

func controlUser(ctx context.Context, username, action string) (string, string, int, string) {
	if username == "" || strings.HasPrefix(username, "-") || shellEscape(username) != username || username == "root" {
		return "", "", 1, "invalid or protected username"
	}
	if action != "user-lock" && action != "user-unlock" {
		return "", "", 1, "invalid account action"
	}
	accountControlMu.Lock()
	defer accountControlMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	msg, err := changeAccount(ctx, username, action)
	if err != nil {
		return "", err.Error(), 1, err.Error()
	}
	return msg, "", 0, ""
}

func changeAccount(ctx context.Context, name, action string) (string, error) {
	a, err := readLocalAccount(ctx, name)
	if err != nil {
		return "", err
	}
	const dir = "/var/lib/fleet-agent/account-locks"
	if err := os.MkdirAll(dir, 0700); err != nil || !trustedFile(filepath.Dir(dir), true) || !trustedFile(dir, true) {
		return "", errors.New("cannot access private account lock directory")
	}
	path := filepath.Join(dir, name+".json")
	var args []string
	var saved *accountState
	var target accountState
	if action == "user-lock" {
		if a.guardianLocked() {
			return "Account locked", nil
		}
		if a.Shell == "" || !filepath.IsAbs(a.Shell) || a.Shell == "/bin/false" || filepath.Base(a.Shell) == "nologin" {
			return "", errors.New("account already has a restricted shell")
		}
		state := a.accountState
		state.PasswordDisabled = state.PasswordDisabled || a.emptyPassword
		data, err := json.Marshal(state)
		if err != nil {
			return "", err
		}
		if err = os.WriteFile(path+".tmp", data, 0600); err != nil {
			return "", err
		}
		if err = os.Rename(path+".tmp", path); err != nil {
			return "", err
		}
		args = []string{"--expiredate", "1", "--shell", "/usr/sbin/nologin"}
		if !a.PasswordDisabled {
			args = append(args, "--lock")
		}
	} else {
		if !a.guardianLocked() && a.Expiry == "" && a.Shell != "/bin/false" && filepath.Base(a.Shell) != "nologin" && !a.emptyPassword {
			return accountMessage(a), nil
		}
		data, readErr := os.ReadFile(path)
		if readErr == nil {
			saved = new(accountState)
			if json.Unmarshal(data, saved) != nil {
				return "", errors.New("invalid saved account state")
			}
		} else if !os.IsNotExist(readErr) {
			return "", readErr
		}
		target, err = unlockState(a, saved)
		if err != nil {
			return "", err
		}
		args = []string{"--expiredate", target.Expiry, "--shell", target.Shell}
		if !target.PasswordDisabled {
			args = append(args, "--unlock")
		}
	}
	// Change shell, expiry and (only when appropriate) password lock together.
	argv := append([]string{"-n", "usermod"}, args...)
	if err := exec.CommandContext(ctx, "sudo", append(argv, name)...).Run(); err != nil {
		return "", fmt.Errorf("could not update account with usermod: %w", err)
	}
	after, err := readLocalAccount(ctx, name)
	if err != nil {
		return "", err
	}
	if after.UID != a.UID || after.emptyPassword {
		return "", errors.New("account verification failed")
	}
	if action == "user-lock" {
		if !after.guardianLocked() {
			return "", errors.New("account lock not confirmed")
		}
		return "Account locked", nil
	}
	if after.accountState != target {
		return "", errors.New("account unlock not confirmed")
	}
	if saved != nil {
		if err := os.Remove(path); err != nil {
			return "", err
		}
	}
	return accountMessage(after), nil
}

func accountMessage(a localAccount) string {
	if a.PasswordDisabled {
		return `{"password_login_disabled":true}`
	}
	return `{"password_login_disabled":false}`
}
