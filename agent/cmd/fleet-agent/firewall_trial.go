package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// A separate local systemd service owns the timeout. No portal connection,
// agent poll, browser session or running agent process is needed to restore.
const firewallTrialDir = "/var/lib/fleet-firewall"
const firewallGrace = 60 * time.Second

var trialKey = regexp.MustCompile("^[a-f0-9-]{36}$")

type firewallTrial struct {
	ID       string
	Expires  int64
	Snapshot firewallBackup
}

type firewallGuard struct {
	dir      string
	now      func() time.Time
	snapshot func(string) (firewallBackup, error)
	restore  func(firewallBackup) error
	start    func(string) error
}

func localFirewallGuard() firewallGuard {
	return firewallGuard{
		dir: firewallTrialDir, now: time.Now,
		snapshot: captureFirewall, restore: restoreFirewall,
		start: func(id string) error {
			executable, err := os.Executable()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			out, err := systemFirewallOps().run(ctx, "systemd-run", "--collect", "--unit=fleet-firewall-"+id, "--property=Type=exec", "--property=Restart=on-failure", "--property=RestartSec=5s", executable, "--watch-firewall", id)
			if err != nil {
				return fmt.Errorf("cannot start local rollback service: %w: %s", err, out)
			}
			return nil
		},
	}
}

func (g firewallGuard) lock() (func(), error) {
	if err := os.MkdirAll(g.dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(g.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe firewall backup directory")
	}
	f, err := os.OpenFile(filepath.Join(g.dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func (g firewallGuard) read() (*firewallTrial, error) {
	b, err := os.ReadFile(filepath.Join(g.dir, "pending.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t firewallTrial
	if err = json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (g firewallGuard) save(t *firewallTrial) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return writeAgentUpdateBytes(filepath.Join(g.dir, "pending.json"), 0600, b)
}

func (g firewallGuard) finish(t *firewallTrial, keep bool) error {
	outcome := "confirmed"
	if !keep {
		if err := g.restore(t.Snapshot); err != nil {
			return fmt.Errorf("firewall restore failed, retrying: %w", err)
		}
		outcome = "restored"
	}
	if err := writeAgentUpdateBytes(filepath.Join(g.dir, "last"), 0600, []byte(t.ID+" "+outcome)); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(g.dir, "pending.json")); err != nil {
		return err
	}
	log.Printf("firewall trial %s %s", t.ID, outcome)
	return nil
}

// On restart, recover a pending change before accepting new jobs. Concurrent
// watchdogs serialize on the same lock and never restore a later trial.
func (g firewallGuard) watch(id string) error {
	for {
		unlock, err := g.lock()
		if err != nil {
			return err
		}
		t, err := g.read()
		if err != nil || t == nil || (id != "" && t.ID != id) {
			unlock()
			return err
		}
		id = t.ID
		left := time.UnixMilli(t.Expires).Sub(g.now())
		if left <= 0 || left > firewallGrace {
			err = g.finish(t, false)
			unlock()
			return err
		}
		unlock()
		time.Sleep(min(left, time.Second))
	}
}

func (g firewallGuard) apply(job *Job, change func(string) (string, string, int, string)) (string, error) {
	unlock, err := g.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	t, err := g.read()
	if err != nil {
		return "", err
	}
	now := g.now()
	if job.Action == "confirm" || job.Action == "rollback" {
		if !trialKey.MatchString(job.TrialID) {
			return "", errors.New("invalid firewall change ID")
		}
		if t == nil {
			last, _ := os.ReadFile(filepath.Join(g.dir, "last"))
			if string(last) == job.TrialID+" restored" && job.Action == "rollback" {
				return "Previous firewall restored.", nil
			}
			if string(last) == job.TrialID+" confirmed" && job.Action == "confirm" {
				return "Firewall change confirmed.", nil
			}
			return "", errors.New("no matching pending firewall change; scan again")
		}
		if t.ID != job.TrialID {
			return "", errors.New("different firewall change pending")
		}
		keep := job.Action == "confirm" && now.UnixMilli() < t.Expires && t.Expires <= now.Add(firewallGrace).UnixMilli()
		if err = g.finish(t, keep); err != nil {
			return "", err
		}
		if keep {
			return "Firewall change confirmed.", nil
		}
		if job.Action == "confirm" {
			return "", errors.New("confirmation expired; previous firewall restored")
		}
		return "Previous firewall restored.", nil
	}
	action, guarded := strings.CutPrefix(job.Action, "trial-")
	if !guarded || !trialKey.MatchString(job.JobID) || job.RunBeforeUnix <= now.Unix() {
		return "", errors.New("unprotected or expired firewall action; update the portal and retry")
	}
	if job.TrialID != "" {
		if action != "delete-rules" || t == nil || job.TrialID != t.ID || now.UnixMilli() >= t.Expires {
			return "", errors.New("firewall edit expired or changed; scan again")
		}
	} else {
		if t != nil {
			return "", errors.New("confirm or revert the pending firewall change first")
		}
		backup, err := g.snapshot(action)
		if err != nil {
			return "", fmt.Errorf("cannot prepare firewall rollback: %w", err)
		}
		if g.now().Unix() >= job.RunBeforeUnix {
			return "", errors.New("firewall request expired before applying")
		}
		// Until the mutation completes, a crash must trigger immediate recovery.
		t = &firewallTrial{ID: job.JobID, Snapshot: backup}
		if err = g.save(t); err != nil {
			return "", err
		}
		if err = g.start(t.ID); err != nil {
			os.Remove(filepath.Join(g.dir, "pending.json"))
			return "", err
		}
	}
	stdout, stderr, code, msg := change(action)
	if code != 0 || msg != "" {
		err = fmt.Errorf("%s %s %s", msg, stderr, stdout)
	} else {
		t.Expires = g.now().Add(firewallGrace).UnixMilli()
		err = g.save(t)
	}
	if err != nil {
		if undo := g.finish(t, false); undo != nil {
			return "", errors.Join(err, undo)
		}
		return "", fmt.Errorf("%w. Previous firewall restored", err)
	}
	var detail struct {
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(stdout), &detail) != nil {
		detail.Message = stdout
	}
	b, _ := json.Marshal(map[string]any{"trial_id": t.ID, "expires_ms": t.Expires, "message": detail.Message})
	return string(b), nil
}

func guardedFirewallJob(ctx context.Context, job *Job, serverURL string) (string, string, int, string) {
	if os.Geteuid() != 0 {
		return "", "", 1, "firewall recovery requires a root agent with systemd"
	}
	out, err := localFirewallGuard().apply(job, func(action string) (string, string, int, string) {
		if action == "delete-rules" {
			return deleteSelectedFirewallRules(ctx, job.Rules, systemFirewallOps())
		}
		return controlFirewall(ctx, action, job.Port, job.Protocol, job.Source, job.Service, serverURL)
	})
	if err != nil {
		return "", "", 1, err.Error()
	}
	return out, "", 0, ""
}

func (g firewallGuard) withReceipt(stdout string) string {
	var report map[string]any
	b, err := os.ReadFile(filepath.Join(g.dir, "last"))
	if err != nil || json.Unmarshal([]byte(stdout), &report) != nil || report == nil {
		return stdout
	}
	id, status, ok := strings.Cut(string(b), " ")
	if !ok || !trialKey.MatchString(id) {
		return stdout
	}
	report["last_trial"] = map[string]string{"trial_id": id, "status": status}
	out, err := json.Marshal(report)
	if err != nil {
		return stdout
	}
	return string(out)
}
