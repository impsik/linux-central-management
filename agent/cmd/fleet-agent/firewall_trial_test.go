package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const guardID = "11111111-1234-1234-1234-123456789012"
const otherID = "22222222-1234-1234-1234-123456789012"

func TestFirewallTrial(t *testing.T) {
	for _, test := range []string{"confirm", "rollback", "timeout", "crash", "restart", "failure", "no-watchdog", "late", "wrong-id", "stale", "edit", "concurrent", "failed-restore"} {
		t.Run(test, func(t *testing.T) {
			now := time.Unix(1900000000, 0)
			snapshots, changes, restores := 0, 0, 0
			g := firewallGuard{
				dir: t.TempDir(), now: func() time.Time { return now },
				snapshot: func(action string) (firewallBackup, error) {
					snapshots++
					return firewallBackup{Backend: "ufw", Active: true}, nil
				},
				restore: func(b firewallBackup) error {
					if b.Backend != "ufw" || !b.Active {
						t.Fatal("lost backup")
					}
					restores++
					if test == "failed-restore" && restores == 1 {
						return errors.New("busy")
					}
					return nil
				},
				start: func(string) error {
					if test == "no-watchdog" {
						return errors.New("not available")
					}
					return nil
				},
			}
			if err := os.Chmod(g.dir, 0700); err != nil {
				t.Fatal(err)
			}
			job := &Job{JobID: guardID, Action: "trial-allow", RunBeforeUnix: now.Unix() + 120}
			change := func(action string) (string, string, int, string) {
				changes++
				if test == "failure" {
					return "", "", 1, "verification failed"
				}
				return "ok", "", 0, ""
			}
			if test == "stale" {
				job.RunBeforeUnix = now.Unix()
			}
			_, err := g.apply(job, change)
			if test == "no-watchdog" || test == "stale" {
				if err == nil || changes != 0 {
					t.Fatal("unprotected change")
				}
				return
			}
			if test == "failure" {
				if err == nil || restores != 1 {
					t.Fatal("failed mutation not rolled back")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			state, err := g.read()
			if err != nil || state == nil || state.Expires != now.Add(time.Minute).UnixMilli() {
				t.Fatal("missing deadline")
			}
			decision := &Job{TrialID: guardID, Action: "confirm"}
			switch test {
			case "confirm", "rollback":
				decision.Action = test
				if _, err := g.apply(decision, nil); err != nil {
					t.Fatal(err)
				}
				if err := g.watch(guardID); err != nil {
					t.Fatal(err)
				}
				if (test == "confirm" && restores != 0) || (test == "rollback" && restores != 1) {
					t.Fatal("wrong decision")
				}
				return
			case "late":
				now = now.Add(time.Minute)
				if _, err := g.apply(decision, nil); err == nil {
					t.Fatal("late confirmation accepted")
				}
			case "wrong-id":
				decision.TrialID = otherID
				if _, err := g.apply(decision, nil); err == nil {
					t.Fatal("stale confirmation accepted")
				}
				if err := g.watch(otherID); err != nil {
					t.Fatal(err)
				}
			case "concurrent":
				job.JobID = otherID
				if _, err := g.apply(job, change); err == nil || changes != 1 {
					t.Fatal("overlapping change")
				}
			case "edit":
				now = now.Add(8 * time.Second)
				job.JobID = otherID
				job.Action = "trial-delete-rules"
				job.TrialID = guardID
				if _, err := g.apply(job, change); err != nil || changes != 2 || snapshots != 1 {
					t.Fatal("edit lost first snapshot", err)
				}
			case "crash":
				state.Expires = 0
				if err := g.save(state); err != nil {
					t.Fatal(err)
				}
			}
			if test != "crash" {
				now = now.Add(time.Minute)
			}
			if test == "failed-restore" {
				if err := g.watch(guardID); err == nil {
					t.Fatal("restore failure ignored")
				}
				restores = 0
				test = "restart"
			}
			id := guardID
			if test == "restart" || test == "crash" {
				id = ""
			}
			if err := g.watch(id); err != nil {
				t.Fatal(err)
			}
			if restores != 1 || !strings.Contains(g.withReceipt("{}"), "restored") {
				t.Fatal("missing restoration receipt")
			}
			if state, err := g.read(); err != nil || state != nil {
				t.Fatal("pending file left behind")
			}
		})
	}
}

func TestFirewallZoneRollback(t *testing.T) {
	for _, permanent := range []bool{true, false} {
		services := "http"
		ops := firewallOps{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "--permanent") != permanent {
				t.Fatal("wrong store")
			}
			switch args[len(args)-1] {
			case "--list-services":
				return []byte(services), nil
			case "--list-ports", "--list-rich-rules":
				return nil, nil
			case "--add-service=ssh":
				services = "http ssh"
			case "--remove-service=http":
				if services != "http ssh" {
					t.Fatal("access removed before restoring")
				}
				services = "ssh"
			default:
				t.Fatalf("unexpected command %v", args)
			}
			return nil, nil
		}}
		s := zoneStore{Zone: "public", Permanent: permanent, Entries: map[string][]string{"service": {"ssh"}}}
		if err := s.restore(context.Background(), ops, true); err != nil || services != "ssh" {
			t.Fatal(err)
		}
	}
}
