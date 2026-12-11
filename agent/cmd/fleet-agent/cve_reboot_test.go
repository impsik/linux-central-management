package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const oldMaintenanceBoot = "11111111-2222-3333-4444-555555555555"
const newMaintenanceBoot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestCVERebootHonorsDeadlineAndVerifiesNewBoot(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "reboot.json")
	reboots := 0
	schedule := func(context.Context) (string, string, int, string) { reboots++; return "", "", 0, "" }
	job := Job{PreviousBootID: oldMaintenanceBoot, VerifyServices: []string{"dbus-broker.service"},
		RunBeforeUnix: now.Add(30 * time.Second).Unix()}
	event := JobEvent{AgentID: "host", JobID: "test-job", JobNonce: "test-nonce"}
	if err := startCVEReboot(context.Background(), &job, event, path, oldMaintenanceBoot, schedule); err == nil || reboots != 0 {
		t.Fatalf("reboot was allowed too late in the window: %v, %d", err, reboots)
	}
	job.RunBeforeUnix = now.Add(time.Hour).Unix()
	if err := startCVEReboot(context.Background(), &job, event, path, oldMaintenanceBoot, schedule); err != nil || reboots != 1 {
		t.Fatalf("authorized reboot was not scheduled: %v, %d", err, reboots)
	}
	if err := startCVEReboot(context.Background(), &job, event, path, oldMaintenanceBoot, schedule); err == nil || reboots != 1 {
		t.Fatalf("a pending reboot was scheduled twice: %v, %d", err, reboots)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved pendingCVEReboot
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	active := func(string) error { return nil }
	rebootCheckFn := func() rebootCheck {
		required := false
		return rebootCheck{Required: &required, CheckedAt: now}
	}
	if _, ready := checkCVEReboot(saved, oldMaintenanceBoot, now, active, rebootCheckFn); ready {
		t.Fatal("same boot ID cannot verify a reboot")
	}
	inactive := func(string) error { return errors.New("starting") }
	if _, ready := checkCVEReboot(saved, newMaintenanceBoot, now, inactive, rebootCheckFn); ready {
		t.Fatal("service must be allowed to start before verification")
	}
	if out, ready := checkCVEReboot(saved, newMaintenanceBoot, saved.VerifyBy, inactive, rebootCheckFn); !ready || out.Status != "failed" {
		t.Fatalf("unhealthy service was not reported: %+v", out)
	}
	out, ready := checkCVEReboot(saved, newMaintenanceBoot, now, active, rebootCheckFn)
	if !ready || out.Status != "success" || out.JobNonce != event.JobNonce {
		t.Fatalf("healthy reboot was not verified: %+v", out)
	}
	var result cveRebootResult
	if err := json.Unmarshal([]byte(out.Stdout), &result); err != nil || result.BootID != newMaintenanceBoot {
		t.Fatalf("bad verification payload: %+v, %v", result, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := startCVEReboot(context.Background(), &job, event, path, newMaintenanceBoot, schedule); err != nil || reboots != 1 {
		t.Fatalf("a newer boot should only be verified: %v, %d", err, reboots)
	}
}
