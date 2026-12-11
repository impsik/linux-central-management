package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

const cveRebootLeadTime = 75 * time.Second

var cveBootID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type pendingCVEReboot struct {
	Event    JobEvent  `json:"event"`
	BootID   string    `json:"boot_id"`
	Services []string  `json:"services"`
	VerifyBy time.Time `json:"verify_by"`
}

type cveRebootResult struct {
	BootID      string      `json:"boot_id"`
	Unavailable []string    `json:"unavailable_services,omitempty"`
	RebootCheck rebootCheck `json:"reboot_check"`
}

type scheduledPatchServices struct {
	rebootCheck
	BootID       string   `json:"boot_id,omitempty"`
	Services     []string `json:"verify_services,omitempty"`
	ServiceError string   `json:"service_check_error,omitempty"`
}

func checkScheduledPatchServices(ctx context.Context, cutoff int64) (string, string, int, string) {
	manager := internal.DetectPackageManager()
	check := detectRebootNeed(ctx, manager)
	result := cveAutoPatchResult{Manager: manager, RebootCheck: &check}
	var serviceErr error
	if time.Now().Unix() < cutoff {
		serviceErr = maintainPatchedServices(ctx, &result, nil, nil)
	}
	markCVERebootRequirement(&result)
	report := scheduledPatchServices{
		rebootCheck: *result.RebootCheck,
		BootID:      result.RebootBootID,
		Services:    append(result.RestartedServices, result.ManualServices...),
	}
	if serviceErr != nil && len(result.ManualServices) == 0 {
		report.ServiceError = serviceErr.Error()
	}
	data, err := json.Marshal(report)
	if err != nil {
		return "", "", 1, err.Error()
	}
	return string(data), "", 0, ""
}

func currentCVEBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if !cveBootID.MatchString(id) {
		return "", errors.New("invalid Linux boot ID")
	}
	return id, nil
}

func cveRebootStatePath() string {
	tokenFile := getenv("FLEET_AGENT_TOKEN_FILE", "/var/lib/fleet-agent/agent-token")
	return filepath.Join(filepath.Dir(tokenFile), "cve-maintenance-reboot.json")
}

func cveServiceIsActive(ctx context.Context, unit string) error {
	if !serviceUnit.MatchString(unit) {
		return errors.New("invalid service unit")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return exec.CommandContext(checkCtx, "systemctl", "is-active", "--quiet", "--", unit).Run()
}

func startCVEReboot(ctx context.Context, job *Job, event JobEvent, path, bootID string,
	schedule func(context.Context) (string, string, int, string)) error {
	if !cveBootID.MatchString(job.PreviousBootID) {
		return errors.New("missing or invalid boot ID from the patch run")
	}
	if len(job.VerifyServices) > 100 {
		return errors.New("too many services to verify")
	}
	for _, unit := range job.VerifyServices {
		if !serviceUnit.MatchString(unit) {
			return errors.New("invalid service unit")
		}
	}
	now := time.Now().UTC()
	cutoff := time.Unix(job.RunBeforeUnix, 0)
	if bootID == job.PreviousBootID && cutoff.Before(now.Add(cveRebootLeadTime)) {
		return errors.New("insufficient time remaining in the maintenance window")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return errors.New("maintenance reboot is already in progress")
	}
	services := slices.Clone(job.VerifyServices)
	slices.Sort(services)
	state := pendingCVEReboot{Event: event, BootID: job.PreviousBootID, Services: slices.Compact(services),
		VerifyBy: now.Add(12 * time.Minute)}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err = writeAgentUpdateBytes(path, 0600, data); err != nil {
		return fmt.Errorf("save reboot verification: %w", err)
	}
	if bootID != state.BootID {
		// The host already rebooted after patching. Verify it without rebooting again.
		return nil
	}
	if time.Until(cutoff) < cveRebootLeadTime {
		_ = os.Remove(path)
		return errors.New("insufficient time remaining in the maintenance window")
	}
	_, _, code, message := schedule(ctx)
	if code != 0 || message != "" {
		_ = os.Remove(path)
		return fmt.Errorf("schedule maintenance reboot: %s", message)
	}
	return nil
}

// Called before polling for additional work. Keep the saved confirmation until
// the authenticated portal acknowledges it, including after an agent restart.
func resumeCVEReboot(ctx context.Context, client *http.Client, serverURL, token, agentID string) bool {
	path := cveRebootStatePath()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false
	}
	if err != nil {
		log.Printf("read maintenance reboot state: %v", err)
		return false
	}
	var state pendingCVEReboot
	if err := json.Unmarshal(data, &state); err != nil || state.Event.AgentID != agentID || state.Event.JobID == "" {
		log.Printf("discarding invalid maintenance reboot state")
		_ = os.Remove(path)
		return false
	}
	id, err := currentCVEBootID()
	if err != nil {
		return true
	}

	event, ready := checkCVEReboot(state, id, time.Now(), func(unit string) error {
		return cveServiceIsActive(ctx, unit)
	}, func() rebootCheck {
		return detectRebootNeed(ctx, internal.DetectPackageManager())
	})
	if !ready {
		return true
	}
	_, status := postJSON(client, serverURL+"/agent/job-event", event, token)
	if (status >= 200 && status < 300) || status == http.StatusNotFound {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.Printf("clear maintenance reboot state: %v", err)
			return true
		}
		return false
	}
	return true
}

func checkCVEReboot(state pendingCVEReboot, bootID string, now time.Time,
	isActive func(string) error, checkReboot func() rebootCheck) (JobEvent, bool) {
	event := state.Event
	code := 1
	event.Status, event.ExitCode = "failed", &code
	if bootID == state.BootID {
		event.Error = "The maintenance reboot could not be verified because the boot ID did not change"
		return event, !now.Before(state.VerifyBy)
	}
	out := cveRebootResult{BootID: bootID}
	for _, unit := range state.Services {
		if isActive(unit) != nil {
			out.Unavailable = append(out.Unavailable, unit)
		}
	}
	if len(out.Unavailable) > 0 && now.Before(state.VerifyBy) {
		return event, false
	}
	out.RebootCheck = checkReboot()
	data, _ := json.Marshal(out)
	event.Stdout = string(data)
	if len(out.Unavailable) > 0 {
		event.Error = "Services did not become active after reboot: " + strings.Join(out.Unavailable, ", ")
		return event, true
	}
	if out.RebootCheck.Required != nil && *out.RebootCheck.Required {
		event.Error = "Host restarted but still reports that a reboot is required"
		return event, true
	}
	code = 0
	event.Status = "success"
	return event, true
}
