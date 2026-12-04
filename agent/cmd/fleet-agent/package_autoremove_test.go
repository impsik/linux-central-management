package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

const aptAutoremoveTranscript = `Reading package lists...
The following packages will be REMOVED:
   mc-data (3:4.8.30-1ubuntu0.1)
   unzip (6.0-28ubuntu4.1)
0 upgraded, 0 newly installed, 2 to remove and 96 not upgraded.
After this operation, 1 MB disk space will be freed.
`

const dnfAutoremoveTranscript = `Dependencies resolved.
Removing:
 mc-data                noarch         4.8.30-1.el9         @System          2 M
Removing unused dependencies:
 unzip                  x86_64         6.0-28.el9           @System        240 k

Transaction Summary
=================================================================
Remove  2 Packages

Freed space: 2 M
`

func TestAutoremoveReviewRequiresCompleteRemovalOnlyPlan(t *testing.T) {
	for _, tc := range []struct {
		manager, output string
	}{
		{"apt", aptAutoremoveTranscript + "Do you want to continue? [Y/n] N\nAbort.\n"},
		{"dnf", dnfAutoremoveTranscript + "Is this ok [y/N]:\nOperation aborted.\n"},
		{"dnf", strings.Replace(dnfAutoremoveTranscript, "Remove  2 Packages", " Removing:  2 packages", 1) + "Is this ok [y/N]:\n"},
	} {
		plan, err := parseAutoremovePlan(tc.manager, tc.output)
		if err != nil || plan.Count != 2 || len(plan.Fingerprint) != 64 || !strings.Contains(plan.Plan, "mc-data") {
			t.Fatalf("%s plan: %+v, err %v", tc.manager, plan, err)
		}
	}
	for _, tc := range []struct {
		manager, output string
	}{
		{"apt", strings.Replace(aptAutoremoveTranscript, "0 upgraded", "1 upgraded", 1)},
		{"apt", strings.Replace(aptAutoremoveTranscript, "2 to remove", "3 to remove", 1)},
		{"dnf", strings.Replace(dnfAutoremoveTranscript, "Remove  2 Packages", "Remove  3 Packages", 1)},
		{"dnf", strings.Replace(dnfAutoremoveTranscript, "Freed space", "Install 1 Package\nFreed space", 1)},
	} {
		if _, err := parseAutoremovePlan(tc.manager, tc.output); err == nil {
			t.Errorf("%s accepted an incomplete or mixed plan", tc.manager)
		}
	}
	for _, tc := range []struct {
		manager, output string
	}{
		{"apt", "0 upgraded, 0 newly installed, 0 to remove and 96 not upgraded.\n"},
		{"dnf", "Dependencies resolved.\nNothing to do.\nComplete!\n"},
	} {
		if plan, err := parseAutoremovePlan(tc.manager, tc.output); err != nil || plan.Count != 0 || plan.Fingerprint != "" {
			t.Errorf("%s empty plan: %+v, %v", tc.manager, plan, err)
		}
	}
}

func TestAutoremoveOnlyConfirmsMatchingLivePlan(t *testing.T) {
	for _, tc := range []struct {
		manager, transcript, prompt string
	}{
		{"apt", aptAutoremoveTranscript, "Do you want to continue? [Y/n] "},
		{"dnf", dnfAutoremoveTranscript, "Is this ok [y/N]: "},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			plan, err := parseAutoremovePlan(tc.manager, tc.transcript)
			if err != nil {
				t.Fatal(err)
			}
			for _, stale := range []bool{false, true} {
				live := tc.transcript
				answer := "y"
				if stale {
					live = strings.Replace(live, "mc-data", "different-package", 1)
					answer = "n"
				}
				cmd := exec.Command("sh", "-c",
					`printf '%s' "$1"; IFS= read -r answer; printf '\nAnswer: %s\n' "$answer"; test "$answer" = y`, "_", live+tc.prompt)
				log, err := confirmAutoremove(cmd, tc.manager, plan.Fingerprint, time.Now().Add(time.Minute))
				if !strings.Contains(log, "Answer: "+answer) || (err != nil) != stale {
					t.Errorf("stale=%t, answer transcript %q, err %v", stale, log, err)
				}
			}
		})
	}
}
