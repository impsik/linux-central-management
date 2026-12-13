package internal

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWatchRunningKernel(t *testing.T) {
	abi := "6.8.0-155-generic"
	pkgs := []installedDebPackage{
		{"linux-modules-" + abi, "6.8.0-155.155", "linux", "6.8.0-155.155"},
		{"linux-image-6.8.0-100-generic", "6.8.0-100.100", "linux-signed", "6.8.0-100.100"},
	}
	for _, test := range []struct{ fixed, want string }{
		{"pending", "awaiting_vendor"}, {"6.8.0-150.150", "resolved"}, {"6.8.0-156.156", "reboot_required"},
	} {
		feed := &WatchFeed{Release: "noble", Sources: map[string]string{"linux": test.fixed}}
		installed := append(pkgs, installedDebPackage{"linux-image-6.8.0-156-generic", "6.8.0-156.156", "linux-signed", "6.8.0-156.156"})
		plan, ev, err := watchAPT(context.Background(), feed, installed, abi)
		if err != nil || ev.State != test.want || len(plan.Updates) != 0 || ev.Kernel != abi {
			t.Fatalf("%+v %v", ev, err)
		}
	}
}

func TestWatchKernelSimulation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	const script = `#!/bin/sh
case "$1" in
policy) echo " Candidate: 6.8.0.156.156";;
show) echo "Source: linux-signed";;
-s) echo "Inst linux-image-6.8.0-156-generic (6.8.0-156.156 Ubuntu:24.04/noble-security [amd64])";;
*) exit 99;;
esac
`
	for _, tool := range []string{"apt-get", "apt-cache"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	pkgs := []installedDebPackage{{"linux-image-virtual", "6.8.0.155.155", "linux-meta", "6.8.0.155.155"}}
	for _, tc := range []struct {
		version, abi string
		hold, ok     bool
	}{
		{"6.8.0-156.156", "6.8.0-155-generic", false, true},
		{"6.8.0-157.157", "6.8.0-155-generic", false, false},
		{"6.8.0-156.156", "6.8.0-155-aws", false, false},
		{"6.8.0-156.156", "6.8.0-155-generic", true, false},
	} {
		update, err := kernelMetaUpdate(context.Background(), pkgs, map[string]bool{"linux-image-virtual": tc.hold}, tc.abi, tc.version, "linux")
		if err != nil || (update != nil) != tc.ok {
			t.Fatalf("case %+v: %v %v", tc, update, err)
		}
	}
}

func TestLivepatchRequiresRunningKernelAndPatchedCVE(t *testing.T) {
	const data = `{"Status":[{"Kernel":"6.8.0-155.155-generic","Livepatch":{"State":"applied","Fixes":[{"Name":"cve-2026-143466","Patched":true},{"Name":"cve-2026-143467","Patched":false}]}}]}`
	for _, tc := range []struct {
		signature, cve string
		ok             bool
	}{
		{"6.8.0-155.155-generic", "CVE-2026-143466", true},
		{"6.8.0-155.155-generic", "CVE-2026-143467", false},
		{"6.8.0-153.153-generic", "CVE-2026-143466", false},
	} {
		if livepatchConfirmed([]byte(data), "running", tc.signature, tc.cve) != tc.ok {
			t.Fatal(tc)
		}
	}
}
