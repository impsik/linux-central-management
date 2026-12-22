package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAPTAutomatic(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   bool
	}{
		{`APT::Periodic::Unattended-Upgrade "1";`, true},
		{`APT::Periodic::Unattended-Upgrade "0";`, false},
		{"APT::Periodic::Enable \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";", false},
		{`APT::Periodic::Unattended-Upgrade "always";`, true},
		{`APT::Periodic::Update-Package-Lists "1";`, false},
	} {
		if got, err := aptAutomatic(tc.config); err != nil || got != tc.want {
			t.Fatalf("%s: %v %v", tc.config, got, err)
		}
	}
}

func TestAutomaticDNFConfig(t *testing.T) {
	root := t.TempDir()
	write := func(path, data string) {
		f := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(f), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/dnf/automatic.conf", "[commands]\napply_updates = yes # install\n[emitters]\napply_updates = no\n")
	write("etc/dnf/automatic.conf.d/20-local.conf", "[commands]\napply_updates = false\n")
	write("usr/share/dnf5/dnf5-plugins/automatic.conf", "[commands]\napply_updates = true\n")
	for _, five := range []bool{false, true} {
		if apply, err := dnfApply(root, five); err != nil || apply == five {
			t.Fatalf("dnf5=%t: %v %v", five, apply, err)
		}
	}
	write("etc/dnf/automatic.conf.d/90-last.conf", "[commands]\napply_updates=1\n")
	if apply, err := dnfApply(root, true); err != nil || !apply {
		t.Fatal("last drop-in ignored")
	}
}

func TestUpdateLeaseIsReversibleAndExpires(t *testing.T) {
	root := t.TempDir()
	for _, unit := range installerUnits {
		if changed, err := changeLease(root, unit, true); err != nil || !changed {
			t.Fatal(unit, err)
		}
		path := leasePath(root, unit)
		if _, held, err := leaseState(root, unit); err != nil || !held {
			t.Fatal(unit, err)
		}
		old := time.Now().Add(-11 * time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		if _, held, err := leaseState(root, unit); err != nil || held {
			t.Fatal("expired override")
		}
		if changed, err := changeLease(root, unit, true); err != nil || changed {
			t.Fatal("renewal must avoid daemon-reload")
		}
		if changed, err := changeLease(root, unit, false); err != nil || !changed {
			t.Fatal("restore failed")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("override left behind")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("custom"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, hold := range []bool{true, false} {
			if _, err := changeLease(root, unit, hold); err == nil {
				t.Fatal("foreign file accepted")
			}
			if data, _ := os.ReadFile(path); string(data) != "custom" {
				t.Fatal("foreign file changed")
			}
		}
	}
}

func TestNativeBaselineDoesNotCountDownloadOrSuppressed(t *testing.T) {
	for _, s := range []updateSource{{Active: true}, {Enabled: true, Installs: true}, {Active: true, Installs: true, Held: true}} {
		if nativeBaseline(updateStatus{Sources: []updateSource{s}}, nil) != "fail" {
			t.Fatal(s)
		}
	}
}

func TestFailedUpdateReportDropsPartialResults(t *testing.T) {
	partial := updateStatus{AgentID: "test", Backend: "apt", CanManage: true,
		Sources: []updateSource{{Timer: "apt-daily-upgrade.timer", Installs: true}}}
	got := updateReport("test", partial, errors.New("timer unavailable"))
	if got.AgentID != "test" || got.Error != "timer unavailable" || got.Backend != "unknown" ||
		got.CanManage || got.Sources == nil || len(got.Sources) != 0 {
		t.Fatalf("unsafe partial report: %+v", got)
	}
	if ok := updateReport("test", partial, nil); !ok.CanManage || len(ok.Sources) != 1 {
		t.Fatalf("lost successful probe: %+v", ok)
	}
}
