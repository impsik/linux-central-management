package internal

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDebPackageHistoryMatchesCompletedUpgradeAndSourceAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	dpkg := filepath.Join(dir, "dpkg.log")
	apt := filepath.Join(dir, "history.log")
	rotated, err := os.Create(dpkg + ".2.gz")
	if err != nil {
		t.Fatal(err)
	}
	writer := gzip.NewWriter(rotated)
	_, err = writer.Write([]byte("2026-11-19 18:01:27 upgrade libexpat1:amd64 2.6.1-2ubuntu0.4 2.6.1-2ubuntu0.6\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rotated.Close(); err != nil {
		t.Fatal(err)
	}

	for path, data := range map[string]string{
		dpkg: `2026-11-19 18:01:28 status installed libexpat1:amd64 2.6.1-2ubuntu0.6
2026-11-19 18:01:28 upgrade unfinished:amd64 1 2
2026-11-19 18:01:28 status unpacked unfinished:amd64 2
2026-11-19 18:02:00 install fresh:amd64 <none> 2
2026-11-19 18:02:01 status installed fresh:amd64 2
`,
		apt: `Start-Date: 2026-11-19  18:01:26
Commandline: /usr/bin/unattended-upgrade --quiet
Upgrade: libexpat1:amd64 (2.6.1-2ubuntu0.4, 2.6.1-2ubuntu0.6), unfinished:amd64 (1, 2)
End-Date: 2026-11-19  18:01:29
`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}

	events, err := collectDebPackageHistory(context.Background(), dpkg, apt, time.UTC)
	entries := upgradeEvidence(events, map[string]string{"libexpat1:amd64": "expat"})
	if err != nil || len(entries) != 1 {
		t.Fatalf("patch evidence = %+v, %v", entries, err)
	}
	want := PatchEvidence{
		Package: "libexpat1", Arch: "amd64", Before: "2.6.1-2ubuntu0.4", After: "2.6.1-2ubuntu0.6",
		Source: "unattended-upgrade", SourcePackage: "expat",
		InstalledUnix: time.Date(2026, time.November, 19, 18, 1, 28, 0, time.UTC).Unix(),
	}
	if entries[0] != want {
		t.Fatalf("patch evidence = %+v, want %+v", entries[0], want)
	}
}

func TestDnfPackageHistoryMatchesCVEAndIgnoresFailedTransactions(t *testing.T) {
	transactions := `Transaction ID : 21
End time       : Sat Nov 21 19:48:35 2026 (42 seconds)
Return-Code    : Success
Command Line   : /usr/bin/dnf-automatic /etc/dnf/automatic.conf
Packages Altered:
    Upgrade   expat-2.5.0-9.el9_9.4.x86_64 @rhel-9-baseos-rpms
    Upgraded  expat-2.5.0-6.el9_8.7.x86_64 @@System
    Upgrade   expat-2.5.0-9.el9_9.4.i686 @rhel-9-baseos-rpms
Scriptlet output:
    Upgrade   expat-2.5.0-9.el9_9.4.aarch64 @unrelated
-------------------------------------------------------------------------------
Transaction ID : 22
End time       : Sat Nov 21 19:49:35 2026 (42 seconds)
Return-Code    : Failure: 1
Packages Altered:
    Upgrade   expat-2.5.0-9.el9_9.4.x86_64 @rhel-9-baseos-rpms
    Upgraded  expat-2.5.0-6.el9_8.7.x86_64 @@System
`
	advisories := `i CVE-2026-66046 Important/Sec. expat-2.5.0-9.el9_9.4.x86_64
CVE-2026-66046 Important/Sec. expat-2.5.0-9.el9_9.4.i686
CVE-2026-66046 Important/Sec. expat-2.5.0-9.el9_9.4.x86_64
`
	entries := matchDnfAdvisories(upgradeEvidence(parseDnfHistory(transactions), nil), advisories)
	if len(entries) != 1 || entries[0].FixedVersion != "2.5.0-9.el9_9.4" ||
		entries[0].Source != "dnf-automatic" || entries[0].CVE != "CVE-2026-66046" {
		t.Fatalf("patch evidence = %+v", entries)
	}
}

func TestDebHistoryIncludesInstallRemoveAndArchitectureIndependentUpdates(t *testing.T) {
	dir := t.TempDir()
	dpkg, apt := filepath.Join(dir, "dpkg.log"), filepath.Join(dir, "history.log")
	for path, data := range map[string]string{
		dpkg: `2026-11-24 16:52:31 upgrade tzdata:all 2026e 2026f
2026-11-24 16:52:32 status installed tzdata:all 2026f
2026-11-24 16:52:34 install nginx:amd64 <none> 1.2
2026-11-24 16:52:35 status installed nginx:amd64 1.2
2026-11-24 16:52:34 install nginx-common:all <none> 1.2
2026-11-24 16:52:35 status installed nginx-common:all 1.2
2026-11-24 16:52:36 remove nginx:amd64 1.2 <none>
2026-11-24 16:52:37 status config-files nginx:amd64 1.2
2026-11-24 16:52:38 purge nginx:amd64 1.2 <none>
2026-11-24 16:52:39 status not-installed nginx:amd64 <none>
2026-11-24 16:52:40 install broken:amd64 <none> 2
2026-11-24 16:52:41 status unpacked broken:amd64 2
`,
		apt: `Start-Date: 2026-11-24  16:52:31
Commandline: /usr/bin/unattended-upgrade
Upgrade: tzdata:amd64 (2026e, 2026f)
End-Date: 2026-11-24  16:52:32
Start-Date: 2026-11-24  16:52:33
Commandline: apt install nginx
Requested-By: operator-a (1001)
Install: nginx:amd64 (1.2), nginx-common:amd64 (1.2, automatic)
End-Date: 2026-11-24  16:52:35
Start-Date: 2026-11-24  16:52:36
Commandline: apt-get purge nginx
Requested-By: operator (1002)
Purge: nginx:amd64 (1.2)
End-Date: 2026-11-24  16:52:39
`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	events, err := collectDebPackageHistory(context.Background(), dpkg, apt, time.UTC)
	if err != nil || len(events) != 4 {
		t.Fatalf("package history: %+v, %v", events, err)
	}
	want := []PackageHistoryEvent{
		{Package: "tzdata", Arch: "all", Action: "upgrade", Before: "2026e", After: "2026f", OccurredUnix: 1795539152, Source: "unattended-upgrade", TransactionRef: "1795539151:1795539152"},
		{Package: "nginx", Arch: "amd64", Action: "install", After: "1.2", OccurredUnix: 1795539155, Source: "apt", TransactionRef: "1795539153:1795539155", Initiator: "operator-a"},
		{Package: "nginx-common", Arch: "all", Action: "install", After: "1.2", OccurredUnix: 1795539155, Source: "apt", TransactionRef: "1795539153:1795539155", Initiator: "operator-a", Dependency: true},
		{Package: "nginx", Arch: "amd64", Action: "remove", Before: "1.2", OccurredUnix: 1795539157, Source: "apt-get", TransactionRef: "1795539156:1795539159", Initiator: "operator"},
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event %d: got %+v, want %+v", i, events[i], want[i])
		}
	}
}

func TestDnfHistoryIncludesCompletedInstallsAndRemovals(t *testing.T) {
	dnf4 := `Transaction ID : 22
End time       : Sat Nov 21 19:49:35 2026 (42 seconds)
Return-Code    : Success
User           : Example Operator <operator>
Packages Altered:
    Install nginx-1:1.2-1.el9.x86_64 @rhel-appstream
    Removed nginx-old-1.1-2.el9.noarch @@System
 ** Install unfinished-1-1.el9.x86_64 @rhel-appstream
`
	events := parseDnfHistory(dnf4)
	if len(events) != 2 || events[0].Package != "nginx" || events[0].Action != "install" ||
		events[0].After != "1:1.2-1.el9" || events[1].Action != "remove" ||
		events[1].Before != "1.1-2.el9" || events[1].TransactionID != "22" || events[1].Initiator != "operator" {
		t.Fatalf("DNF4 events: %+v", events)
	}

	dnf5 := `[{"id":23,"end_time":1795290575,"status":"Ok","description":"dnf5 upgrade nginx","user_id":4294967294,"packages":[
		{"action":"Upgrade","nevra":"nginx-0:1.3-1.el10.x86_64"},
		{"action":"Replaced","nevra":"nginx-0:1.2-1.el10.x86_64"},
		{"action":"Remove","nevra":"nginx-doc-0:1.2-1.el10.noarch"},
		{"action":"Install","nevra":"nginx-mod-http-0:1.3-1.el10.x86_64","reason":"Weak Dependency"}
	]},{"id":24,"end_time":1795290576,"status":"Error","packages":[{"action":"Install","nevra":"broken-1-1.x86_64"}]}]`
	events, err := parseDnfHistoryJSON(dnf5)
	if err != nil || len(events) != 3 || events[0].Action != "upgrade" || events[0].Before != "0:1.2-1.el10" ||
		events[0].After != "0:1.3-1.el10" || events[1].Action != "remove" || events[2].Action != "install" ||
		!events[2].Dependency || events[2].Initiator != "UID 4294967294" {
		t.Fatalf("DNF5 events: %+v, %v", events, err)
	}
}
