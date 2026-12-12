package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDebianCVEPlansUpgradeForInstalledBinaryUsingSourceVersion(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg is unavailable")
	}
	installed := []installedDebPackage{
		{name: "libssl3t64:amd64", version: "3.5.1-1+b2", source: "openssl", sourceVersion: "3.5.1-1"},
		{name: "openssl", version: "3.5.1-1+deb13u1", source: "openssl", sourceVersion: "3.5.1-1+deb13u1"},
	}
	definitions := map[string]any{"openssl": map[string]any{"fixed_version": "0:3.5.1-1+deb13u1"}}
	got := aptCVETargets(context.Background(), installed, definitions, true, &AptCVEPlan{})
	want := []AptCVEUpdate{{Package: "libssl3t64:amd64", installed: "3.5.1-1+b2", source: "openssl", fixed: "0:3.5.1-1+deb13u1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Debian plan = %v, want %v", got, want)
	}
	plan := AptCVEPlan{}
	definitions["openssl"] = map[string]any{"fixed_version": "0", "status": "not-affected"}
	if updates := aptCVETargets(context.Background(), installed, definitions, true, &plan); len(updates) > 0 || len(plan.Waiting) > 0 {
		t.Fatalf("unaffected package was included: %+v / %+v", updates, plan)
	}
}

func TestAptCVECheckRequiresAnAvailableUnheldCandidate(t *testing.T) {
	dpkg, err := exec.LookPath("dpkg")
	if err != nil {
		t.Skip("dpkg is unavailable")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"distro_found":true,"data":{"packages":{"libcjson1":{"fixed_version":"1.7.17-1ubuntu0.1~esm3","status":"released"}}}}`))
	}))
	defer server.Close()

	const packageName = "libcjson1:amd64"
	const fixed = "1.7.17-1ubuntu0.1~esm3"
	for _, tt := range []struct {
		name, candidate, hold string
	}{
		{"missing ESM candidate", "1.7.17-1", ""},
		{"held package", fixed, packageName},
		{"installable fix", fixed, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.Symlink(dpkg, filepath.Join(bin, "dpkg")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin)
			t.Setenv("FIXTURE_CANDIDATE", tt.candidate)
			t.Setenv("FIXTURE_HOLD", tt.hold)
			t.Setenv("FIXTURE_REFRESH", filepath.Join(bin, "refreshed"))
			for name, script := range map[string]string{
				"dpkg-query": "printf 'libcjson1:amd64\t1.7.17-1\tlibcjson1\t1.7.17-1\tinstalled\n'",
				"apt-mark":   "printf '%s\n' \"$FIXTURE_HOLD\"",
				"apt-cache":  "case \"$1\" in policy) printf 'Candidate: %s\n' \"$FIXTURE_CANDIDATE\" ;; show) printf 'Package: libcjson1\n' ;; *) exit 5 ;; esac",
				"apt-get":    ": > \"$FIXTURE_REFRESH\"; exit 5",
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			plan, err := planAptCVE(context.Background(), server.Client(), server.URL, "", "CVE-2025-57052", "", false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(os.Getenv("FIXTURE_REFRESH")); !os.IsNotExist(err) {
				t.Fatal("a read-only check must use the existing APT index")
			}
			if tt.candidate == fixed && tt.hold == "" {
				if len(plan.Updates) != 1 || plan.Updates[0].Package != packageName || plan.Updates[0].Version != fixed {
					t.Fatalf("plan did not select the fixed version: %+v", plan)
				}
			} else if len(plan.Updates) != 0 || !reflect.DeepEqual(plan.Waiting, []string{packageName}) {
				t.Fatalf("the unavailable fix was offered: %+v", plan)
			}
		})
	}
}

func TestParseRPMAdvisoryPackages(t *testing.T) {
	packages, advisories := parseRpmCVEAdvisories(`
Updating Subscription Management repositories.
repo-for-package-name-1.0-1.x86_64 failed to synchronize
RHSA-2026:1234 Important/Sec. openssl-libs-1:3.5.1-4.el9_9.x86_64
RHSA-2026:1234 Important/Sec. openssl-libs-1:3.5.1-4.el9_9.i686
RHSA-2026:1234 Important/Sec. openssl-libs-1:3.5.1-4.el9_9.x86_64
ALSA-2026:5678 security Moderate python3-cryptography-44.0.2-3.el9.noarch 2026-05-01
`)
	if !reflect.DeepEqual(packages, []string{"openssl-libs.i686", "openssl-libs.x86_64", "python3-cryptography.noarch"}) {
		t.Fatalf("unexpected packages: %v", packages)
	}
	if !reflect.DeepEqual(advisories, []string{"ALSA-2026:5678", "RHSA-2026:1234"}) {
		t.Fatalf("unexpected advisories: %v", advisories)
	}
}

func TestRPMCVEMetadataAndUpgrade(t *testing.T) {
	for _, version := range []string{"4.14.0", "dnf5 version 5.2.0"} {
		t.Run(version, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("DNF_VERSION", version)
			dnf := `#!/bin/sh
if [ "$1" = "--version" ]; then
    printf '%s\n' "$DNF_VERSION"
    exit
fi
case "$*" in *" upgrade-minimal "*|*" upgrade --minimal "*) printf '%s\n' "$@"; exit ;; esac
case "$CVE_FIXTURE" in
    empty) exit 0 ;;
    unavailable) printf '%s\n' "no enabled repository" >&2; exit 1 ;;
    installed) case "$*" in *installed*) ;; *) exit 0 ;; esac ;;
esac
printf '%s\n' 'RHSA-2026:1234 Important/Sec. openssl-libs-1:3.5.1-4.el9.x86_64'
`
			sudo := "#!/bin/sh\nshift; exec \"$@\"\n"
			for name, script := range map[string]string{"dnf": dnf, "sudo": sudo} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
			}
			const cve = "CVE-2026-1234"
			t.Setenv("CVE_FIXTURE", "available")
			out, _, code, errMsg := checkRpmCVEViaUpdateinfo(context.Background(), cve)
			var result struct {
				Status   string
				Packages []string
			}
			if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.Status != "patch_available" ||
				!reflect.DeepEqual(result.Packages, []string{"openssl-libs.x86_64"}) {
				t.Fatalf("lookup output %q, code %d, error %q", out, code, errMsg)
			}
			out, _, code, errMsg = UpgradeRPMCVE(context.Background(), cve, result.Packages)
			filter := "--cve="
			upgrade := "\nupgrade-minimal\n"
			if strings.HasPrefix(version, "dnf5") {
				filter, upgrade = "--cves=", "\nupgrade\n--minimal\n"
			}
			if code != 0 || !strings.Contains(out, upgrade) ||
				!strings.HasSuffix(out, filter+cve+"\n--\nopenssl-libs.x86_64\n") {
				t.Fatalf("upgrade arguments %q, code %d, error %q", out, code, errMsg)
			}

			t.Setenv("CVE_FIXTURE", "empty")
			out, _, code, errMsg = checkRpmCVEViaUpdateinfo(context.Background(), cve)
			if code != 0 || !strings.Contains(out, `"status":"unknown"`) {
				t.Fatalf("missing metadata output %q, code %d, error %q", out, code, errMsg)
			}
			t.Setenv("CVE_FIXTURE", "installed")
			out, _, code, errMsg = checkRpmCVEViaUpdateinfo(context.Background(), cve)
			if code != 0 || !strings.Contains(out, `"status":"fix_installed"`) || !strings.Contains(out, `"affected":false`) {
				t.Fatalf("installed advisory output %q, code %d, error %q", out, code, errMsg)
			}
			t.Setenv("CVE_FIXTURE", "unavailable")
			_, stderr, code, _ := checkRpmCVEViaUpdateinfo(context.Background(), cve)
			if code == 0 || !strings.Contains(stderr, "no enabled repository") {
				t.Fatalf("repository failure was not reported: code %d, stderr %q", code, stderr)
			}
		})
	}
}

func TestRollingDebianCandidateOrigin(t *testing.T) {
	origins := debianRollingOrigins(`Package files:
 500 http://deb.debian.org/debian unstable/main amd64 Packages
     release o=Debian,a=unstable,n=sid,l=Debian,c=main,b=amd64
 500 http://deb.debian.org/debian testing/main amd64 Packages
     release o=Debian,a=testing,n=forky,l=Debian,c=main,b=amd64
 500 https://third.example/debian unstable/main amd64 Packages
     release o=Third Party,a=unstable,n=sid,l=Third Party,c=main,b=amd64
`)
	for _, test := range []struct{ archive, want string }{
		{"http://deb.debian.org/debian unstable", "sid"},
		{"http://deb.debian.org/debian testing", "forky"},
		{"https://third.example/debian unstable", ""},
	} {
		policy := "Candidate: 7:9.1-3\n Version table:\n     7:9.1-3 500\n" +
			"        500 " + test.archive + "/main amd64 Packages\n" +
			" *** 7:9.0.2-6+b1 100\n        100 /var/lib/dpkg/status\n"
		version, suite := rollingDebianCandidate(policy, origins, "forky")
		if version != "7:9.1-3" || suite != test.want {
			t.Errorf("%s: got %q from %q, want suite %q", test.archive, version, suite, test.want)
		}
	}
}

func TestRPMSecurityUpdateKeysMatchCheckUpdatePackages(t *testing.T) {
	got := RPMSecurityUpdatePackages("RHSA-2026:98455 Critical/Sec. webkit2gtk3-jsc-2.54.2-2.el9_9.x86_64\n")
	if !reflect.DeepEqual(got, []string{"webkit2gtk3-jsc.x86_64"}) {
		t.Fatalf("unexpected security update keys %v", got)
	}
}

func TestParseRPMCVECandidates(t *testing.T) {
	output := `Name           Type     Severity  Package
CVE-2026-22900 Important/Sec. curl-0:8.1.1-3.el9.x86_64
CVE-2026-22900 Critical/Sec. curl-0:8.1.1-3.el9.x86_64
CVE-2026-22900 Critical/Sec. libcurl-0:8.1.1-3.el9.i686
CVE-2026-22901 security Moderate kernel-modules-core-6.15.7-100.fc45.x86_64
CVE-2026-22902 security None vim-enhanced-9.1.0001-1.fc45.x86_64
RHSA-2026:22545 Critical/Sec. ignored-1.0-1.el9.x86_64`
	expected := []RPMCVECandidate{
		{CVE: "CVE-2026-22900", Severity: "critical", Packages: []string{"curl.x86_64", "libcurl.i686"}},
		{CVE: "CVE-2026-22901", Severity: "moderate", Packages: []string{"kernel-modules-core.x86_64"}},
		{CVE: "CVE-2026-22902", Packages: []string{"vim-enhanced.x86_64"}},
	}
	if got := parseRPMCVECandidates(output); !reflect.DeepEqual(got, expected) {
		t.Fatalf("unexpected CVE discovery: %#v", got)
	}
}

func TestDebianInventorySuite(t *testing.T) {
	sid := " 500 https://deb.debian.org/debian sid/main amd64 Packages\n     release o=Debian,a=unstable,n=sid\n"
	forky := " 500 https://deb.debian.org/debian forky/main amd64 Packages\n     release o=Debian,a=testing,n=forky\n"
	foreign := " 500 https://example.invalid/debian sid/main amd64 Packages\n     release o=Other,n=sid\n"
	for policy, want := range map[string]string{sid: "sid", sid + foreign: "sid", sid + forky: "forky", "": "forky", foreign: "forky"} {
		if got := inventorySuite(policy, "forky"); got != want {
			t.Errorf("inventorySuite(%q) = %q, want %q", policy, got, want)
		}
	}
}
