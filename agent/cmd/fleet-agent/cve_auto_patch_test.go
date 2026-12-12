package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScheduledCVEAutoPatch(t *testing.T) {
	for _, manager := range []string{"dpkg", "rpm", "apt-unavailable"} {
		t.Run(manager, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			state := filepath.Join(bin, "installed")
			t.Setenv("FIXTURE_INSTALLED", state)
			writeCommand := func(name, body string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nset -eu\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			writeCommand("systemctl", `
case "$*" in
  "try-restart -- nginx.service"|"is-active --quiet -- nginx.service")
    printf '%s\n' "$*" >> "$FIXTURE_INSTALLED.restarts";;
  *) exit 3;;
esac
`)
			nativeManager := "dpkg"
			fix := 2
			writeCommand("sudo", "shift; exec \"$@\"")
			if manager == "rpm" {
				nativeManager = "rpm"
				writeCommand("rpm", "exit 0")
				writeCommand("dnf", `
case "$*" in
  --version) printf '4.14.0\n';;
  *"updateinfo list updates"*)
     if [ ! -e "$FIXTURE_INSTALLED" ]; then
        printf 'RHSA-2026:1234 Important/Sec. qa-target-2-1.el9.x86_64\n'
     fi;;
  *"updateinfo list installed"*)
     [ -e "$FIXTURE_INSTALLED" ]
     printf 'RHSA-2026:1234 Important/Sec. qa-target-2-1.el9.x86_64\n';;
  *"upgrade-minimal --cve=CVE-2026-66046,CVE-2026-66047 -- qa-target.x86_64")
     : > "$FIXTURE_INSTALLED"
     printf 'Upgraded:\n  qa-target-2-1.el9.x86_64\n';;
  *"needs-restarting --services")
     printf 'old.service\n'
     if [ -e "$FIXTURE_INSTALLED" ]; then
        [ -e "$FIXTURE_INSTALLED.restarts" ] || printf 'nginx.service\n'
        printf 'docker.service\nreboot.target\n'
     fi;;
  *"needs-restarting -r") printf 'Reboot is required\n'; exit 1;;
  *) exit 3;;
esac
`)
			} else {
				writeCommand("dpkg-query", `
version=1
if [ -e "$FIXTURE_INSTALLED" ]; then version=2; fi
printf 'qa-target\t%s\tqa-target\t%s\tinstalled\n' "$version" "$version"
`)
				writeCommand("dpkg", `
[ "$1" = --compare-versions ]
case "$3" in lt) [ "$2" -lt "$4" ];; ge) [ "$2" -ge "$4" ];; gt) [ "$2" -gt "$4" ];; *) exit 3;; esac
`)
				writeCommand("apt-cache", `
case "$*" in
  "policy") printf ' 500 http://deb.debian.org/debian unstable/main amd64 Packages\n     release o=Debian,a=unstable,n=sid,c=main\n';;
  "policy qa-target") printf '  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://deb.debian.org/debian unstable/main amd64 Packages\n';;
  "show qa-target=2") printf 'Package: qa-target\nVersion: 2\n';;
  *) exit 3;;
esac
`)
				writeCommand("apt-mark", "exit 0")
				writeCommand("apt-get", `
case "$*" in
  *" update") exit 0;;
  *"--only-upgrade --no-remove"*"install -- qa-target=2")
     [ "$DEBIAN_FRONTEND" = noninteractive ] && [ "$NEEDRESTART_MODE" = l ]
     : > "$FIXTURE_INSTALLED"
     printf 'Unpacking qa-target (2) over (1) ...\n'
     ;;
  *) exit 3;;
esac
`)
				writeCommand("needrestart", `
printf 'NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 3\n'
if [ "$*" = "-b -k" ]; then exit 0; fi
printf 'NEEDRESTART-SVC: old.service\n'
if [ -e "$FIXTURE_INSTALLED" ]; then
  [ -e "$FIXTURE_INSTALLED.restarts" ] || printf 'NEEDRESTART-SVC: nginx.service\n'
  printf 'NEEDRESTART-SVC: docker.service\nNEEDRESTART-SVC: reboot.target\n'
fi
`)
				if manager == "apt-unavailable" {
					fix = 3
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"distro_found":true,"data":{"packages":{"qa-target":{"fixed_version":"%d","status":"released"}}}}`, fix)
			}))
			defer server.Close()

			expired, _, err := runCVEAutoPatch(context.Background(), server.Client(), server.URL, "", "CVE-2026-66046", 1, nativeManager)
			if err == nil || expired.InstalledAt != nil {
				t.Fatalf("expired job could still install a fix: %+v, %v", expired, err)
			}

			result, output, err := runCVEAutoPatch(context.Background(), server.Client(), server.URL, "", "CVE-2026-66046", time.Now().Add(time.Hour).Unix(), nativeManager, "CVE-2026-66047")
			if manager == "apt-unavailable" {
				if err != nil || result.Outcome != "awaiting_fix" || !reflect.DeepEqual(result.Waiting, []string{"qa-target"}) {
					t.Fatalf("unpinned fix was accepted: %+v, %v", result, err)
				}
				if _, err := os.Stat(state); !os.IsNotExist(err) {
					t.Fatalf("package installation must be skipped when candidate lacks the fix: %v", err)
				}
				_, _, code, message := runAptCVEUpgrade(context.Background(), server.Client(), server.URL, "", "CVE-2026-66046", []string{"qa-target"})
				if code == 0 || !strings.Contains(message, "available APT fixes") {
					t.Fatalf("manual CVE upgrade accepted an unavailable fix: %d / %q", code, message)
				}
				if _, err := os.Stat(state); !os.IsNotExist(err) {
					t.Fatalf("manual CVE upgrade attempted installation: %v", err)
				}
				return
			}

			if err == nil || result.Outcome != "applied" || output == "" || result.InstalledAt == nil ||
				!reflect.DeepEqual(result.RestartedServices, []string{"nginx.service"}) ||
				!reflect.DeepEqual(result.ManualServices, []string{"docker.service"}) {
				t.Fatalf("result %+v, output %q, error %v", result, output, err)
			}
			if !reflect.DeepEqual(result.VerifiedCVEs, []string{"CVE-2026-66047"}) {
				t.Fatalf("grouped CVE was not confirmed: %+v", result)
			}
			if result.RebootCheck == nil || result.RebootCheck.Required == nil || !*result.RebootCheck.Required {
				t.Fatalf("missing reboot hint: %+v", result.RebootCheck)
			}
			restarts, err := os.ReadFile(state + ".restarts")
			if err != nil || string(restarts) != "try-restart -- nginx.service\nis-active --quiet -- nginx.service\n" {
				t.Fatalf("unexpected systemctl calls: %q, %v", restarts, err)
			}

			result, _, err = runCVEAutoPatch(context.Background(), server.Client(), server.URL, "", "CVE-2026-66046", time.Now().Add(time.Hour).Unix(), nativeManager)
			if err != nil || result.Outcome != "no_change" || len(result.RestartedServices) != 0 {
				t.Fatalf("already fixed host was unnecessarily changed: %+v, %v", result, err)
			}
		})
	}
}
