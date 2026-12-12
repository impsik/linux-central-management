//go:build aptintegration

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

// Run only via tests/apt-transactions.sh in a disposable, offline container.
func TestOfflineAptTransaction(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Getenv("GUARDIAN_APT_FIXTURE") != "yes" {
		t.Skip("requires disposable APT fixture")
	}
	suite := os.Getenv("SUITE")
	key := "guardian-qa-source"
	if suite == "noble" || suite == "resolute" {
		key = "guardian-qa"
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("distro_codename") != suite {
			fmt.Fprint(w, `{"distro_found":false}`)
			return
		}
		fixed := "1:2.0-1"
		if strings.HasSuffix(r.URL.Path, "0002") {
			fixed = "1:2.0-2"
		}
		fmt.Fprintf(w, `{"distro_found":true,"data":{"packages":{"%s":{"fixed_version":"%s","status":"released"}}}}`, key, fixed)
	}))
	defer server.Close()
	ctx := context.Background()
	if internal.DetectPackageManager() != "dpkg" {
		t.Fatal("wrong package manager")
	}
	result, out, err := runCVEAutoPatch(ctx, server.Client(), server.URL, "", "CVE-2099-0001", time.Now().Add(time.Minute).Unix(), "dpkg", "CVE-2099-0002")
	t.Logf("%s %+v %v\n%s", suite, result, err, out)
	if (suite == "sid" || suite == "forky") && readOSVersion() != suite {
		t.Fatalf("unexpected rolling release for %s: %s", suite, readOSVersion())
	}
	if os.Getenv("HELD") == "1" {
		if err != nil || result.Outcome != "awaiting_fix" || len(result.Packages) > 0 || len(result.Waiting) != 1 {
			t.Fatal("held package was not deferred")
		}
		return
	}
	if err != nil || result.Outcome != "applied" || len(result.Packages) != 1 || len(result.VerifiedCVEs) != 1 || result.VerifiedCVEs[0] != "CVE-2099-0002" {
		t.Fatal("group verification failed")
	}
}
