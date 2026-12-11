package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInventoryNowRequiresServerAcknowledgment(t *testing.T) {
	path := t.TempDir()
	dpkgQuery := "#!/bin/sh\nprintf '%s\\n' 'expat|1.0|amd64|installed|expat|1.0' 'expat|1.0|i686|installed|expat|1.0' 'apache2|2.4.63-1|amd64|config-files' 'apache2-bin|||not-installed'\n"
	if err := os.WriteFile(filepath.Join(path, "dpkg-query"), []byte(dpkgQuery), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)

	for _, status := range []int{http.StatusInternalServerError, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/agent/inventory/packages" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				var inventory struct {
					Packages []PackageItem
				}
				if err := json.NewDecoder(r.Body).Decode(&inventory); err != nil {
					t.Errorf("decode inventory: %v", err)
				} else if len(inventory.Packages) != 2 || inventory.Packages[0].Name != "expat" || inventory.Packages[1].Name != "expat" || inventory.Packages[0].SourceName != "expat" {
					t.Errorf("inventory must include only installed packages: %+v", inventory.Packages)
				}
				w.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = w.Write([]byte(`{"ok":true,"packages":1}`))
				}
			}))
			defer server.Close()

			stdout, _, code, errMsg := runInventoryNow(context.Background(), server.Client(), server.URL, "agent-test", "")
			if status != http.StatusOK {
				if code == 0 || !strings.Contains(errMsg, "HTTP 500") || stdout != "" {
					t.Fatalf("expected upload failure, got code=%d error=%q stdout=%q", code, errMsg, stdout)
				}
				return
			}

			var result struct {
				OK       bool `json:"ok"`
				Packages int  `json:"packages"`
			}
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Fatalf("invalid inventory result %q: %v", stdout, err)
			}
			if code != 0 || errMsg != "" || !result.OK || result.Packages != 1 {
				t.Fatalf("expected accepted inventory count, got code=%d error=%q stdout=%q", code, errMsg, stdout)
			}
		})
	}
}
