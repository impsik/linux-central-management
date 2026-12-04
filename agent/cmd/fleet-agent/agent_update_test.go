package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAgentReleaseRequiresPinnedSignatureAndSelectedArchitecture(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := agentArtifact{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("agent"))), Size: 5}
	manifest, err := json.Marshal(map[string]any{"schema": 1, "version": "1.0.0", "artifacts": map[string]agentArtifact{"amd64": artifact}})
	if err != nil {
		t.Fatal(err)
	}
	release := signedAgentRelease{Manifest: string(manifest), Signature: hex.EncodeToString(ed25519.Sign(private, manifest))}
	if got, err := releaseArtifact(&release, public, "amd64"); err != nil || got != artifact {
		t.Fatalf("release=%+v err=%v", got, err)
	}
	if _, err := releaseArtifact(&release, public, "arm64"); err == nil {
		t.Fatal("accepted a missing architecture")
	}
	release.Manifest += " "
	if _, err := releaseArtifact(&release, public, "amd64"); err == nil {
		t.Fatal("accepted a modified manifest")
	}
}

func TestDownloadAgentArtifactValidatesTLSHashSizeAndRejectsRedirects(t *testing.T) {
	data := []byte("signed agent bytes")
	artifact := agentArtifact{SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Size: int64(len(data))}
	for _, mode := range []string{"ok", "untrusted CA", "changed bytes", "oversized", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != "/agent/releases/amd64/"+artifact.SHA256 {
					t.Error("followed a redirect or changed the release path")
					w.WriteHeader(500)
					return
				}
				if req.Header.Get("X-Fleet-Agent-ID") != "node" || req.Header.Get("X-Fleet-Agent-Signature") == "" {
					t.Error("download is missing agent authentication")
				}
				switch mode {
				case "changed bytes":
					_, _ = w.Write(make([]byte, len(data)))
				case "oversized":
					_, _ = w.Write(append(append([]byte(nil), data...), 'x'))
				case "redirect":
					http.Redirect(w, req, "/unexpected", 302)
				default:
					_, _ = w.Write(data)
				}
			}))
			defer server.Close()
			origin, err := updateOrigin(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := agentUpdateClient()
			if mode != "untrusted CA" {
				client.Transport = server.Client().Transport
			}
			path := filepath.Join(t.TempDir(), "staged")
			err = downloadAgentArtifact(context.Background(), client, origin, "amd64", "node", "credential", artifact, path)
			if mode == "ok" {
				if got, readErr := os.ReadFile(path); err != nil || readErr != nil || string(got) != string(data) {
					t.Fatalf("download=%q err=%v read=%v", got, err, readErr)
				}
			} else if _, statErr := os.Stat(path); err == nil || !os.IsNotExist(statErr) {
				t.Fatalf("unverified file staged: download=%v stat=%v", err, statErr)
			}
		})
	}
}

func TestAgentUpdateActivatesOnlyWithReadyBuildOrRestoresBackup(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(strconv.FormatBool(rollback), func(t *testing.T) {
			dir := t.TempDir()
			files := agentUpdateFiles{
				binary: filepath.Join(dir, "agent"), next: filepath.Join(dir, "next"), backup: filepath.Join(dir, "backup"),
				state: filepath.Join(dir, "state"), ready: filepath.Join(dir, "ready"),
			}
			if err := os.WriteFile(files.binary, []byte("original"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := copyAgentUpdateFile(files.binary, files.backup); err != nil {
				t.Fatal(err)
			}
			if err := copyAgentUpdateFile("/proc/self/exe", files.next); err != nil {
				t.Fatal(err)
			}
			if rollback {
				if err := copyAgentUpdateFile("/proc/self/exe", files.backup); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(files.next, []byte("broken"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			previous, err := fileSHA256(files.backup)
			if err != nil {
				t.Fatal(err)
			}
			target, err := fileSHA256(files.next)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("TEST_ROOT", dir)
			t.Setenv("TEST_PID", strconv.Itoa(os.Getpid()))
			t.Setenv("TEST_ROLLBACK", strconv.FormatBool(rollback))
			fake := `#!/bin/sh
case "$1" in
show) printf '%s\n' "$TEST_PID" ;;
restart)
  if [ "$TEST_ROLLBACK" = true ] && [ ! -e "$TEST_ROOT/first-restart" ]; then
    touch "$TEST_ROOT/first-restart"
    exit 1
  fi
  printf 'expected-nonce' > "$TEST_ROOT/ready" ;;
*) exit 1 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(fake), 0755); err != nil {
				t.Fatal(err)
			}
			state := stagedAgentUpdate{Previous: previous, Target: target, Event: JobEvent{JobNonce: "expected-nonce"}}
			if err := files.saveState(state); err != nil {
				t.Fatal(err)
			}
			state, err = files.readState()
			if err != nil || state.Previous != previous {
				t.Fatalf("state was not persisted: %+v %v", state, err)
			}
			event, err := files.activate(context.Background(), state)
			expected, status := target, "success"
			if rollback {
				expected, status = previous, "failed"
			}
			got, hashErr := fileSHA256(files.binary)
			if err != nil || hashErr != nil || event.Status != status || got != expected {
				t.Fatalf("event=%+v err=%v hash=%s hashErr=%v", event, err, got, hashErr)
			}
		})
	}
}
