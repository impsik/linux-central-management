package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	agentService  = "fleet-agent.service"
	updateService = "fleet-agent-update.service"
	updateLock    = "/run/fleet-agent-update.lock"
	maxAgentBytes = 64 << 20
	updateUnit    = `[Unit]
Description=Apply a staged Fleet Agent update
Wants=network-online.target
After=network-online.target
ConditionPathExists=/opt/fleet-agent/.update-state.json
StartLimitIntervalSec=0

[Service]
Type=oneshot
EnvironmentFile=/etc/fleet-agent.env
ExecStart=/opt/fleet-agent/fleet-agent.previous --apply-agent-update
TimeoutStartSec=240
Restart=on-failure
RestartSec=30s

[Install]
WantedBy=multi-user.target
`
)

type signedAgentRelease struct {
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
}

type agentArtifact struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type stagedAgentUpdate struct {
	Target   string   `json:"target"`
	Previous string   `json:"previous"`
	Event    JobEvent `json:"event"`
}

type agentUpdateFiles struct {
	binary, next, backup, state, ready, key, unit string
}

func stockAgentUpdate() agentUpdateFiles {
	return agentUpdateFiles{
		binary: "/opt/fleet-agent/fleet-agent", next: "/opt/fleet-agent/.fleet-agent.next",
		backup: "/opt/fleet-agent/fleet-agent.previous", state: "/opt/fleet-agent/.update-state.json",
		ready: "/opt/fleet-agent/.update-ready", key: "/etc/fleet-agent/update-signing.pub",
		unit: "/etc/systemd/system/" + updateService,
	}
}

func updateOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("agent updates require a configured HTTPS Master URL")
	}
	return u, nil
}

func (f agentUpdateFiles) signingKey() (ed25519.PublicKey, string, error) {
	data, err := os.ReadFile(f.key)
	if err != nil {
		return nil, "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, "", errors.New("invalid pinned release signing key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, "", errors.New("release signing key must be Ed25519")
	}
	return key, fmt.Sprintf("%x", sha256.Sum256(block.Bytes)), nil
}

func (f agentUpdateFiles) capability(serverURL string) string {
	executable, err := os.Executable()
	if err != nil || executable != f.binary || os.Geteuid() != 0 || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return ""
	}
	if _, err := updateOrigin(serverURL); err != nil {
		return ""
	}
	_, fingerprint, _ := f.signingKey()
	return fingerprint
}

func releaseArtifact(release *signedAgentRelease, key ed25519.PublicKey, arch string) (agentArtifact, error) {
	if release == nil || len(release.Manifest) > 8192 {
		return agentArtifact{}, errors.New("missing agent release manifest")
	}
	signature, err := hex.DecodeString(release.Signature)
	if err != nil || !ed25519.Verify(key, []byte(release.Manifest), signature) {
		return agentArtifact{}, errors.New("invalid agent release signature")
	}
	var manifest struct {
		Schema    int                      `json:"schema"`
		Version   string                   `json:"version"`
		Artifacts map[string]agentArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(release.Manifest), &manifest); err != nil || manifest.Schema != 1 || manifest.Version == "" {
		return agentArtifact{}, errors.New("unsupported agent release manifest")
	}
	artifact := manifest.Artifacts[arch]
	digest, err := hex.DecodeString(artifact.SHA256)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != artifact.SHA256 ||
		artifact.Size <= 0 || artifact.Size > maxAgentBytes {
		return agentArtifact{}, errors.New("invalid agent release artifact")
	}
	return artifact, nil
}

func agentUpdateClient() *http.Client {
	return &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func lockAgentUpdate(blocking bool) (*os.File, error) {
	file, err := os.OpenFile(updateLock, os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_EX
	if !blocking {
		mode |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(file.Fd()), mode); err != nil {
		file.Close()
		return nil, fmt.Errorf("could not lock agent update: %w", err)
	}
	return file, nil
}

func allowAgentBootstrapRetry() bool {
	if os.Geteuid() != 0 {
		return true
	}
	lock, err := lockAgentUpdate(false)
	if err != nil {
		return false
	}
	lock.Close()
	return true
}

func downloadAgentArtifact(ctx context.Context, client *http.Client, origin *url.URL, arch, agentID, token string, artifact agentArtifact, path string) error {
	target := origin.JoinPath("agent", "releases", arch, artifact.SHA256)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Fleet-Agent-ID", agentID)
	req.Header.Set("X-Fleet-Agent-Token", token)
	signAgentRequest(req, token, nil)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent release download returned HTTP %d", resp.StatusCode)
	}
	return writeAgentUpdateFile(path, 0755, func(w io.Writer) error {
		digest := sha256.New()
		size, err := io.Copy(io.MultiWriter(w, digest), io.LimitReader(resp.Body, artifact.Size+1))
		if err != nil {
			return err
		}
		if size != artifact.Size || hex.EncodeToString(digest.Sum(nil)) != artifact.SHA256 {
			return errors.New("agent release size or checksum mismatch")
		}
		return nil
	})
}

func (f agentUpdateFiles) stage(ctx context.Context, serverURL, agentID, token string, job *Job) (bool, error) {
	if f.capability(serverURL) == "" || token == "" || job.JobNonce == "" {
		return false, errors.New("agent update requires a pinned signing key, individual credentials and the standard root service")
	}
	origin, err := updateOrigin(serverURL)
	if err != nil {
		return false, err
	}
	key, _, err := f.signingKey()
	if err != nil {
		return false, err
	}
	artifact, err := releaseArtifact(job.Release, key, runtime.GOARCH)
	if err != nil {
		return false, err
	}
	lock, err := lockAgentUpdate(false)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	if current, err := f.readState(); err == nil {
		if current.Event.JobID == job.JobID && current.Event.JobNonce == job.JobNonce {
			return true, nil
		}
		return false, errors.New("an agent update is already pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	running, err := fileSHA256("/proc/self/exe")
	if err != nil {
		return false, err
	}
	if installed, err := fileSHA256(f.binary); err == nil && running == artifact.SHA256 && installed == artifact.SHA256 {
		return false, nil
	}
	if err := downloadAgentArtifact(ctx, agentUpdateClient(), origin, runtime.GOARCH, agentID, token, artifact, f.next); err != nil {
		return false, err
	}
	if err := copyAgentUpdateFile("/proc/self/exe", f.backup); err != nil {
		return false, err
	}
	if err := writeAgentUpdateBytes(f.unit, 0644, []byte(updateUnit)); err != nil {
		return false, err
	}
	if err := updateSystemctl(ctx, "daemon-reload"); err != nil {
		return false, err
	}
	if err := updateSystemctl(ctx, "enable", updateService); err != nil {
		return false, err
	}
	update := stagedAgentUpdate{Target: artifact.SHA256, Previous: running,
		Event: JobEvent{AgentID: agentID, JobID: job.JobID, JobNonce: job.JobNonce}}
	if err := f.saveState(update); err != nil {
		return false, err
	}
	if err := updateSystemctl(ctx, "start", "--no-block", updateService); err != nil {
		// The durable state is retried by the agent and by systemd on boot.
		fmt.Fprintln(os.Stderr, err)
	}
	return true, nil
}

func (f agentUpdateFiles) acknowledge(agentID string) error {
	state, err := f.readState()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if agentID != state.Event.AgentID || state.Event.Status != "" {
		return nil
	}
	if ready, _ := os.ReadFile(f.ready); string(ready) == state.Event.JobNonce {
		return nil
	}
	digest, err := fileSHA256("/proc/self/exe")
	if err != nil || digest != state.Target {
		return err
	}
	return writeAgentUpdateBytes(f.ready, 0600, []byte(state.Event.JobNonce))
}

func applyAgentUpdate(ctx context.Context, f agentUpdateFiles) error {
	if os.Geteuid() != 0 {
		return errors.New("applying the staged agent update requires the root service")
	}
	lock, err := lockAgentUpdate(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	state, err := f.readState()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if state.Event.Status == "" {
		state.Event, err = f.activate(ctx, state)
		if err != nil {
			return err
		}
		if err := f.saveState(state); err != nil {
			return err
		}
	}
	cfg := loadConfig()
	origin, err := updateOrigin(cfg.ServerURL)
	if err != nil {
		return err
	}
	if cfg.AgentToken == "" || cfg.AgentToken == cfg.BootstrapToken {
		return errors.New("cannot report agent update without individual credentials")
	}
	_, status := postJSON(agentUpdateClient(), origin.JoinPath("agent", "job-event").String(), state.Event, cfg.AgentToken)
	if (status < 200 || status >= 300) && status != http.StatusNotFound {
		return fmt.Errorf("could not report agent update result: HTTP %d", status)
	}
	_ = os.Remove(f.ready)
	_ = os.Remove(f.next)
	return os.Remove(f.state)
}

func (f agentUpdateFiles) activate(ctx context.Context, s stagedAgentUpdate) (JobEvent, error) {
	if digest, err := fileSHA256(f.backup); err != nil || digest != s.Previous {
		return s.Event, errors.New("previous agent binary is unavailable or invalid")
	}
	activate := func() error {
		if digest, err := fileSHA256(f.next); err == nil && digest == s.Target {
			if err := os.Rename(f.next, f.binary); err != nil {
				return err
			}
		} else if digest, err := fileSHA256(f.binary); err != nil || digest != s.Target {
			return errors.New("staged agent artifact is unavailable or invalid")
		}
		_ = os.Remove(f.ready)
		if err := updateSystemctl(ctx, "restart", agentService); err != nil {
			return err
		}
		return f.waitRunning(ctx, s.Target, s.Event.JobNonce)
	}
	if err := activate(); err != nil {
		if restoreErr := copyAgentUpdateFile(f.backup, f.binary); restoreErr != nil {
			return s.Event, fmt.Errorf("could not restore previous agent: %w", restoreErr)
		}
		if restartErr := updateSystemctl(ctx, "restart", agentService); restartErr != nil {
			return s.Event, restartErr
		}
		if verifyErr := f.waitRunning(ctx, s.Previous, ""); verifyErr != nil {
			return s.Event, verifyErr
		}
		return agentUpdateEvent(s.Event, "", fmt.Errorf("previous agent restored: %w", err)), nil
	}
	return agentUpdateEvent(s.Event, "Updated agent contacted the Master", nil), nil
}

func (f agentUpdateFiles) waitRunning(ctx context.Context, digest, nonce string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	pid := ""
	stable := 0
	matches := false
	for {
		out, _ := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", agentService).Output()
		current := strings.TrimSpace(string(out))
		if current != pid || !matches {
			stable = 0
			matches = false
			if n, err := strconv.Atoi(current); err == nil && n > 0 {
				actual, _ := fileSHA256(filepath.Join("/proc", current, "exe"))
				matches = actual == digest
			}
			pid = current
		}
		if matches {
			stable++
			ready, _ := os.ReadFile(f.ready)
			if stable >= 3 && (nonce == "" || string(ready) == nonce) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("agent did not remain active with the expected build and readiness")
		case <-ticker.C:
		}
	}
}

func agentUpdateEvent(event JobEvent, stdout string, err error) JobEvent {
	code := 0
	event.Status, event.Stdout = "success", stdout
	if err != nil {
		code, event.Status, event.Error = 1, "failed", err.Error()
	}
	event.ExitCode = &code
	return event
}

func (f agentUpdateFiles) readState() (stagedAgentUpdate, error) {
	var state stagedAgentUpdate
	data, err := os.ReadFile(f.state)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	return state, err
}

func (f agentUpdateFiles) saveState(state stagedAgentUpdate) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return writeAgentUpdateBytes(f.state, 0600, data)
}

func updateSystemctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func copyAgentUpdateFile(src, dest string) error {
	file, err := os.Open(src)
	if err != nil {
		return err
	}
	defer file.Close()
	return writeAgentUpdateFile(dest, 0755, func(w io.Writer) error {
		_, err := io.Copy(w, file)
		return err
	})
}

func writeAgentUpdateBytes(path string, mode os.FileMode, data []byte) error {
	return writeAgentUpdateFile(path, mode, func(w io.Writer) error {
		_, err := io.Copy(w, bytes.NewReader(data))
		return err
	})
}

func writeAgentUpdateFile(path string, mode os.FileMode, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".fleet-agent-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := write(file); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
