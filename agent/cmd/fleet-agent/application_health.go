package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// All targets are host-local administrator configuration. Job payloads contain no probe arguments.
type applicationCheck struct {
	Name     string `json:"name"`
	Kind     string `json:"type"`
	Target   string `json:"target,omitempty"`
	Port     int    `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
	Contains string `json:"contains,omitempty"`
	Minimum  int    `json:"minimum,omitempty"`
}
type checkResult struct {
	Name         string `json:"name"`
	Kind         string `json:"type"`
	OK           bool   `json:"ok"`
	Milliseconds int64  `json:"ms"`
}

var checkID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,79}$")

func trustedFile(path string, directory bool) bool {
	info, err := os.Lstat(path)
	return err == nil && trustedInfo(info, directory, 0)
}

func trustedInfo(info os.FileInfo, directory bool, owner uint32) bool {
	if info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != owner {
		return false
	}
	if directory {
		return info.IsDir()
	}
	return info.Mode().IsRegular()
}

// Run the checked inode even when an administrator replaces a probe while it
// is being checked. Descriptor 3 is inherited so shebang interpreters can
// reopen the script. Neither a shell command nor probe arguments are accepted.
func runHealthScript(ctx context.Context, dir, name string, owner uint32) bool {
	dirInfo, err := os.Lstat(dir)
	if err != nil || !checkID.MatchString(name) || !trustedInfo(dirInfo, true, owner) {
		return false
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !trustedInfo(info, false, owner) || info.Mode().Perm()&0100 == 0 {
		return false
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	return cmd.Run() == nil
}

func (c applicationCheck) probe(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return false
	}
	switch c.Kind {
	case "systemd":
		return checkID.MatchString(c.Target) && strings.HasSuffix(c.Target, ".service") && exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "--", c.Target).Run() == nil
	case "disk":
		var fs syscall.Statfs_t
		return filepath.IsAbs(c.Path) && c.Minimum > 0 && c.Minimum <= 100 && syscall.Statfs(c.Path, &fs) == nil && fs.Blocks > 0 && float64(fs.Bavail)*100/float64(fs.Blocks) >= float64(c.Minimum)
	case "dns":
		if c.Target == "" {
			return false
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, c.Target)
		return err == nil && len(ips) > 0
	case "postgres":
		cmd := exec.CommandContext(ctx, "psql", "-XAtw", "-h", "/var/run/postgresql", "-d", "postgres", "-c", "SELECT 1")
		cmd.Env = []string{"PGOPTIONS=-c default_transaction_read_only=on", "PGCONNECT_TIMEOUT=3"}
		data, err := cmd.Output()
		return err == nil && strings.TrimSpace(string(data)) == "1"
	case "mysql":
		out, err := exec.CommandContext(ctx, "mysql", "--protocol=socket", "--batch", "--skip-column-names", "--execute=SELECT 1").Output()
		return err == nil && strings.TrimSpace(string(out)) == "1"
	case "script":
		return trustedFile("/etc/fleet-agent", true) && runHealthScript(ctx, "/etc/fleet-agent/checks", c.Target, 0)
	}
	if c.Port < 1 || c.Port > 65535 {
		return false
	}
	host := c.Target
	if host == "" {
		host = "127.0.0.1"
	}
	if net.ParseIP(host) == nil && !checkID.MatchString(host) {
		return false
	}
	addr := net.JoinHostPort(host, strconv.Itoa(c.Port))
	switch c.Kind {
	case "tcp":
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	case "tls":
		conn, err := (&tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		defer conn.Close()
		return c.Minimum >= 0 && c.Minimum <= 3650 && time.Until(conn.(*tls.Conn).ConnectionState().PeerCertificates[0].NotAfter) >= time.Duration(c.Minimum)*24*time.Hour
	case "http", "https":
		if !strings.HasPrefix(c.Path, "/") {
			return false
		}
		client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, "GET", c.Kind+"://"+addr+c.Path, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return false
		}
		if c.Contains == "" {
			return true
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		return err == nil && strings.Contains(string(data), c.Contains)
	}
	return false
}

func (cfg patchHealth) evaluate(ctx context.Context) ([]checkResult, error) {
	checks := append([]applicationCheck{}, cfg.Checks...)
	results := []checkResult{}
	var failures []error
	if cfg.Port != 0 {
		checks = append(checks, applicationCheck{Name: "Local HTTP", Kind: "http", Port: cfg.Port, Path: cfg.Path})
	}
	for _, check := range checks {
		start := time.Now()
		ok := check.probe(ctx)
		results = append(results, checkResult{check.Name, check.Kind, ok, time.Since(start).Milliseconds()})
		if !ok {
			failures = append(failures, fmt.Errorf("health check failed: %s", check.Name))
		}
	}
	return results, errors.Join(failures...)
}

func applicationReport(ctx context.Context, ev JobEvent) JobEvent {
	cfg, err := loadHealth()
	if err == nil {
		results, checkErr := cfg.evaluate(ctx)
		data, _ := json.Marshal(results)
		ev.Stdout = string(data)
		err = checkErr
	}
	ev.Status = "success"
	if err != nil {
		ev.Status = "failed"
		ev.Error = err.Error()
	}
	return ev
}

func packageHealth(ctx context.Context) error {
	cfg, err := loadHealth()
	if err != nil {
		return err
	}
	_, err = cfg.evaluate(ctx)
	return err
}
