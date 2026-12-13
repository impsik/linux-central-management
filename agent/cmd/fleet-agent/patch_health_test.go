package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalHealthChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "/ok", http.StatusFound)
	}))
	defer srv.Close()
	cfg := patchHealth{Port: srv.Listener.Addr().(*net.TCPAddr).Port, Path: "/ok"}
	if err := cfg.checkHTTP(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg.Path = "/redirect"
	if cfg.checkHTTP(context.Background()) == nil {
		t.Fatal("redirect passed health check")
	}
	if !samePackages([]string{"z", "a"}, []string{"a", "z"}) || samePackages([]string{"z"}, []string{"a"}) {
		t.Fatal("bad package comparison")
	}
}

func TestApplicationChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ready")) }))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cfg := patchHealth{Checks: []applicationCheck{
		{Name: "Web", Kind: "http", Port: port, Path: "/", Contains: "ready"},
		{Name: "Port", Kind: "tcp", Port: port},
		{Name: "Names", Kind: "dns", Target: "localhost"},
		{Name: "Storage", Kind: "disk", Path: "/", Minimum: 1},
	}}
	result, err := cfg.evaluate(context.Background())
	if err != nil || len(result) != 4 {
		t.Fatal(result, err)
	}
	for _, c := range []applicationCheck{{Kind: "http", Port: port, Path: "/", Contains: "missing"}, {Kind: "script", Target: "../bin/true"}, {Kind: "systemd", Target: "--help"}, {Kind: "tls", Port: port}, {Kind: "future"}} {
		if c.probe(context.Background()) {
			t.Fatal(c)
		}
	}
}

func TestHealthScriptExecutesOnlyTrustedExecutable(t *testing.T) {
	ctx := context.Background()
	// Use a real local script instead of relying on the runner's /usr/bin layout.
	dir := t.TempDir()
	uid := uint32(os.Geteuid())
	script := filepath.Join(dir, "health")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(dir, 0700))
	t.Setenv("FLEET_PROBE_SENTINEL", "must not be inherited")
	must(os.WriteFile(script, []byte(`#!/bin/sh
test "$#" = 0 && test -z "$FLEET_PROBE_SENTINEL"
`), 0700))
	if !runHealthScript(ctx, dir, "health", uid) {
		t.Fatal("local script did not run via the verified descriptor with a clean environment")
	}
	if runHealthScript(ctx, dir, "health", uid+1) {
		t.Fatal("accepted wrong directory owner")
	}
	must(os.Symlink(script, filepath.Join(dir, "alias")))
	for _, name := range []string{"alias", "../health", "health --version", ".", "health/"} {
		if runHealthScript(ctx, dir, name, uid) {
			t.Errorf("accepted %q", name)
		}
	}
	must(os.Chmod(script, 0770))
	if runHealthScript(ctx, dir, "health", uid) {
		t.Fatal("accepted group-writable file")
	}
	must(os.Chmod(script, 0700))
	must(os.Chmod(dir, 0770))
	if runHealthScript(ctx, dir, "health", uid) {
		t.Fatal("accepted group-writable directory")
	}
}
