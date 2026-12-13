package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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
	// Use a root-owned fixture available on both Debian and RPM-based CI.
	if !runHealthScript(ctx, "/usr/bin", "true") {
		t.Fatal("could not run trusted executable via its verified descriptor")
	}
	for _, name := range []string{"false", "../bin/true", "true --version", ".", "true/"} {
		if runHealthScript(ctx, "/usr/bin", name) {
			t.Errorf("unexpected success for %q", name)
		}
	}
}
