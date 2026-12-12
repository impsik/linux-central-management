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
