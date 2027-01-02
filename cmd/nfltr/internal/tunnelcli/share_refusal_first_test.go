// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bufio"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// stderrLines runs f with os.Stderr and the log writing to one pipe and
// returns what they wrote, line by line.
func stderrLines(t *testing.T, f func()) []string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, logOut, flags := os.Stderr, log.Writer(), log.Flags()
	os.Stderr = w
	log.SetOutput(w)
	log.SetFlags(0)
	defer func() { os.Stderr = stderr; log.SetOutput(logOut); log.SetFlags(flags) }()
	done := make(chan []string)
	go func() {
		var lines []string
		for s := bufio.NewScanner(r); s.Scan(); {
			if line := strings.TrimSpace(s.Text()); line != "" {
				lines = append(lines, line)
			}
		}
		done <- lines
	}()
	f()
	_ = w.Close()
	return <-done
}

// A relay that issues no share (its own relay without http.share_domain)
// says why on the first line after connecting, not under the banner
// (the cause was once the 12th line).
func TestShareRefusalIsTheFirstLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "shares need http.share_domain", http.StatusBadRequest)
	}))
	defer srv.Close()
	tr := &tunnelRun{cfg: &Config{Share: true, HTTPAddr: srv.URL, AgentID: "a"}, routes: routeMap{}}
	tr.watchCtx, tr.endWatch = context.WithCancel(context.Background())
	defer tr.endWatch()
	lines := stderrLines(t, func() { tr.banner(nil) })
	if len(lines) == 0 || !strings.Contains(lines[0], "shares need http.share_domain") {
		t.Fatalf("the refusal is not the first line:\n%s", strings.Join(lines, "\n"))
	}
}

// nfltr share's output is its share: the agent's start log (version,
// server, health, timeout, route) is left out (QuietStart).
func TestQuietStartLeavesOutTheStartLog(t *testing.T) {
	for quiet, want := range map[bool]bool{false: true, true: false} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		cfg := &Config{QuietStart: quiet, Server: "127.0.0.1:1", HealthAddr: "127.0.0.1:0", Retries: 1, Routes: "http://127.0.0.1:1"}
		lines := stderrLines(t, func() { _ = Run(ctx, cfg) })
		got := strings.Contains(strings.Join(lines, "\n"), "health:")
		if got != want {
			t.Errorf("QuietStart=%v: start log shown %v, want %v:\n%s", quiet, got, want, strings.Join(lines, "\n"))
		}
	}
}
