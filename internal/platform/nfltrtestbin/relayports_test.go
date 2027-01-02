// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps the package's tests off every real relay (RelayPort
// links the relay SDK's trust package).
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// TestRelayPortWaitsUntilTheRelayServes: a relay binds its port and
// writes ports.json before it serves (it opens its stores in between), and
// the kernel completes connections to a bound port meanwhile. RelayPort
// returns only once the relay answers on its HTTPS port
// (set-relay ran out its TLS handshake bound against a relay still
// migrating its share store under load).
func TestRelayPortWaitsUntilTheRelayServes(t *testing.T) {
	dataDir := t.TempDir()
	certFile, keyFile := SelfSigned(t, dataDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(filepath.Join(dataDir, "ports.json"), []byte(`{"proxy-port":"`+port+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var answered atomic.Bool
	srv := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			answered.Store(true)
		}
	})}
	t.Cleanup(func() { _ = srv.Close() })
	go func() {
		time.Sleep(300 * time.Millisecond) // the relay opening its stores: bound, not serving
		_ = srv.ServeTLS(ln, certFile, keyFile)
	}()
	RelayPort(t, dataDir)
	if !answered.Load() {
		t.Fatal("RelayPort returned before the relay served its HTTPS port")
	}
}
