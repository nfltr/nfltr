// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orchlocal

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, e := range slices.Backward(env) {
		if after, ok := strings.CutPrefix(e, prefix); ok {
			return after, true
		}
	}
	return "", false
}

func TestBuildEnvIsInmemoryAndLLMFree(t *testing.T) {
	env := BuildEnv([]string{"PATH=/usr/bin"}, Config{
		ProxyPort:    18080,
		InternalPort: 18081,
		DataDir:      "/d",
	})
	want := map[string]string{
		"CACHE_TYPE":                 "inmemory",
		"SECURITY_MACHINES_FILE":     "/d/machines",
		"SECURITY_TRUST_LOOPBACK":    "false",
		"NFLTR_MACHINE_CA_CERT_FILE": "/d/machine-ca/ca.pem",
		"TLS_ENABLED":                "true",
		"TLS_CERT_FILE":              "/d/tls/cert.pem",
		"MY_POD_IP":                  "127.0.0.1",
		"PROXY_PORT":                 "18080",
	}
	for k, v := range want {
		got, ok := envValue(env, k)
		if !ok || got != v {
			t.Fatalf("env[%s] = %q (present=%v), want %q", k, got, ok, v)
		}
	}
	// The relay is pure transport: it must NOT carry a coordinator model
	// provider — the LLM lives in the client (`nfltr orch`) process.
	if got, ok := envValue(env, "NFLTR_COORDINATOR_MODEL_PROVIDER"); ok {
		t.Fatalf("relay env must not set a coordinator provider; got %q", got)
	}
	// Parent env is preserved.
	if got, _ := envValue(env, "PATH"); got != "/usr/bin" {
		t.Fatalf("parent PATH lost: %q", got)
	}
	// The relay keeps no task state: no orchestration state dir is passed.
	if _, ok := envValue(env, "ORCHESTRATION_STATE_DIR"); ok {
		t.Fatal("ORCHESTRATION_STATE_DIR is set; the relay keeps no task state")
	}
}

func TestBuildEnvOmitsCoordinatorModel(t *testing.T) {
	env := BuildEnv(nil, Config{DataDir: t.TempDir()})
	if got, _ := envValue(env, "INTERNAL_ADDRESS"); got != "127.0.0.1" {
		t.Fatalf("INTERNAL_ADDRESS = %q, want the internal port on loopback", got)
	}
	// Settings of features the relay no longer has (authz, async dispatch,
	// cross-environment forwarding, the admin API) stay unset.
	for _, k := range []string{"AUTHZ_ENABLE", "DISPATCHER_TYPE", "BROKER_TYPE", "BROKER_LOGGING_LEVEL", "CURRENT_ENV", "ADMIN_ALLOW_UNAUTHENTICATED"} {
		if v, ok := envValue(env, k); ok {
			t.Fatalf("env[%s] = %q, want unset: the relay has no such setting", k, v)
		}
	}
	// The relay never runs an LLM, so neither the provider nor the model is set.
	if _, ok := envValue(env, "NFLTR_COORDINATOR_MODEL_PROVIDER"); ok {
		t.Fatal("NFLTR_COORDINATOR_MODEL_PROVIDER should be unset on the transport-only relay")
	}
	if _, ok := envValue(env, "NFLTR_COORDINATOR_MODEL"); ok {
		t.Fatal("NFLTR_COORDINATOR_MODEL should be unset when empty")
	}
	if got, _ := envValue(env, "LOGGING_LEVEL"); got != "warn" {
		t.Fatalf("default embedded relay LOGGING_LEVEL = %q, want warn", got)
	}
	if got, _ := envValue(env, "GOMEMLIMIT"); got != "512MiB" {
		t.Fatalf("default embedded relay GOMEMLIMIT = %q, want 512MiB", got)
	}
}

// TestBuildEnvServesSharesAndTCPLocally: the local relay issues share URLs on
// a loopback origin and accepts TCP tunnels, so `nfltr http|share|tcp|shell`
// work against it.
func TestBuildEnvServesSharesAndTCPLocally(t *testing.T) {
	env := BuildEnv(nil, Config{})
	for key, want := range map[string]string{"HTTP_SHARE_DOMAIN": "localhost", "TCP_ENABLED": "true"} {
		if got, _ := envValue(env, key); got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestBuildEnvPreservesExplicitRelayLogLevels(t *testing.T) {
	env := BuildEnv([]string{"LOGGING_LEVEL=info", "GOMEMLIMIT=1GiB"}, Config{})
	if got, _ := envValue(env, "LOGGING_LEVEL"); got != "info" {
		t.Fatalf("LOGGING_LEVEL = %q, want explicit info", got)
	}
	if got, _ := envValue(env, "GOMEMLIMIT"); got != "1GiB" {
		t.Fatalf("GOMEMLIMIT = %q, want explicit 1GiB", got)
	}
}

func TestUpsertEnvReplacesNotDuplicates(t *testing.T) {
	env := []string{"A=1", "B=2"}
	env = UpsertEnv(env, "A", "9")
	env = UpsertEnv(env, "C", "3")
	if got, _ := envValue(env, "A"); got != "9" {
		t.Fatalf("A = %q, want 9", got)
	}
	if len(env) != 3 {
		t.Fatalf("env len = %d, want 3 (A replaced, C appended)", len(env))
	}
}

// TestWaitForBoundPortsReadsTheRelayReport: the launcher takes the relay's
// ports from the file the relay writes after binding them (no probe of its
// own), waits for it to appear, and rejects a report missing a port.
func TestWaitForBoundPortsReadsTheRelayReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.ports.json")
	go func() {
		time.Sleep(200 * time.Millisecond)
		// Written as the relay writes it (relayserver/ports_file.go): a temp
		// file renamed into place, so the reader never sees it half written.
		_ = atomicfile.Write(path, []byte(`{"proxy-port":"41001","internal.port":"41004","metrics.port":"41005"}`), 0o600)
	}()
	cfg, err := WaitForBoundPorts(path, Config{DataDir: "d"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Config{ProxyPort: 41001, InternalPort: 41004, MetricsPort: 41005, DataDir: "d"}); !reflect.DeepEqual(cfg, want) {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}

	if err := os.WriteFile(path, []byte(`{"proxy-port":"41001","internal.port":"0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WaitForBoundPorts(path, Config{}, time.Second); err == nil {
		t.Fatal("a report without every bound port must fail")
	}
	if _, err := WaitForBoundPorts(filepath.Join(dir, "missing.json"), Config{}, 100*time.Millisecond); err == nil {
		t.Fatal("no report must time out")
	}
}

func TestWaitForReady(t *testing.T) {
	ready := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ready.Close()
	if err := WaitForReady(ready.Client(), ready.URL, 2*time.Second); err != nil {
		t.Fatalf("ready server should pass: %v", err)
	}

	notReady := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer notReady.Close()
	if err := WaitForReady(notReady.Client(), notReady.URL, 700*time.Millisecond); err == nil {
		t.Fatal("perpetually-503 server should time out")
	}
}

func TestLocalRelayURLs(t *testing.T) {
	cfg := Config{ProxyPort: 18080, InternalPort: 18081}
	if got := ProxyURL(cfg); got != "https://127.0.0.1:18080" {
		t.Fatalf("proxy url = %q", got)
	}
	if got := ServerAddr(cfg); got != "127.0.0.1:18080" { // the one port
		t.Fatalf("server addr = %q", got)
	}
	if got := ReadyURL(cfg); got != "http://127.0.0.1:18081/ready" {
		t.Fatalf("ready url = %q", got)
	}
}

func TestBuildEnvBoundsTheRelaysIdleLife(t *testing.T) {
	if got, _ := envValue(BuildEnv(nil, Config{}), RelayIdleExitEnv); got != DefaultRelayIdleExit.String() {
		t.Fatalf("%s = %q, want the default %s", RelayIdleExitEnv, got, DefaultRelayIdleExit)
	}
	if got, _ := envValue(BuildEnv([]string{RelayIdleExitEnv + "=0"}, Config{}), RelayIdleExitEnv); got != "0" {
		t.Fatalf("%s = %q, want the caller's 0", RelayIdleExitEnv, got)
	}
}

// The local relay has no TLS: every port binds loopback unless the caller
// adds an address explicitly, and the parent environment cannot widen it.
func TestBuildEnvBindsLoopbackOnly(t *testing.T) {
	wide := []string{"LISTEN_ADDRESS=0.0.0.0", "INTERNAL_ADDRESS=0.0.0.0"}
	for _, tc := range []struct {
		cfg  Config
		want string
	}{
		{Config{}, "127.0.0.1"},
		{Config{ExtraListenAddresses: []string{"172.17.0.1"}}, "127.0.0.1,172.17.0.1"},
	} {
		env := BuildEnv(wide, tc.cfg)
		for key, want := range map[string]string{"LISTEN_ADDRESS": tc.want, "INTERNAL_ADDRESS": "127.0.0.1"} {
			if got, _ := envValue(env, key); got != want {
				t.Errorf("extra=%v: %s = %q, want %q", tc.cfg.ExtraListenAddresses, key, got, want)
			}
		}
	}
}
