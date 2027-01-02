// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orchlocal builds and enrols a local relay (`nfltr-relay serve
// --from-env`, configured by BuildEnv's environment) for nfltr's tests:
// orchlocaltest runs it, Enrol gives each test machine its credential.
// (The per-user singleton relay of `nfltr orch` left with orch,
// now the orch plugin, a separate repository.)
//
// The env/command/URL builders are pure so they stay unit-testable.
package orchlocal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RelayServeArgs are the arguments of the relay binary for a local relay:
// configured entirely by BuildEnv's environment.
var RelayServeArgs = []string{"serve", "--from-env"}

// RelayIdleExitEnv bounds the local relay's life: it shuts down once no
// client has had a connection open to its port for this long
// (a duration; 0 = never). BuildEnv sets DefaultRelayIdleExit unless the
// caller's environment already sets it.
const RelayIdleExitEnv = "NFLTR_RELAY_IDLE_EXIT"

// DefaultRelayIdleExit is the embedded relay's idle exit when unset.
const DefaultRelayIdleExit = 30 * time.Minute

// LocalShareDomain is the local relay's http.share_domain: shares are served
// at <code>.localhost:<proxy-port>, which resolves to loopback.
const LocalShareDomain = "localhost"

// Config describes a local relay to bootstrap. A zero port is bound by the
// relay itself on a kernel-chosen port and read back once it is bound.
type Config struct {
	// ProxyPort is the relay's one public port: gRPC, the agent link and
	// HTTP.
	ProxyPort    int
	InternalPort int
	MetricsPort  int
	// DataDir is the relay's data directory: its machine CA, TLS
	// certificate and machines (Prepare).
	DataDir string
	// ExtraListenAddresses are bound by the public port besides
	// 127.0.0.1 (the Docker bridge gateway for `orch fleet relay start
	// --docker` on Linux). Empty: loopback only.
	ExtraListenAddresses []string
}

// ListenAddresses returns the addresses the relay's public port binds: 127.0.0.1, then cfg.ExtraListenAddresses. One definition for the
// relay's environment and its TLS certificate.
// allow:wrapper
func ListenAddresses(cfg Config) []string {
	return append([]string{"127.0.0.1"}, cfg.ExtraListenAddresses...)
}

// BuildEnv returns the environment for the embedded relay, layered on top of
// the parent environment. It configures an in-memory cache, TLS with the data
// dir's certificate and the data dir's machines, each authenticated by a
// certificate of its machine CA (Prepare, Enrol; no SQL/OAuth/dashboard).
// It deliberately does NOT
// set a coordinator model provider: the relay is pure transport and never runs
// an LLM.
func BuildEnv(parent []string, cfg Config) []string {
	env := append([]string(nil), parent...)
	set := func(key, value string) {
		env = UpsertEnv(env, key, value)
	}
	set("ENV", "local")
	set("LOOPBACK", "127.0.0.1")
	set("MY_POD_NAME", "nfltr-orch-local")
	set("MY_POD_IP", "127.0.0.1")
	set("PROXY_PORT", strconv.Itoa(cfg.ProxyPort))
	set("INTERNAL_PORT", strconv.Itoa(cfg.InternalPort))
	set("METRICS_PORT", strconv.Itoa(cfg.MetricsPort))
	set("CACHE_TYPE", "inmemory")
	// A single-user, same-machine relay: every port binds loopback (the
	// public port also any ExtraListenAddresses).
	set("LISTEN_ADDRESS", strings.Join(ListenAddresses(cfg), ","))
	set("INTERNAL_ADDRESS", "127.0.0.1")
	// Its machines enrol with codes (Enrol); agents register as
	// "<machine id>-<service>". Security settings are set explicitly so an
	// inherited variable cannot weaken them.
	set("SECURITY_MACHINES_FILE", dataPath(cfg, machinesFile))
	set("SECURITY_SQL_ENABLED", "false")
	set("SECURITY_TRUST_LOOPBACK", "false")
	set("SECURITY_GOOGLE_ENABLED", "false")
	set("NFLTR_MACHINE_CA_CERT_FILE", dataPath(cfg, caCertFile))
	set("NFLTR_MACHINE_CA_KEY_FILE", dataPath(cfg, caKeyFile))
	set("TLS_ENABLED", "true")
	set("TLS_CERT_FILE", dataPath(cfg, tlsCertFile))
	set("TLS_KEY_FILE", dataPath(cfg, tlsKeyFile))
	set("TLS_AUTO", "false")
	set("TLS_ACME", "false")
	// Shares and tunnels work locally too: a share is served on its own
	// origin <code>.localhost:<proxy-port> (*.localhost resolves to loopback,
	// RFC 6761); TCP tunnelling backs `nfltr pipe` and the
	// agents' default E2EE path. Production defaults are unchanged.
	set("HTTP_SHARE_DOMAIN", LocalShareDomain)
	set("TCP_ENABLED", "true")
	if !EnvHasNonEmptyValue(env, "LOGGING_LEVEL") {
		set("LOGGING_LEVEL", "warn")
	}
	if !EnvHasNonEmptyValue(env, RelayIdleExitEnv) {
		set(RelayIdleExitEnv, DefaultRelayIdleExit.String())
	}
	if !EnvHasNonEmptyValue(env, "GOMEMLIMIT") {
		set("GOMEMLIMIT", "512MiB")
	}
	return env
}

// UpsertEnv replaces KEY=... in a KEY=VALUE slice, appending when absent.
func UpsertEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

// EnvHasNonEmptyValue reports whether KEY has an explicitly supplied,
// non-empty value in a KEY=VALUE slice.
func EnvHasNonEmptyValue(env []string, key string) bool {
	prefix := key + "="
	for _, e := range slices.Backward(env) {
		if value, ok := strings.CutPrefix(e, prefix); ok {
			return strings.TrimSpace(value) != ""
		}
	}
	return false
}

// ReadyURL returns the relay's /ready health-check endpoint.
func ReadyURL(cfg Config) string {
	return fmt.Sprintf("http://127.0.0.1:%d/ready", cfg.InternalPort)
}

// ProxyURL returns the relay's HTTPS base URL.
func ProxyURL(cfg Config) string {
	return fmt.Sprintf("https://127.0.0.1:%d", cfg.ProxyPort)
}

// ServerAddr returns the relay's address: its one public port, as
// ProxyURL's.
func ServerAddr(cfg Config) string {
	return fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
}

// relayBoundPortKeys maps the relay's port config keys (relay.BoundPorts) to
// the Config field each one fills.
func relayBoundPortKeys(cfg *Config) map[string]*int {
	return map[string]*int{
		"proxy-port":    &cfg.ProxyPort,
		"internal.port": &cfg.InternalPort,
		"metrics.port":  &cfg.MetricsPort,
	}
}

// WaitForBoundPorts fills cfg's ports from the ports file the relay writes
// right after it binds them, waiting up to timeout for it to appear.
func WaitForBoundPorts(path string, cfg Config, timeout time.Duration) (Config, error) {
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			var ports map[string]string
			if err := json.Unmarshal(data, &ports); err != nil {
				return cfg, fmt.Errorf("relay ports file %s: %w", path, err)
			}
			for key, field := range relayBoundPortKeys(&cfg) {
				n, err := strconv.Atoi(ports[key])
				if err != nil || n <= 0 {
					return cfg, fmt.Errorf("relay ports file %s: no bound %s", path, key)
				}
				*field = n
			}
			return cfg, nil
		}
		if time.Now().After(deadline) {
			return cfg, fmt.Errorf("relay did not report its bound ports within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// WaitForReady polls the relay /ready endpoint until it returns 200 or the
// timeout elapses.
func WaitForReady(client *http.Client, url string, timeout time.Duration) error {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			time.Sleep(300 * time.Millisecond)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("relay %s returned %d", url, resp.StatusCode)
		time.Sleep(300 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("relay %s not ready within %s", url, timeout)
	}
	return fmt.Errorf("wait for local relay ready: %w", lastErr)
}

// PidAlive reports whether a process with pid is running (signal 0 probe).
func PidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
