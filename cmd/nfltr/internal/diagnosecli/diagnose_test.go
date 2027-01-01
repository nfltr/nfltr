// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// ── Tests ────────────────────────────────────────────────────────────────────

func TestDiagnoseRunsAllStages(t *testing.T) {
	probes := diagnoseProbeSet{
		dns:  func(host string) ([]string, error) { return []string{"203.0.113.4"}, nil },
		tls:  func(addr string) error { return nil },
		grpc: func(addr string) error { return nil },
	}

	var stdout, stderr bytes.Buffer
	code := diagnoseRunWithProbes([]string{"--server", "127.0.0.1:443", "--tls=false"}, probes, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}

	out := stdout.String()
	for _, stage := range []string{"dns", "tls", "grpc"} {
		if !strings.Contains(strings.ToLower(out), stage) {
			t.Errorf("stdout missing stage %q; got: %s", stage, out)
		}
	}
}

func TestDiagnoseFailsFastOnDNSFailure(t *testing.T) {
	tlsCalled := false
	grpcCalled := false

	probes := diagnoseProbeSet{
		dns:  func(host string) ([]string, error) { return nil, &fakeNetError{"no such host"} },
		tls:  func(addr string) error { tlsCalled = true; return nil },
		grpc: func(addr string) error { grpcCalled = true; return nil },
	}

	var stdout, stderr bytes.Buffer
	code := diagnoseRunWithProbes([]string{"--server", "relay.example.com:443"}, probes, &stdout, &stderr)

	if code != 2 {
		t.Fatalf("expected exit 2 on DNS failure, got %d", code)
	}
	if tlsCalled {
		t.Error("TLS probe must NOT be called after DNS failure (fail-fast)")
	}
	if grpcCalled {
		t.Error("gRPC probe must NOT be called after DNS failure (fail-fast)")
	}
}

func TestDiagnoseTLSFailureSurfacesCert(t *testing.T) {
	const certErr = "x509: certificate signed by unknown authority"

	probes := diagnoseProbeSet{
		dns:  func(host string) ([]string, error) { return []string{"203.0.113.4"}, nil },
		tls:  func(addr string) error { return &fakeNetError{certErr} },
		grpc: func(addr string) error { return nil },
	}

	var stdout, stderr bytes.Buffer
	code := diagnoseRunWithProbes([]string{"--server", "relay.example.com:443", "--tls=true"}, probes, &stdout, &stderr)

	if code != 2 {
		t.Fatalf("expected exit 2 on TLS failure, got %d", code)
	}
	combined := stdout.String() + stderr.String()
	if !strings.Contains(combined, certErr) {
		t.Errorf("cert error not surfaced; got stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestDiagnoseQuiet(t *testing.T) {
	probes := diagnoseProbeSet{
		dns:  func(host string) ([]string, error) { return []string{"203.0.113.4"}, nil },
		tls:  func(addr string) error { return nil },
		grpc: func(addr string) error { return nil },
	}

	var stdout, stderr bytes.Buffer
	code := diagnoseRunWithProbes([]string{"--server", "relay.example.com:443", "--quiet"}, probes, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	// --quiet must suppress per-stage progress lines
	out := stdout.String()
	if strings.Contains(out, "✓") || strings.Contains(out, "✗") {
		t.Errorf("--quiet should suppress per-stage progress symbols; got: %q", out)
	}
}

func TestDiagnoseJSON(t *testing.T) {
	probes := diagnoseProbeSet{
		dns:  func(host string) ([]string, error) { return []string{"203.0.113.4"}, nil },
		tls:  func(addr string) error { return nil },
		grpc: func(addr string) error { return nil },
	}

	var stdout, stderr bytes.Buffer
	code := diagnoseRunWithProbes([]string{"--server", "relay.example.com:443", "--json", "--tls=true"}, probes, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%q", code, stderr.String())
	}

	var out struct {
		DNS   string `json:"dns"`
		TLS   string `json:"tls"`
		GRPC  string `json:"grpc"`
		AllOK bool   `json:"all_ok"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("--json output is not valid JSON: %v; got: %q", err, stdout.String())
	}
	if out.DNS != "ok" {
		t.Errorf("dns=%q, want ok", out.DNS)
	}
	if out.TLS != "ok" {
		t.Errorf("tls=%q, want ok", out.TLS)
	}
	if out.GRPC != "ok" {
		t.Errorf("grpc=%q, want ok", out.GRPC)
	}
	if !out.AllOK {
		t.Error("all_ok=false, want true")
	}
}

// ── helpers ──────────────────────────────────────────────────────────────────

type fakeNetError struct{ msg string }

func (e *fakeNetError) Error() string { return e.msg }
