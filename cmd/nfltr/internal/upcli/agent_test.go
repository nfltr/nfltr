// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

func TestLoadAgentMode(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	t.Setenv("API_PASS", "pw")
	f, err := Load(writeConfig(t, 0o600, `agent: home
mode: inspectable
services:
  web: { http: 3000 }
  api: { http: "http://127.0.0.1:8080", share_auth: "alice:${API_PASS}", share_ttl: 2h }
  quiet: { http: 4000, no_share: true }
  db:  { tcp: 5432 }
  k8s: { tcp: 6443, forward: "kubernetes.default.svc:443" }
  mbox: { tcp: 1, forward: "unix:/run/nfltr-mailbox/status.sock" }
`), Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	id := f.Identity
	if f.Agent != "home" || id == nil || id.AgentID != "home" || id.E2EE || id.Share || !id.EnableTCPTunnel || id.Server != "relay.test:443" || id.HealthAddr != "127.0.0.1:0" {
		t.Fatalf("identity %+v", id)
	}
	got := map[string]string{}
	for _, s := range id.Services {
		got[s.Name] = string(s.Kind) + " " + s.Target
	}
	want := map[string]string{
		"web": "http http://localhost:3000", "api": "http http://127.0.0.1:8080", "quiet": "http http://localhost:4000",
		"db": "tcp localhost:5432", "k8s": "tcp kubernetes.default.svc:443",
		"mbox": "tcp unix:/run/nfltr-mailbox/status.sock",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("service %s: %q, want %q", k, got[k], v)
		}
	}
	api := id.Services[1]
	if !api.Share || api.ShareAuth != "alice:pw" || api.ShareTTL != "2h" || id.Services[2].Share {
		t.Errorf("share options: %+v / %+v", api, id.Services[2])
	}
	if id.Services[0].Kind != agentservices.HTTP || !id.Services[0].Share {
		t.Errorf("web: %+v", id.Services[0])
	}
}

func TestLoadAgentModeFailsClosed(t *testing.T) {
	machinetest.EnrolledGuard(t)
	for name, c := range map[string]struct{ body, service, key, in string }{
		"per-service mode":       {"agent: home\nservices:\n  web: { http: 3000, mode: verified }\n", "web", "mode", "not supported for a service under agent"},
		"per-service route":      {"agent: home\nservices:\n  web: { http: 3000, route: [/a=3001] }\n", "web", "route", "not supported"},
		"per-service basicauth":  {"agent: home\nservices:\n  web: { http: 3000, basic_auth: \"a:${API_PASS}\" }\n", "web", "basic_auth", "not supported"},
		"tcp e2ee not a bool":    {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: yes-please }\n", "db", "e2ee", "want true or false"},
		"tcp e2ee without agent": {"services:\n  db: { tcp: 5432, e2ee: true }\n", "db", "tcp", "a tcp service is a service under agent:"},
		"tcp e2ee not enrolled":  {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: true }\n", "db", "e2ee", "nfltr join"},
		"allow_group gone":       {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: true, allow_group: [g] }\n", "db", "allow_group", "not supported"},
		"direct not a mode":      {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: true, direct: maybe }\n", "db", "direct", "want true or false"},
		"direct public":          {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: true, direct: public }\n", "db", "direct", `direct "public" was removed (2026-11-16): want on or off`},
		"direct without agent":   {"services:\n  db: { tcp: 5432, direct: true }\n", "db", "tcp", "a tcp service is a service under agent:"},
		"publish without agent":  {"services:\n  db: { tcp: 5432, publish: db }\n", "db", "tcp", "a tcp service is a service under agent:"},
		"publish not a group":    {"agent: home\nservices:\n  db: { tcp: 5432, publish: Db_1 }\n", "db", "publish", "one organisation group"},
		"publish without org":    {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: false, publish: db }\n", "db", "publish", "needs organisation mode"},
		"tcp own cert":           {"agent: home\nservices:\n  db: { tcp: 5432, e2ee_cert: c.pem, e2ee_key: k.pem }\n", "db", "e2ee_cert", "not supported"},
		"tcp allow_client":       {"agent: home\nservices:\n  db: { tcp: 5432, allow_client: " + strings.Repeat("a", 64) + " }\n", "db", "allow_client", "not supported"},
		"digit service":          {"agent: home\nservices:\n  5432: { tcp: 5432 }\n", "5432", "", "starting with a letter"},
		"tcp port 0":             {"agent: home\nservices:\n  db: { tcp: 0 }\n", "db", "tcp", "needs a port"},
		"unix forward relative":  {"agent: home\nservices:\n  m: { tcp: 1, forward: \"unix:run/s.sock\" }\n", "m", "forward", "absolute"},
		"unix forward no agent":  {"services:\n  m: { tcp: 1, forward: \"unix:/run/s.sock\" }\n", "m", "tcp", "a tcp service is a service under agent:"},
		"bad agent":              {"agent: Home_1\nservices:\n  web: { http: 3000 }\n", "", "agent", "invalid agent name"},
		"passthrough":            {"agent: home\nmode: passthrough\nservices:\n  web: { http: 3000 }\n", "", "mode", "passthrough"},
		"bad mode":               {"agent: home\nmode: open\nservices:\n  web: { http: 3000 }\n", "", "", "invalid --mode"},
		"mode without agent":     {"mode: inspectable\nservices:\n  web: { http: 3000 }\n", "", "", "mode: applies"},
		"agent twice":            {"agent: a\nagent: b\nservices:\n  web: { http: 3000 }\n", "", "", "defined twice"},
		"agent list":             {"agent: [a, b]\nservices:\n  web: { http: 3000 }\n", "", "", "takes one value"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, 0o600, c.body), Common{})
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("got %v, want a *ConfigError", err)
			}
			if ce.Service != c.service || ce.Key != c.key || !strings.Contains(err.Error(), c.in) {
				t.Fatalf("got service %q key %q: %v; want service %q key %q containing %q", ce.Service, ce.Key, err, c.service, c.key, c.in)
			}
		})
	}
}

// A tcp service under agent: states its end-to-end encryption, or leaves
// it to the relay; the declaration carries it (e2ee: true, organisation
// mode, needs an enrolled machine: connect conformance TestOrgMode).
func TestLoadAgentServiceE2EE(t *testing.T) {
	machinetest.EnrolledGuard(t)
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  cache: { tcp: 6379, e2ee: false }\n  db: { tcp: 5433 }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]agentservices.E2EE{}
	for _, s := range f.Identity.Services {
		got[s.Name] = s.E2EE
	}
	if got["cache"] != agentservices.E2EEOff || got["db"] != agentservices.E2EEDefault {
		t.Fatalf("e2ee %v", got)
	}
}

// One file holds an http service with its own certificate and an http
// share without one: the certificate is that service's only, so the
// identity forces none on the share, which has none (the relay ends its TLS).
func TestLoadAgentServiceOwnCertificate(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("NFLTR_E2EE_CERT", "")
	t.Setenv("NFLTR_E2EE_KEY", "")
	cert, key := certFiles(t)
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  db: { http: 5432, e2ee_cert: "+cert+", e2ee_key: "+key+" }\n  web: { http: 8080 }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	id := f.Identity
	if id.E2EECert != "" || id.E2EEKey != "" || !id.E2EE {
		t.Fatalf("identity certificate %q/%q (e2ee %v): the share's would be forced", id.E2EECert, id.E2EEKey, id.E2EE)
	}
	db, web := id.Services[0], id.Services[1]
	if db.E2EECert != cert || db.E2EEKey != key {
		t.Errorf("db: %+v", db)
	}
	if web.E2EECert != "" || web.E2EEKey != "" || !web.Share {
		t.Errorf("web: %+v", web)
	}
	if _, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  db: { http: 5432, e2ee_cert: /nonexistent/c.pem, e2ee_key: /nonexistent/k.pem }\n"), Common{}); err == nil {
		t.Error("a missing certificate was accepted")
	}
}

// certFiles writes a self-signed certificate and its key.
func certFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600) != nil ||
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600) != nil {
		t.Fatal("write certificate")
	}
	return certFile, keyFile
}

// TestLoadShareLogin: share_login and share_login_allow reach the share
// request of an http service, one agent per service and under agent:; a
// service whose TLS ends on the agent (its own certificate) refuses them.
func TestLoadShareLogin(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	f, err := Load(writeConfig(t, 0o600, `agent: home
mode: inspectable
services:
  web: { http: 3000, share_login: true, share_login_allow: "bob@example.com" }
`), Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	if s := f.Identity.Services[0]; !s.ShareLogin || s.ShareLoginAllow != "bob@example.com" {
		t.Fatalf("agent: service %+v", s)
	}
	f, err = Load(writeConfig(t, 0o600, `services:
  web: { http: 3000, mode: inspectable, share_login: true }
`), Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	// A share without a certificate of its own is the relay's to end, verified mode or not, so the relay can check its visitors.
	for _, cfgText := range []string{"agent: home\nmode: verified\nservices:\n  web: { http: 3000, share_login: true }\n", "services:\n  web: { http: 3000, share_login: true }\n"} {
		if _, err := Load(writeConfig(t, 0o600, cfgText), Common{Server: "relay.test:443"}); err != nil {
			t.Errorf("%q: %v, want a relay-terminated sign-in share", cfgText, err)
		}
	}
	cfgText := "services:\n  web: { http: 3000, share_login: true, e2ee_cert: c.pem, e2ee_key: k.pem }\n"
	if _, err := Load(writeConfig(t, 0o600, cfgText), Common{Server: "relay.test:443"}); err == nil || !strings.Contains(err.Error(), "share-login") {
		t.Errorf("%q: %v, want a share-login refusal: TLS ends on the agent", cfgText, err)
	}
}

// direct: given (false included) is the service's own; absent takes the
// machine's org_direct, and only in organisation mode: with org_direct on,
// a service that is not (no e2ee: true) loads off, without an error
// (direct-paths doc, transportcli TestResolveDirect holds
// the precedence).
func TestLoadServiceDirectDefault(t *testing.T) {
	machinetest.EnrolledGuard(t)
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{OrgDirect: "on"}); err != nil {
		t.Fatal(err)
	}
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  db: { tcp: 5433 }\n  cache: { tcp: 6379, e2ee: false, direct: false }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, s := range f.Services {
		set[s.Name] = s.DirectSet
	}
	if set["db"] || !set["cache"] {
		t.Fatalf("direct set %v; want db unset, cache set", set)
	}
	for _, s := range f.Identity.Services {
		if s.Direct != agent.DirectOff {
			t.Errorf("%s: direct %q; a service not in organisation mode takes no org_direct", s.Name, s.Direct)
		}
	}
}

// publish: names a group this machine's certificate holds, else nfltr up
// refuses to start (the agent would refuse every group dial: BIND:org.publish).
func TestCheckPublish(t *testing.T) {
	now := time.Now()
	dir := filepath.Join(t.TempDir(), "web-1")
	orgmachinetest.New(t, now).Enrol(t, dir, "web-1", now, "web", "db")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPublish("pg", "db", m); err != nil {
		t.Errorf("publish db: %v", err)
	}
	if err := checkPublish("pg", "ops", m); err == nil || err.Error() != "service pg publishes under group ops, but this machine's certificate has groups [db web]" {
		t.Errorf("publish ops: %v", err)
	}
}
