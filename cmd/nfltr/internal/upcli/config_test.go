// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"

	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

func writeConfig(t *testing.T, mode os.FileMode, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nfltr.yaml")
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // umask
		t.Fatal(err)
	}
	return path
}

func TestLoadDesignNoteExample(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	t.Setenv("API_PASS", "pw-from-env")
	path := writeConfig(t, 0o644, `
services:
  web:  { http: 3000 }
  api:  { http: 8080, share_auth: "alice:${API_PASS}" }
  hook: { http: 9000, share_preset: webhook, allow_path: [/github] }
`)
	f, err := Load(path, Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	svcs := f.Services
	var names []string
	for _, s := range svcs {
		kind := "tcp"
		if s.HTTP != nil {
			kind = "http"
		}
		names = append(names, s.Name+"/"+kind)
	}
	if want := []string{"web/http", "api/http", "hook/http"}; !slices.Equal(names, want) {
		t.Fatalf("services %v, want %v (config order)", names, want)
	}
	web, api, hook := svcs[0].HTTP, svcs[1].HTTP, svcs[2].HTTP
	if web.AgentID != "web" || web.Routes != "http://localhost:3000" || web.Server != "relay.test:443" || web.HealthAddr != "127.0.0.1:0" || !web.Share || !web.E2EE {
		t.Errorf("web: %+v", web)
	}
	if api.ShareAuth != "alice:pw-from-env" {
		t.Errorf("api share auth not expanded from the environment")
	}
	if hook.SharePreset != "webhook" || !slices.Equal(hook.AllowPaths, []string{"/github"}) || hook.E2EE {
		t.Errorf("hook: preset %q allow %v e2ee %v", hook.SharePreset, hook.AllowPaths, hook.E2EE)
	}
}

// keepalive: at the top applies to every service that sets none; a
// service's own keepalive: wins.
func TestLoadKeepalive(t *testing.T) {
	machinetest.EnrolledGuard(t)
	f, err := Load(writeConfig(t, 0o600, "keepalive: mobile\nservices:\n  web: { http: 3000 }\n  db: { http: 5432, keepalive: fast }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Services[0].HTTP.Liveness; got != agentwire.LivenessMobile {
		t.Errorf("web: %+v, want mobile", got)
	}
	if got := f.Services[1].HTTP.Liveness; got != agentwire.LivenessFast {
		t.Errorf("db: %+v, want fast", got)
	}
}

// A tcp service without agent: is its own a port-addressed tcp service (nfltr up) with plain sessions:
// nfltr up surfaces no pin for it (end-to-end encryption of a tcp service
// needs agent:), and a port-addressed tcp service with e2ee refuses a session without one.
// A tcp service without agent: is refused: it had no name another machine
// could dial (the port-addressed agent, reached only as "<agent> <port>");
// under agent: it is <machine>/<service>.
func TestLoadAgentlessTCPRefused(t *testing.T) {
	machinetest.EnrolledGuard(t)
	if _, err := Load(writeConfig(t, 0o600, "services:\n  db: { tcp: 5432 }\n"), Common{}); err == nil || !strings.Contains(err.Error(), "a tcp service is a service under agent:") {
		t.Fatalf("got %v, want the refusal naming agent:", err)
	}
}

// transport: at the top applies to every service.
func TestLoadTransport(t *testing.T) {
	machinetest.EnrolledGuard(t)
	f, err := Load(writeConfig(t, 0o600, "transport: quic\nservices:\n  web: { http: 3000 }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Services[0].HTTP.Transport; got != "quic" {
		t.Errorf("web: %q, want quic", got)
	}
}

func TestLoadRejectsBadConfigs(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("SET_VAR", "x")
	for name, c := range map[string]struct {
		body             string
		service, key, in string
	}{
		"unknown key":         {"services:\n  web: { http: 3000, share_tll: 1h }\n", "web", "share_tll", "unknown key"},
		"dashed key":          {"services:\n  web: { http: 3000, share-ttl: 1h }\n", "web", "share-ttl", "unknown key"},
		"duplicate service":   {"services:\n  web: { http: 3000 }\n  web: { http: 3001 }\n", "web", "", "defined twice"},
		"duplicate key":       {"services:\n  web: { http: 3000, mode: inspectable, mode: verified }\n", "web", "mode", "set twice"},
		"invalid name":        {"services:\n  Web_1: { http: 3000 }\n", "Web_1", "", "invalid service name"},
		"both types":          {"services:\n  web: { http: 3000, tcp: 22 }\n", "web", "tcp", "one of http, tcp, udp or exec"},
		"no type":             {"services:\n  web: { share: false }\n", "web", "", "http:, tcp:, udp: or exec:"},
		"process key":         {"services:\n  web: { http: 3000, server: evil:443 }\n", "web", "server", "whole process"},
		"agent key":           {"services:\n  web: { http: 3000, agent: other }\n", "web", "agent", "agent name"},
		"list for one value":  {"services:\n  web: { http: 3000, mode: [inspectable, verified] }\n", "web", "mode", "not a list"},
		"bad int":             {"services:\n  web: { http: 3000, timeout: soon }\n", "web", "timeout", "invalid"},
		"bad tcp port":        {"agent: a\nservices:\n  db: { tcp: postgres }\n", "db", "", "invalid port"},
		"tcp-only key":        {"services:\n  web: { http: 3000, forward: x:1 }\n", "web", "forward", "unknown key"},
		"route needs inspect": {"services:\n  web: { http: 3000, mode: verified, route: [/api=3001] }\n", "web", "", "--route"},
		"passthrough auth":    {"services:\n  web: { http: 8443, mode: passthrough, basic_auth: \"${SET_VAR}:${SET_VAR}\" }\n", "web", "", "passthrough"},
		"bad mode":            {"services:\n  web: { http: 3000, mode: open }\n", "web", "", "invalid --mode"},
		"unset env":           {"services:\n  web: { http: 3000, share_bearer: \"${NFLTR_UP_TEST_UNSET}\" }\n", "web", "share_bearer", "NFLTR_UP_TEST_UNSET is not set"},
		"bad http cert":       {"services:\n  web: { http: 3000, e2ee_cert: /nonexistent/c.pem, e2ee_key: /nonexistent/k.pem }\n", "web", "", "--e2ee-cert"},
		"tcp own cert":        {"agent: a\nservices:\n  db: { tcp: 5432, e2ee_cert: /nonexistent/c.pem, e2ee_key: /nonexistent/k.pem }\n", "db", "e2ee_cert", "not supported for a service under agent"},
		"top-level key":       {"service:\n  web: { http: 3000 }\n", "", "", "unknown top-level key"},
		"no services":         {"services: {}\n", "", "", "services:"},
		"nothing":             {"agent: home\n", "", "", "services:"},
		"connect no target":   {"connect:\n  db: { listen: \":5432\" }\n", "db", "target", "required"},
		"connect no listen":   {"connect:\n  db: { target: home/db }\n", "db", "listen", "required"},
		"connect bad listen":  {"connect:\n  db: { target: home/db, listen: \"5432\" }\n", "db", "", "--listen"},
		"connect bad target":  {"connect:\n  db: { target: \"home/DB\", listen: \":1\" }\n", "db", "", "invalid service"},
		"connect process key": {"connect:\n  db: { target: home/db, listen: \":1\", server: evil:443 }\n", "db", "server", "whole process"},
		"connect pin key":     {"connect:\n  db: { target: home/db, listen: \":1\", cert_sha256: ab }\n", "db", "cert_sha256", "whole process"},
		"connect client cert": {"connect:\n  db: { target: home/db, listen: \":1\", tls_cert: c.pem }\n", "db", "tls_cert", "tcp-connect only"},
		"connect unknown key": {"connect:\n  db: { target: home/db, listen: \":1\", port: 1 }\n", "db", "port", "unknown key"},
		"connect agent only":  {"agent: home\nconnect:\n  db: { target: home/db, listen: \":1\" }\n", "", "", "agent:"},
		"connect bad inspect": {"connect:\n  db: { target: home/db, listen: \":1\", inspect: maybe }\n", "db", "inspect", "true or false"},
		"bad inspect":         {"inspect: maybe\nconnect:\n  db: { target: home/db, listen: \":1\" }\n", "", "inspect", "true or false"},
		"status not local":    {"status: 0.0.0.0:7801\nconnect:\n  db: { target: home/db, listen: \":1\" }\n", "", "status", "loopback"},
		"approvals not local": {"approvals: 0.0.0.0:7802\nconnect:\n  db: { target: home/db, listen: \":1\" }\n", "", "approvals", "loopback"},
		"not yaml":            {"services: [\n", "", "", "yaml"},
		"bad keepalive":       {"services:\n  web: { http: 3000, keepalive: turbo }\n", "web", "", "--keepalive"},
		"bad top keepalive":   {"keepalive: turbo\nservices:\n  web: { http: 3000 }\n", "", "keepalive", "not a preset"},
		"bad top transport":   {"transport: udp\nservices:\n  web: { http: 3000 }\n", "", "transport", "want tcp, quic or auto"},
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

// A literal secret is refused in a file group or others can read, without
// echoing it; a reference, or an owner-only file, is accepted.
func TestLoadLiteralSecretNeedsOwnerOnlyFile(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("TOKEN", "from-env")
	for name, c := range map[string]struct {
		mode os.FileMode
		line string
		ok   bool
	}{
		"share_auth 0644":     {0o644, `share_auth: "alice:s3cr3t-value"`, false},
		"share_auth 0640":     {0o640, `share_auth: "alice:s3cr3t-value"`, false},
		"share_bearer 0644":   {0o644, `share_bearer: s3cr3t-value`, false},
		"share_header 0644":   {0o644, `share_header: ["X-Api-Key=s3cr3t-value"]`, false},
		"basic_auth 0644":     {0o644, `basic_auth: "bob:s3cr3t-value"`, false},
		"share_auth 0600":     {0o600, `share_auth: "alice:s3cr3t-value"`, true},
		"reference 0644":      {0o644, `share_auth: "alice:${TOKEN}"`, true},
		"whole reference":     {0o644, `share_bearer: "${TOKEN}"`, true},
		"header reference":    {0o644, `share_header: ["X-Api-Key=${TOKEN}"]`, true},
		"not a secret 0644":   {0o644, `share_ttl: 30m`, true},
		"partial ref literal": {0o644, `share_bearer: "pre-${TOKEN}"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, c.mode, "services:\n  web:\n    http: 3000\n    "+c.line+"\n")
			_, err := Load(path, Common{})
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "chmod 600") {
				t.Fatalf("got %v, want a refusal naming chmod 600", err)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("the error echoes the secret: %v", err)
			}
		})
	}
}

// TestLoadConnect: connect: mappings are tcp-connect flags plus a target,
// alone or beside services:.
func TestLoadConnect(t *testing.T) {
	machinetest.Enrolled(t, "relay.example")
	f, err := Load(writeConfig(t, 0o600, `services:
  api: { http: 8080 }
connect:
  db:  { target: home/db, listen: "127.0.0.1:5432" }
  ssh: { target: box1/ssh, listen: "unix:/tmp/x/ssh.sock", verbose: true }
status: "127.0.0.1:7801"
`), Common{Server: "relay.example:8444", HTTPAddr: "https://relay.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Services) != 1 || len(f.Connect) != 2 || f.Status != "127.0.0.1:7801" {
		t.Fatalf("loaded %+v", f)
	}
	db, ssh := f.Connect[0], f.Connect[1]
	if db.Target.String() != "home/db" || db.Listen != "127.0.0.1:5432" || ssh.Target.String() != "box1/ssh" || ssh.Listen != "unix:/tmp/x/ssh.sock" {
		t.Fatalf("mappings %+v %+v", db, ssh)
	}
	if _, err := Load(writeConfig(t, 0o600, "connect:\n  a: { target: nf1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, listen: \":1\" }\n"), Common{}); err == nil {
		t.Fatal("an invalid nf1 address was accepted as a connect: target")
	}
	if _, err := Load(writeConfig(t, 0o600, "connect:\n  db: { target: home/db, listen: \":5432\" }\n"), Common{HTTPAddr: "https://relay.example:8443"}); err != nil {
		t.Fatalf("connect: alone: %v", err)
	}
	if db.NoInspect || ssh.NoInspect {
		t.Fatal("inspection is on unless inspect: false")
	}
	// inspect: false for the file; a mapping's own inspect: wins.
	f, err = Load(writeConfig(t, 0o600, "inspect: false\nconnect:\n  a: { target: home/db, listen: \":1\" }\n  b: { target: home/db, listen: \":2\", inspect: true }\n"), Common{HTTPAddr: "https://relay.example:8443"})
	if err != nil || !f.Connect[0].NoInspect || f.Connect[1].NoInspect {
		t.Fatalf("inspect: %v %+v", err, f)
	}
}

func TestLoadRefusesAgentIDEnv(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("AGENT_ID", "same-for-all")
	if _, err := Load(writeConfig(t, 0o600, "services:\n  web: { http: 3000 }\n"), Common{}); err == nil || !strings.Contains(err.Error(), "AGENT_ID") {
		t.Fatalf("got %v, want AGENT_ID refused", err)
	}
}

func TestExpandEnv(t *testing.T) {
	t.Setenv("A", "1")
	t.Setenv("B_2", "two")
	for in, want := range map[string]string{
		"${A}":           "1",
		"x${A}y${B_2}z":  "x1ytwoz",
		"$A and ${ A }":  "$A and ${ A }", // only ${NAME} is a reference
		"no refs at all": "no refs at all",
	} {
		if got, err := expandEnv(in); err != nil || got != want {
			t.Errorf("expandEnv(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	t.Setenv("EMPTY", "")
	if _, err := expandEnv("${EMPTY}"); err == nil {
		t.Error("an empty variable must be an error")
	}
}

// connect: takes nf1 targets (no account: the address's relay) and udp:
// listens (a datagram mapping, its keys checked); a literal address needs
// an owner-only file, and a non-loopback udp: listen needs allow_sources.
func TestLoadConnectNF1AndUDP(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr", "nfltr.json"))
	l, _, err := LoadOrMintAddress("relay.test", "home", "dns")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Address().String()
	t.Setenv("DNS_ADDR", addr)
	f, err := Load(writeConfig(t, 0o600, "connect:\n  dns: { target: "+addr+", listen: \"udp:127.0.0.1:5353\", udp_idle: 30s, udp_max_flows: 8 }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	m := f.Connect[0]
	if m.UDP == nil || m.UDP.Allow != nil || m.UDP.Ratio != 0 || m.UDP.Flows.MaxFlows != 8 || m.Config.Relay != "relay.test" {
		t.Fatalf("mapping %+v udp %+v", m, m.UDP)
	}
	if _, err := Load(writeConfig(t, 0o644, "connect:\n  dns: { target: "+addr+", listen: \":53\" }\n"), Common{}); err == nil || !strings.Contains(err.Error(), "ENV_VAR") {
		t.Fatalf("a literal address in a group-readable file: %v", err)
	}
	if _, err := Load(writeConfig(t, 0o644, "connect:\n  dns: { target: \"${DNS_ADDR}\", listen: \":53\" }\n"), Common{}); err != nil {
		t.Fatalf("an address by reference: %v", err)
	}
	f, err = Load(writeConfig(t, 0o600, "connect:\n  dns: { target: "+addr+", listen: \"udp:0.0.0.0:53\", allow_sources: \"10.0.0.0/8, 192.168.1.7\" }\n"), Common{})
	if err != nil || f.Connect[0].UDP.Ratio == 0 || len(f.Connect[0].UDP.Allow) != 2 {
		t.Fatalf("non-loopback with allow_sources: %v", err)
	}
	for _, bad := range []string{
		`{ target: ` + addr + `, listen: "udp:0.0.0.0:53" }`,                // a reflector
		`{ target: ` + addr + `, listen: ":53", udp_idle: 1s }`,             // a udp key on a stream listen
		`{ target: ` + addr + `, listen: "udp::53", max_datagram: 70000 }`,  // past 65535
		`{ target: ` + addr + `, listen: "udp::53", allow_sources: "x/y" }`, // not a CIDR
	} {
		if _, err := Load(writeConfig(t, 0o600, "connect:\n  dns: "+bad+"\n"), Common{}); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A udp service is a service under agent: of kind udp (its port or
// forward: a UDP target); not agentless, not with direct:.
func TestLoadUDPService(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	f, err := Load(writeConfig(t, 0o600, "agent: home\nservices:\n  dns: { udp: 53 }\n  syslog: { udp: 0, forward: \"10.0.0.9:514\" }\n  perf: { udp: perf }\n"), Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	sp := f.Identity.Services
	if len(sp) != 3 || sp[0].Kind != "udp" || sp[0].Target != "localhost:53" || sp[1].Kind != "udp" || sp[1].Target != "10.0.0.9:514" || sp[2].Kind != "udp" {
		t.Fatalf("services %+v", sp)
	}
	if s := f.Services[2]; !s.Perf || !s.UDP {
		t.Fatalf("udp: perf is not a udp perf sink: %+v", s)
	}
	for _, bad := range []string{"services:\n  dns: { udp: 53 }\n", "agent: home\nservices:\n  perf: { udp: perf, direct: true }\n", "agent: home\nservices:\n  dns: { udp: 53, tcp: 53 }\n", "agent: home\nservices:\n  dns: { udp: 53, publish: dns }\n"} {
		if _, err := Load(writeConfig(t, 0o600, bad), Common{Server: "relay.test:443"}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
