// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// identity: tells an organisation-mode tcp service's target who called:
// anything else
// is refused at load, naming the key.
func TestLoadIdentityFailsClosed(t *testing.T) {
	machinetest.EnrolledGuard(t)
	for name, c := range map[string]struct{ body, service, key, in string }{
		"without agent": {"services:\n  db: { tcp: 5432, identity: http }\n", "db", "tcp", "a service under agent:"},
		"not a mode":    {"agent: home\nservices:\n  db: { tcp: 5432, identity: headers }\n", "db", "identity", "want http"},
		"a list":        {"agent: home\nservices:\n  db: { tcp: 5432, identity: [http] }\n", "db", "identity", "want http"},
		"udp":           {"agent: home\nservices:\n  dns: { udp: 53, identity: proxy-v2 }\n", "dns", "identity", "a tcp service"},
		"plain":         {"agent: home\nservices:\n  db: { tcp: 5432, e2ee: false, identity: http }\n", "db", "identity", "needs organisation mode"},
		"http service":  {"agent: home\nservices:\n  web: { http: 3000, identity: http }\n", "web", "identity", "not supported for a service under agent"},
		"jwks no http":  {"agent: home\nidentity_jwks: 127.0.0.1:9180\nservices:\n  db: { tcp: 5432, e2ee: false }\n", "", "identity_jwks", "no service here has identity: http"},
		"jwks not addr": {"agent: home\nidentity_jwks: jwks\nservices:\n  db: { tcp: 5432, e2ee: false }\n", "", "identity_jwks", "want host:port"},
		"jwks no agent": {"identity_jwks: 127.0.0.1:9180\nservices:\n  web: { http: 3000 }\n", "", "identity_jwks", "no service here has identity: http"},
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

// On a machine of the organisation each service gets its identity mode,
// and identity_jwks serves the machine key's set at agent.JWKSPath.
func TestLoadIdentityServesJWKS(t *testing.T) {
	machinetest.EnrolledGuard(t)
	now := time.Now()
	dir := orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath()))
	orgmachinetest.New(t, now).Enrol(t, dir, "home", now, "db")
	// transportcli.OrgMachine reads once per process: an earlier test of
	// this package (an e2ee service on a machine not enrolled) may have
	// read none, so this one reads the machine it enrolled.
	saved := transportcli.OrgMachine
	transportcli.OrgMachine = func() (*orgmachine.Machine, error) { return orgmachine.Open(dir) }
	t.Cleanup(func() { transportcli.OrgMachine = saved })
	f, err := Load(writeConfig(t, 0o600, "agent: home\nidentity_jwks: 127.0.0.1:0\nservices:\n"+
		"  crm: { tcp: 8080, e2ee: true, identity: http }\n"+
		"  pg: { tcp: 5432, e2ee: true, identity: proxy-v2 }\n"+
		"  cache: { tcp: 6379, e2ee: true }\n"), Common{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]agent.Identity{"crm": agent.IdentityHTTP, "pg": agent.IdentityProxyV2, "cache": agent.IdentityOff}
	for _, s := range f.Identity.Services {
		if s.Identity != want[s.Name] {
			t.Errorf("%s: identity %q, want %q", s.Name, s.Identity, want[s.Name])
		}
	}
	addr, err := serveJWKS(t.Context(), f.IdentityJWKS, jwksOrg(f))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addr.String() + agent.JWKSPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	var set struct {
		Keys []struct{ Kty, Crv, Kid, X string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil || resp.StatusCode != http.StatusOK || len(set.Keys) != 1 || set.Keys[0].Crv != "Ed25519" || set.Keys[0].Kid == "" {
		t.Fatalf("JWKS: %d %+v %v", resp.StatusCode, set, err)
	} // Beyond loopback the set is served over HTTPS only, under the
	// machine's organisation certificate, checked against the root (mutant
	// jwks-plain-beyond-loopback).
	wide, err := serveJWKS(t.Context(), "0.0.0.0:0", jwksOrg(f))
	if err != nil {
		t.Fatal(err)
	}
	at := net.JoinHostPort("127.0.0.1", strconv.Itoa(wide.(*net.TCPAddr).Port))
	if r, err := http.Get("http://" + at + agent.JWKSPath); err == nil {
		_ = r.Body.Close()
		if r.StatusCode == http.StatusOK {
			t.Fatal("the key set served over plain HTTP beyond loopback")
		}
	}
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := m.Root()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: orgid.MachineDNS("home", m.OrgID())}}}
	r, err := c.Get("https://" + at + agent.JWKSPath)
	if err != nil {
		t.Fatalf("the key set over HTTPS under the organisation's root: %v", err)
	}
	defer r.Body.Close() //nolint:errcheck
	if r.StatusCode != http.StatusOK {
		t.Fatalf("JWKS over HTTPS: %d", r.StatusCode)
	}
}
