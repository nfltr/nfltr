// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/p2p"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"google.golang.org/grpc/metadata"
)

var testServices = []ServiceSpec{
	{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:3000"},
	{Name: "api", Kind: agentservices.HTTP, Target: "http://localhost:8080"},
	{Name: "db", Kind: agentservices.TCP, Target: "localhost:5432"},
}

// A services agent runs only on a relay that accepted its declaration: an
// older relay (no header) or one that accepted something else is a clear,
// non-retried error, never a fallback to whole-agent routing.
func TestRequireServicesAccepted(t *testing.T) {
	cfg := &Config{Services: testServices}
	decl := servicesDecl(testServices)
	if decl != "web=http,api=http,db=tcp" {
		t.Fatalf("declaration %q", decl)
	}
	out := metadata.Pairs((&tunnelRun{cfg: cfg}).metadata()...)
	if out.Get(agentservices.Header)[0] != decl {
		t.Fatalf("declaration metadata %v", out)
	}
	// The relay echoes each tcp service's resolved end-to-end encryption.
	if err := requireServicesAccepted(cfg, metadata.Pairs(agentservices.Header, "web=http,api=http,db=tcp+e2ee")); err != nil || !cfg.Services[2].E2EEOn {
		t.Fatalf("accepted: %v, e2ee %v", err, cfg.Services[2].E2EEOn)
	}
	if err := requireServicesAccepted(cfg, metadata.Pairs(agentservices.Header, "web=http,api=http,db=tcp+plain")); err != nil || cfg.Services[2].E2EEOn {
		t.Fatalf("accepted: %v, e2ee %v", err, cfg.Services[2].E2EEOn)
	}
	explicit := &Config{Services: []ServiceSpec{{Name: "db", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn}}}
	for name, tc := range map[string]struct {
		cfg *Config
		md  metadata.MD
	}{
		"older relay":            {cfg, metadata.MD{}},
		"other services":         {cfg, metadata.Pairs(agentservices.Header, "web=http")},
		"no e2ee mode (< v0.21)": {cfg, metadata.Pairs(agentservices.Header, decl)},
		"mode changed":           {explicit, metadata.Pairs(agentservices.Header, "db=tcp+plain")},
	} {
		err := requireServicesAccepted(tc.cfg, tc.md)
		if err == nil {
			t.Errorf("%s: %v (want a non-retried error)", name, err)
		}
	}
	if err := requireServicesAccepted(&Config{}, metadata.MD{}); err != nil {
		t.Fatalf("a single agent needs no acceptance: %v", err)
	}
}

// The agent serves each tcp service in the mode the relay accepted, not the
// file's unset one: a service the relay's default made end-to-end encrypted
// refuses plain sessions at the agent too.
func TestTableServicesUseAcceptedMode(t *testing.T) {
	cfg := &Config{Services: []ServiceSpec{
		{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:3000"},
		{Name: "ssh", Kind: agentservices.TCP, Target: "127.0.0.1:22", Org: enrolledMachine(t), Identity: agent.IdentityProxyV2},
		{Name: "db", Kind: agentservices.TCP, Target: "127.0.0.1:5432"},
	}}
	if err := requireServicesAccepted(cfg, metadata.Pairs(agentservices.Header, "web=http,ssh=tcp+e2ee,db=tcp+plain")); err != nil {
		t.Fatal(err)
	}
	got, err := tableServices(cfg.Services)
	if err != nil {
		t.Fatal(err)
	}
	want := []agentservices.E2EE{agentservices.E2EEDefault, agentservices.E2EEOn, agentservices.E2EEOff}
	for i, s := range got {
		if s.E2EE != want[i] {
			t.Errorf("%s: e2ee %q, want %q", s.Name, s.E2EE, want[i])
		}
	}
	if got[1].Org == nil || got[1].Identity != agent.IdentityProxyV2 {
		t.Errorf("ssh: organisation mode %v, identity %q", got[1].Org, got[1].Identity)
	}
	// The relay made a service not in organisation mode end-to-end
	// encrypted: the agent serves it to no one rather than to anyone
	// (organisation mode is the only E2EE tcp mode).
	cfg.Services[1].Org = nil
	if _, err := tableServices(cfg.Services); !errors.Is(err, errE2EENoGroups) {
		t.Errorf("an end-to-end encrypted service without organisation mode: %v, want errE2EENoGroups", err)
	}
}

// A service's own certificate is that http service's only: an http share
// without one gets no agent certificate (the relay ends the share's TLS),
// and the service with one ends its E2EE share sessions with it.
func TestServiceOwnCertificate(t *testing.T) {
	cert, key := selfSignedFiles(t)
	cfg := &Config{AgentID: "home", E2EE: true, Services: []ServiceSpec{
		{Name: "db", Kind: agentservices.HTTP, Target: "http://localhost:5432", E2EECert: cert, E2EEKey: key},
		{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:8080", Share: true},
	}}
	run, err := newTunnelRun(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer run.close()
	if run.e2ee != nil {
		t.Fatal("agent certificate forced")
	}
	want, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(want.Certificate[0])
	table, err := tableServices(cfg.Services)
	if err != nil {
		t.Fatal(err)
	}
	if table[0].Cert == nil || !strings.EqualFold(strings.ReplaceAll(table[0].Cert.Fingerprint(), ":", ""), hex.EncodeToString(sum[:])) || table[1].Cert != nil {
		t.Fatalf("table certificates: db %v, web %v", table[0].Cert, table[1].Cert)
	}
}

// enrolledMachine is a machine enrolled in a test organisation.
func enrolledMachine(t *testing.T) *orgmachine.Machine {
	t.Helper()
	now := time.Now()
	dir := filepath.Join(t.TempDir(), "web")
	orgmachinetest.New(t, now).Enrol(t, dir, "web", now, "web")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A table with a direct service also declares the reserved direct-path
// service (the relay routes only declared names), last, and its echo is
// accepted with it.
func TestServicesDeclDirect(t *testing.T) {
	svcs := []ServiceSpec{{Name: "blob", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Direct: agent.DirectOn, Org: enrolledMachine(t)}}
	if decl := servicesDecl(svcs); decl != "blob=tcp+e2ee,"+agent.DirectServiceName+"=tcp+e2ee" {
		t.Fatalf("declaration %q", decl)
	}
	cfg := &Config{Services: svcs}
	if err := requireServicesAccepted(cfg, metadata.Pairs(agentservices.Header, "blob=tcp+e2ee,"+agent.DirectServiceName+"=tcp+e2ee")); err != nil || !cfg.Services[0].E2EEOn {
		t.Fatalf("accepted: %v", err)
	}
}

// TestServicesDeclAddressDirect: a capability address's direct paths ride
// its own sessions (the SDK's table declares no reserved service for
// them), so an address-only agent declares only its addresses: what a
// relay takes with no account.
func TestServicesDeclAddressDirect(t *testing.T) {
	l, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	svcs := []ServiceSpec{{Name: "files", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Direct: agent.DirectOn, NF1: l}}
	decls, err := agentservices.Parse(servicesDecl(svcs))
	if err != nil || len(decls) != 1 || decls[0].NF1 != l.Address().RID {
		t.Fatalf("declaration %+v: %v, want the address only", decls, err)
	}
}

// TestDirectPathsContinueAcrossConnections: each connection builds its
// table; the next keeps the last one's direct paths (its UDP socket, so
// its sessions and NAT mapping).
func TestDirectPathsContinueAcrossConnections(t *testing.T) {
	cfg := &Config{Services: []ServiceSpec{{Name: "ssh", Kind: agentservices.TCP, Target: "127.0.0.1:22", Org: enrolledMachine(t),
		E2EEOn: true, Direct: agent.DirectOn}}}
	run := &tunnelRun{cfg: cfg}
	var first *agent.ServiceTable
	for i := range 2 {
		table, err := serviceTable(cfg)
		if err != nil {
			t.Fatal(err)
		}
		run.continueTable(table)
		if i == 0 {
			first = table
		} else if table.DirectTransport() != first.DirectTransport() || table.DirectTransport() == nil {
			t.Fatal("the second connection's table has its own direct paths")
		}
	}
}

// A service under a capability address declares its rendezvous id
// (;nf1=<rid>) with its registration proof beside the declaration
// (agentservices.RegHeader, which the relay checks for its host): nfltr
// sends its own declaration, not the SDK table's, and the relay indexes
// the address by it. Its table entry carries the
// listener, end to end and never in organisation mode.
func TestServicesDeclNF1(t *testing.T) {
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	rid := l.Address().RID
	svcs := []ServiceSpec{{Name: "clip", Kind: agentservices.TCP, Target: "127.0.0.1:1", E2EE: agentservices.E2EEOn, NF1: l}}
	if decl := servicesDecl(svcs); decl != "clip=tcp+e2ee;nf1="+hex.EncodeToString(rid[:]) {
		t.Fatalf("declaration %q", decl)
	}
	regs := servicesRegs(svcs)
	if len(regs) != 2 || regs[0] != agentservices.RegHeader {
		t.Fatalf("registration metadata %q", regs)
	}
	if proofs, err := agentservices.ParseReg(regs[1:]); err != nil || capaddr.CheckRegistration("relay.test", rid, proofs[rid]) != nil {
		t.Fatalf("the registration proof does not hold at relay.test: %v", err)
	}
	if regs := servicesRegs([]ServiceSpec{{Name: "db", Kind: agentservices.TCP}}); regs != nil {
		t.Fatalf("a service with no address sends %q", regs)
	}
	cfg := &Config{Services: svcs}
	if err := requireServicesAccepted(cfg, metadata.Pairs(agentservices.Header, servicesDecl(svcs))); err != nil {
		t.Fatal(err)
	}
	table, err := tableServices(cfg.Services)
	if err != nil {
		t.Fatal(err)
	}
	if table[0].NF1 != l || table[0].E2EE != agentservices.E2EEOn || table[0].Org != nil {
		t.Fatalf("table entry %+v", table[0])
	}
	if _, err := agent.NewServiceTable(table); err != nil {
		t.Fatalf("the SDK refuses the entry: %v", err)
	}
	// Resolved plain by the relay: never served plain.
	cfg.Services[0].E2EEOn = false
	if _, err := tableServices(cfg.Services); err == nil {
		t.Fatal("a capability address served plain")
	}
}

// An address's browser direct path (browser_direct: true) reaches the
// SDK's table entry, which the SDK takes (an nf1 tcp service).
func TestTableServicesBrowserDirect(t *testing.T) {
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	bd := &p2p.BrowserDirect{STUN: "stun.test:3478"}
	svcs := []ServiceSpec{{Name: "clip", Kind: agentservices.TCP, Target: "127.0.0.1:1", E2EE: agentservices.E2EEOn, E2EEOn: true, NF1: l, BrowserDirect: bd}}
	table, err := tableServices(svcs)
	if err != nil {
		t.Fatal(err)
	}
	if table[0].BrowserDirect != bd {
		t.Fatalf("table entry %+v: no browser direct path", table[0])
	}
	if _, err := agent.NewServiceTable(table); err != nil {
		t.Fatalf("the SDK refuses the entry: %v", err)
	}
}

// TestRelayPolicyRefusalIsTerminal (pubcheck 2026-11-18): an account
// machine's tcp service that the relay runs end to end, not in
// organisation mode, ends the run with a config error naming nfltr org
// join and --address, never a redial; and every connection, a redial
// included, asks for the requested agent ID, not the one the relay
// resolved it to (a redial with that one was refused "agent name not
// allowed for this credential", shown as a revoked certificate).
func TestRelayPolicyRefusalIsTerminal(t *testing.T) {
	cfg := &Config{AgentID: "pubcheck-b", Server: "relay.test:443", Services: []ServiceSpec{{Name: "ssh", Kind: agentservices.TCP, Target: "127.0.0.1:22"}}}
	e2ee, err := agent.NewE2EESetup(cfg.AgentID, "", "", slog.New(slog.DiscardHandler)) // nfltr serve's
	if err != nil {
		t.Fatal(err)
	}
	run := &tunnelRun{cfg: cfg, requested: cfg.AgentID, e2ee: e2ee, healthy: new(atomic.Bool)}
	_, err = run.connected(agent.Connection{AgentID: "m-x-pubcheck-b", Header: metadata.Pairs(agentservices.Header, "ssh=tcp+e2ee")})
	if class, ok := cliutil.FatalClassOf(err); !ok || class != cliutil.FatalConfig || !strings.Contains(err.Error(), "nfltr join") || !strings.Contains(err.Error(), "--address") {
		t.Fatalf("connected: %v, want a fatal config error naming nfltr org join and --address", err)
	}
	if got := run.sdkConfig().AgentID; got != "pubcheck-b" {
		t.Fatalf("the next connection asks for %q, want the requested pubcheck-b", got)
	}
}
