// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// gossipOrg is a fakeOrg that runs the session's head exchange: it holds
// a head and takes a peer's CRL of issuers; taking "revoke-all" revokes
// every client (as a newer CRL of issuers listing their issuer would).
type gossipOrg struct {
	*fakeOrg
	head string
	took [][]byte
}

func (g *gossipOrg) Gossip() orggossip.Gossip            { return orggossip.Gossip{Head: g.head, N: 1} }
func (g *gossipOrg) GossipLines(string, uint64) [][]byte { return nil }
func (g *gossipOrg) TakeGossip(_ [][]byte, iss, _ []byte) (bool, error) {
	g.took = append(g.took, iss)
	if string(iss) == "revoke-all" {
		g.allow = nil
		return true, nil
	}
	return false, nil
}

// clientGossip is a client's side: its head and CRL of issuers.
type clientGossip struct{ g orggossip.Gossip }

func (c clientGossip) Gossip() orggossip.Gossip                          { return c.g }
func (c clientGossip) GossipLines(string, uint64) [][]byte               { return nil }
func (c clientGossip) TakeGossip([][]byte, []byte, []byte) (bool, error) { return false, nil }

// gossipSession opens l's db with a client offering the head exchange
// (BindServiceTLSGossip; old: only the names of a client that takes no
// instance) and runs it with cg, then one echo.
func gossipSession(t *testing.T, l *linkSessions, pool *x509.CertPool, cert tls.Certificate, cg orggossip.Gossiper, old bool) error {
	t.Helper()
	return answered(t, func() error { return gossipSessionOnce(t, l, pool, cert, cg, old) }) // the agent's 10 s TLS bound may pass in a stall
}

func gossipSessionOnce(t *testing.T, l *linkSessions, pool *x509.CertPool, cert tls.Certificate, cg orggossip.Gossiper, old bool) error {
	t.Helper()
	s, c := sessionPair(t)
	h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "db", E2Ee: true, Answer: true})
	if err != nil {
		t.Fatal(err)
	}
	go l.accept("", h, s)
	if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
		return fmt.Errorf("answer %v, %v", a, err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cert}}
	BindServiceTLSGossip(cfg, MachineALPN("web", "db"))
	want := MachineALPN("web", "db") + InstanceALPNSuffix + orggossip.GossipALPNSuffix
	if old {
		cfg.NextProtos, want = withoutInstance(cfg.NextProtos), MachineALPN("web", "db")+orggossip.GossipALPNSuffix
	}
	tc := newOrgConn(c, cfg)
	t.Cleanup(func() { _ = tc.Close() })
	_ = stalltest.SetDeadline(tc, 10*time.Second)
	if err := tc.tc.Handshake(); err != nil {
		return err
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != want {
		return fmt.Errorf("negotiated %q, not the head exchange", p)
	}
	if _, err := orggossip.ExchangeHeads(tc.tc, cg, false, nil); err != nil { // on the TLS itself, before the session is framed
		return err
	}
	if _, err := io.WriteString(tc, "ping\n"); err != nil {
		return err
	}
	buf := make([]byte, 5)
	_, err = io.ReadFull(tc, buf)
	return err
}

// bothNames runs test with a client that takes its agent's instance and
// with one of an earlier release, which does not offer it.
func bothNames(t *testing.T, test func(t *testing.T, old bool)) {
	for name, old := range map[string]bool{"a client that takes the instance": false, "an old client": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, old)
		})
	}
}

// withoutInstance is the names an end of an earlier release has of names.
func withoutInstance(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return strings.Contains(n, InstanceALPNSuffix) })
}

// A serving machine whose Org exchanges heads (orggossip.Gossiper) runs the
// exchange with a client that offers it, takes what the client carries,
// and refuses the session before its first byte when that ends the
// client's admission (moat row 19: a CRL of issuers the relay withheld,
// carried by the client); a client that does not offer it is served as
// before (mutant no-gossip-recheck).
func TestOrgSessionHeadExchange(t *testing.T) {
	t.Parallel()
	bothNames(t, func(t *testing.T, old bool) {
		o := newTestOrg(t)
		g := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
		l := orgSessions(t, g, "db")
		cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
		if _, err := orgSessionTo(t, l, "db", o.pool, &cli); err != nil {
			t.Fatalf("a client of an older release (no head exchange): %v", err)
		}
		if err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1}}, old); err != nil {
			t.Fatalf("equal heads: %v", err)
		}
		if err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1, Issuers: []byte("newer")}}, old); err != nil {
			t.Fatalf("a CRL of issuers that refuses nothing: %v", err)
		}
		err := gossipSession(t, l, o.pool, cli, clientGossip{orggossip.Gossip{Head: "h1", N: 1, Issuers: []byte("revoke-all")}}, old)
		if !errors.Is(err, orggossip.ErrGossipRefused) {
			t.Fatalf("the session whose exchange revoked its client: %v", err)
		}
		if len(g.took) != 2 {
			t.Fatalf("the server took %d exchanges, want 2", len(g.took))
		}
	})
}

// An agent of this release refuses, at the handshake, a session whose only
// name carries a mark it does not know, and never reaches the service: how
// a later release asks for something an older agent must not pass over (a
// credential that narrows what its holder may do). The name is TLS's, so
// neither the relay nor a client can take the mark off unseen. A client
// that offers the older names after it is served as before, so the mark is
// also how it may be passed over.
func TestOrgSessionMarkedNameIsRefusedByAnOlderAgent(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	g := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
	l := orgSessions(t, g, "db")
	cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
	marked := MachineALPN("web", "db") + "+cred1" + InstanceALPNSuffix + orggossip.GossipALPNSuffix
	open := func(names []string) (string, error) {
		s, c := sessionPair(t)
		h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "db", E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go l.accept("", h, s)
		if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
			return "", fmt.Errorf("answer %v, %v", a, err)
		}
		tc := newOrgConn(c, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: o.pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cli}, NextProtos: names})
		t.Cleanup(func() { _ = tc.Close() })
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		err = tc.tc.Handshake()
		return tc.ConnectionState().NegotiatedProtocol, err
	}
	if p, err := open([]string{marked}); err == nil || !strings.Contains(err.Error(), "no application protocol") {
		t.Fatalf("a session under a mark the agent does not know: negotiated %q, %v", p, err)
	}
	if p, err := open(append([]string{marked}, sessionProtos(MachineALPN("web", "db"), true)...)); err != nil || p != MachineALPN("web", "db")+InstanceALPNSuffix+orggossip.GossipALPNSuffix {
		t.Fatalf("the older names after it: negotiated %q, %v", p, err)
	}
}

// vendorOrg is a gossipOrg of organisation "customer" that admits a client
// only once it took the client's organisation from the head exchange
// (orggossip.VendorTaker; before: orggossip.ErrVendorUnheld), and audits.
type vendorOrg struct {
	*gossipOrg
	took    bool
	takeErr error
	opened  []string
}

func (v *vendorOrg) Gossip() orggossip.Gossip {
	return orggossip.Gossip{Head: v.head, N: 1, Org: "customer"}
}
func (v *vendorOrg) TakeVendor(org string, _ orggossip.Gossip, p orggossip.VendorProof) error {
	if v.takeErr != nil {
		return v.takeErr
	}
	v.took = org == "vendor" && string(p.Root) == "vendor-root"
	return nil
}
func (v *vendorOrg) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	if !v.took {
		return time.Time{}, orggossip.ErrVendorUnheld
	}
	return v.gossipOrg.CheckClient(certs, services, now)
}
func (v *vendorOrg) Audit(certs []*x509.Certificate, service string, _ []string, _ time.Time) (func(orgaudit.End), error) {
	v.opened = append(v.opened, certs[0].Subject.CommonName+"/"+service)
	return func(orgaudit.End) {}, nil
}
func (v *vendorOrg) AuditRefused([]*x509.Certificate, string, error, time.Time) {}

// clientVendor is a vendor's engineer's side: its organisation's head and
// its proof.
type clientVendor struct{ clientGossip }

func (clientVendor) VendorProof() orggossip.VendorProof {
	return orggossip.VendorProof{Root: []byte("vendor-root")}
}

// A vendor's engineer whose organisation the serving machine does not
// hold yet (phase 2 step 2): the handshake passes, the head exchange
// brings its organisation, then the client is checked and its record
// written before the first byte; a proof the machine refuses refuses the
// session with no record; a client that does not offer the exchange is
// refused at the handshake.
func TestOrgVendorAdmittedAfterTheHeadExchange(t *testing.T) {
	t.Parallel()
	bothNames(t, func(t *testing.T, old bool) {
		o := newTestOrg(t)
		cli := o.machine(t, "cli", []string{"db"}, time.Hour, false)
		newServer := func() (*vendorOrg, *linkSessions) {
			g := &gossipOrg{fakeOrg: o.agentOrg(o.machine(t, "web", []string{"web"}, time.Hour, false)), head: "h1"}
			g.allow = []string{"db"}
			v := &vendorOrg{gossipOrg: g}
			return v, orgSessions(t, v, "db")
		}
		eng := clientVendor{clientGossip{orggossip.Gossip{Head: "v1", N: 1, Org: "vendor"}}}
		v, l := newServer()
		if err := gossipSession(t, l, o.pool, cli, eng, old); err != nil || !v.took || len(v.opened) != 1 {
			t.Fatalf("the vendor's engineer: %v, took %v, records %v", err, v.took, v.opened)
		}
		v, l = newServer()
		v.takeErr = errors.New("no grant names organisation vendor")
		if err := gossipSession(t, l, o.pool, cli, eng, old); !errors.Is(err, orggossip.ErrGossipRefused) || len(v.opened) != 0 {
			t.Fatalf("a proof refused: %v, records %v", err, v.opened)
		}
		v, l = newServer()
		if _, err := orgSessionTo(t, l, "db", o.pool, &cli); err == nil || v.took {
			t.Fatalf("a client without the head exchange: %v", err)
		}
	})
}

// The hand-off of a caller of another organisation (its chain has four
// certificates: its leaf and issuer, the grant and this organisation's
// issuer) says so (TLVForeign): its machine, person and groups are the
// names its own organisation chose, and may be a member's. A member's
// hand-off, with a grant (three certificates) or not, never says so.
func TestIdentityMarksAnotherOrganisationsCaller(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	leaf := personCert(t, o, "laptop", "ann@acme.com", []string{"ops"}).Leaf
	for _, c := range []struct {
		n       int
		own     Org
		foreign bool
	}{
		{1, nil, false}, {2, nil, false}, {3, nil, false}, {4, nil, true},
		{3, foreignOrg{foreign: true}, true}, {4, foreignOrg{foreign: false}, false}, // the organisation says
	} {
		n, own := c.n, c.own
		chain := slices.Repeat([]*x509.Certificate{o.root}, n)
		chain[0] = leaf
		got := tlvsOf(t, proxyV2Header(callerOf(own, chain, "ssh")))
		want := map[byte]string{TLVMachine: "laptop", TLVPerson: "ann@acme.com", TLVGroups: "ops", TLVService: "ssh"}
		if c.foreign {
			want[TLVForeign] = "1"
		}
		if !maps.Equal(got, want) {
			t.Errorf("%d certificates: TLVs %v, want %v", n, got, want)
		}
	}
}

// An app behind IdentityHTTP reads it in a header, and in the assertion.
func TestIdentityHeadersMarkAnotherOrganisationsCaller(t *testing.T) {
	t.Parallel()
	o := newIDRig(t, IdentityHTTP, func(string) string { return "127.0.0.1:9" }).org
	for _, foreign := range []bool{false, true} {
		h := http.Header{ForeignHeader: {"0"}}
		if err := setIdentity(h, caller{machine: "laptop", person: "ann@acme.com", service: "web", foreign: foreign}, assertion{o: o, iss: "web"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		body, err := base64.RawURLEncoding.DecodeString(strings.Split(h.Get(AssertionHeader), ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(body, &claims); err != nil {
			t.Fatal(err)
		}
		want, said := []string(nil), any(nil)
		if foreign {
			want, said = []string{"1"}, true
		}
		if !slices.Equal(h[ForeignHeader], want) || claims["foreign"] != said {
			t.Errorf("another organisation's %v: the app reads %q, and %v in the assertion", foreign, h[ForeignHeader], claims["foreign"])
		}
	}
}

type foreignOrg struct {
	Org
	foreign bool
}

func (f foreignOrg) Foreign([]*x509.Certificate) bool { return f.foreign }

// tlvsOf are the TLVs of the PROXY v2 header h.
func tlvsOf(t *testing.T, h []byte) map[byte]string {
	t.Helper()
	out := map[byte]string{}
	for rest := h[16:]; len(rest) > 0; {
		n := 3 + int(binary.BigEndian.Uint16(rest[1:3]))
		out[rest[0]] = string(rest[3:n])
		rest = rest[n:]
	}
	return out
}
