// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// An organisation-mode service of the SDK's own identity is audited
// (client/agent auditOpen).
var _ agent.OrgAuditor = (*orgid.Identity)(nil)

// orgServer serves an echo as an agent's organisation session (serveOrg:
// its TLS, allow group db, negotiating protos, the session framed inside)
// on a pipe; the client end is returned with
// a done channel closed at the test's end.
func orgServer(t *testing.T, srv *orgid.Identity, protos ...string) (net.Conn, chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	ended := make(chan struct{})
	t.Cleanup(func() { _ = a.Close(); _ = b.Close(); close(done); <-ended })
	go func() {
		defer close(ended)
		if s, err := serveOrg(a, serverTLS(srv, protos...)); err == nil {
			_, _ = io.Copy(s, s)
		}
	}()
	return b, done
}

// webPG is agent web's pg, a machine dial.
var webPG = Target{Kind: AgentTarget, Agent: "web", Service: "pg"}

// orgClient is a Conn of org's client to t on raw, as a dial makes one:
// its TLS, then, the handshake done, the session framed inside it (one
// that never moves). A handshake that failed is echo's error.
func orgClient(raw net.Conn, t Target, org *orgid.Identity, done <-chan struct{}) *Conn {
	c := &Conn{target: t}
	c.useOrgTLS(raw, t, org, done)
	return framed(c, raw)
}

// refusedHandshakes: the handshake's error of each Conn framed refused.
var refusedHandshakes sync.Map

func framed(c *Conn, raw net.Conn) *Conn {
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.handshake(ctx); err != nil {
		refusedHandshakes.Store(c, err)
		return c
	}
	c.frameOrg(raw, nil)
	return c
}

func echo(c *Conn) error {
	if err, ok := refusedHandshakes.Load(c); ok {
		return err.(error)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err
}

// The client of organisation mode reaches only the machine it names, and
// its session ends when a newer CRL revokes that machine (relay
// spec/proverif/e2ee_tcp.pv query 1; Enrol.tla RevocationBound, mutant
// client-no-cut-on-update).
func TestOrgClientNamesMachineAndCutsOnRevoke(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	web, eve, cli := o.machine(t, "web", "web"), o.machine(t, "eve", "web"), o.machine(t, "cli", "db")
	raw, done := orgServer(t, eve, agent.MachineALPN("web", "pg"))
	if err := echo(orgClient(raw, webPG, cli, done)); err == nil {
		t.Error("the client took eve for web")
	}
	raw, done = orgServer(t, web, agent.MachineALPN("web", "pg"))
	c := orgClient(raw, webPG, cli, done)
	if err := echo(c); err != nil {
		t.Fatalf("cli to web: %v", err)
	}
	// Another relay machine's agent (<machine>.<agent>): the machine part
	// is checked.
	raw, done = orgServer(t, eve, agent.MachineALPN("access", "pg"))
	if err := echo(orgClient(raw, Target{Kind: MachineTarget, Machine: "web", Agent: "access", Service: "pg"}, cli, done)); err == nil {
		t.Error("the client took eve for web.access")
	}
	raw, done = orgServer(t, web, agent.MachineALPN("access", "pg"))
	if err := echo(orgClient(raw, Target{Kind: MachineTarget, Machine: "web", Agent: "access", Service: "pg"}, cli, done)); err != nil {
		t.Errorf("cli to web.access: %v", err)
	}
	o.revoke("web")
	_ = stalltest.SetReadDeadline(c, 10*time.Second)
	_, err := c.Read(make([]byte, 1))
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the session to a revoked web went on: %v", err)
	}
}

// orgPair is a client Conn of machine cli to machine web's pg over TCP and
// web's end of the session (allow group db), which serve gets once it is
// up, with the raw server connection.
func orgPair(t *testing.T, serve func(e agentEnd, raw net.Conn)) *Conn {
	t.Helper()
	o := newTestOrg(t)
	web, cli := o.machine(t, "web", "web"), o.machine(t, "cli", "db")
	c, s := tcpPair(t)
	done := make(chan struct{})
	ended := make(chan struct{})
	t.Cleanup(func() { close(done); _ = s.Close(); <-ended })
	go func() {
		defer close(ended)
		if e, err := serveOrg(s, serverTLS(web, agent.MachineALPN("web", "pg"))); err == nil {
			serve(e, s)
		}
	}()
	return orgClient(c, webPG, cli, done)
}

// A session the relay cuts (its one stream ends with no end of the
// session inside) reads as a reset, never as the agent's clean end; the
// agent's own end, sealed in the session, is a clean end (relay
// spec/proverif/e2ee_tcp.pv query 11, mutant clear-end;
// spec/ConfirmedEnd.tla).
func TestOrgSessionCutIsReset(t *testing.T) {
	t.Parallel()
	for _, cut := range []bool{false, true} {
		c := orgPair(t, func(e agentEnd, raw net.Conn) {
			_, _ = e.Write([]byte("hello"))
			if cut {
				e.WaitAcked(5, 10*time.Second) // hello is with the client
				_ = raw.Close()                // the relay's cut
				return
			}
			_ = e.CloseWrite()
			_, _ = io.Copy(io.Discard, e)
			_ = e.Close()
		})
		got, err := io.ReadAll(c)
		if string(got) != "hello" || (err != nil) != cut || (cut && CodeOf(err) != CodeReset) {
			t.Errorf("cut %v: read %q, %v; want hello and a reset %v", cut, got, err, cut)
		}
		_ = c.Close()
	}
}

// Reset resets the session: the agent reads a reset, never the client's
// clean end; Close is the agent's clean end (relay
// spec/proverif/e2ee_tcp.pv query 14, mutant client-abort-as-close).
func TestOrgSessionLocalResetIsResetAtAgent(t *testing.T) {
	t.Parallel()
	for _, reset := range []bool{false, true} {
		ended := make(chan error, 1)
		c := orgPair(t, func(e agentEnd, raw net.Conn) {
			_ = stalltest.SetReadDeadline(raw, 5*time.Second)
			_, err := io.ReadAll(e)
			ended <- err
			if err == nil {
				_ = e.Close()
			}
		})
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if reset {
			_ = c.Reset()
		} else {
			_ = c.Close()
		}
		if err := <-ended; errors.Is(err, os.ErrDeadlineExceeded) || (err != nil) != reset {
			t.Errorf("reset %v: the agent's read ended with %v, want a reset %v", reset, err, reset)
		}
	}
}

// tcpPair is both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c, s
}

func TestOrgServerName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		t    Target
		want string
	}{
		{webPG, "web"},
		{Target{Kind: MachineTarget, Machine: "ops-vm", Agent: "access", Service: "pg"}, "ops-vm"},
		{Target{Kind: AgentTarget, Agent: "m-abc-access", Service: "pg"}, "m-abc-access"},
	} {
		if got := orgServerName(tc.t); got != tc.want {
			t.Errorf("orgServerName(%v) = %q, want %q", tc.t, got, tc.want)
		}
	}
}

type resetConn struct {
	net.Conn
	reset, closed bool
}

func (c *resetConn) Reset() error { c.reset = true; return nil }
func (c *resetConn) Close() error { c.closed = true; return nil }

// TestCutRawResetsADirectSession: an admission's end resets a session
// whose conn has a Reset (a direct-path session: its Close is a clean end
// that waits for a revoked peer), and closes any other.
func TestCutRawResetsADirectSession(t *testing.T) {
	t.Parallel()
	c := &resetConn{}
	cutRaw(c)
	if !c.reset || c.closed {
		t.Fatalf("reset %v, closed %v: want the reset only", c.reset, c.closed)
	}
	a, b := net.Pipe()
	defer b.Close() //nolint:errcheck
	cutRaw(a)
	if _, err := a.Write([]byte{1}); err == nil {
		t.Fatal("a conn without Reset is not closed")
	}
}

// A group dial opens again on a refusal of the end-to-end check (7),
// excluding each refused certificate's machine; any other answer (10 among
// them) ends it at once; ctx's end answers the instances tried.
func TestRetryGroup(t *testing.T) {
	t.Parallel()
	group := Target{Kind: GroupTarget, Service: "pg", Group: "db"}
	refused := func(peer string) error {
		return &Error{Code: CodeE2EEPinMismatch, Message: "end-to-end TLS with the agent failed", peer: peer}
	}
	t.Run("excludes refused machines", func(t *testing.T) {
		var seen [][]string
		answers := []error{refused("mal"), refused("eve"), nil}
		err := retryGroup(t.Context(), group, func(ex []string) error {
			seen = append(seen, slices.Clone(ex))
			return answers[len(seen)-1]
		})
		if err != nil || len(seen) != 3 || len(seen[0]) != 0 || !slices.Equal(seen[1], []string{"mal"}) || !slices.Equal(seen[2], []string{"mal", "eve"}) {
			t.Fatalf("err %v, excludes %q; want nil after [] [mal] [mal eve]", err, seen)
		}
	})
	t.Run("client refused is not retried", func(t *testing.T) {
		n := 0
		err := retryGroup(t.Context(), group, func([]string) error {
			n++
			if n == 1 {
				return refused("mal")
			}
			return &Error{Code: CodeE2EEClientRefused, Message: "refused this machine"}
		})
		e, _ := errors.AsType[*Error](err)
		if n != 2 || e == nil || e.Code != CodeE2EEClientRefused || !strings.Contains(e.Message, "1 refused before it: mal") {
			t.Fatalf("%d opens, %v", n, err)
		}
	})
	t.Run("none left but the refused", func(t *testing.T) {
		n := 0
		err := retryGroup(t.Context(), group, func([]string) error {
			n++
			if n == 1 {
				return refused("mal")
			}
			return &Error{Code: CodeNotFound, Reason: "ERROR_REASON_AGENT_OFFLINE", Message: "offline"}
		})
		e, _ := errors.AsType[*Error](err)
		if n != 2 || e == nil || e.Code != CodeE2EEPinMismatch || !strings.Contains(e.Message, "1 instance(s) tried: mal (") {
			t.Fatalf("%d opens, %v", n, err)
		}
	})
	t.Run("machine dial is one open", func(t *testing.T) {
		n := 0
		_ = retryGroup(t.Context(), Target{Kind: MachineTarget, Machine: "web", Agent: "db", Service: "pg"}, func([]string) error { n++; return refused("eve") })
		if n != 1 {
			t.Fatalf("%d opens of a machine dial", n)
		}
	})
	t.Run("timeout names the instances tried", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer cancel()
		var excludes []int
		err := retryGroup(ctx, group, func(ex []string) error {
			excludes = append(excludes, len(ex))
			return refused("") // no certificate seen: nothing to exclude, so spaced
		})
		e, _ := errors.AsType[*Error](err)
		if e == nil || e.Code != CodeE2EEPinMismatch || !strings.Contains(e.Message, "not a machine of group db serving pg") ||
			len(excludes) > 4 || slices.Max(excludes) != 0 {
			t.Fatalf("%d opens (excludes %v): %v", len(excludes), excludes, err)
		}
	})
}

// TestNameDialThroughTheRelay (open by name): an open by
// name carries <where>/<service> as typed and no agent; the machine the
// relay routed it to answers under its machine form.
func TestNameDialThroughTheRelay(t *testing.T) {
	t.Parallel()
	r := newDataRelay(t, true)
	cfg := r.config(true)
	cfg.Org = r.org.cli
	d := dialer(t, cfg)
	c, err := dial(t, d, Target{Kind: NameTarget, Where: "web", Service: "pg"}, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	echoAndHalfClose(t, c, "by name")
	if open := <-r.opens; open.GetName() != "web/pg" || open.GetAgentId() != "" || open.GetTargetAddr() != "pg" || !open.GetE2Ee() {
		t.Fatalf("open %v, want name web/pg, no agent, target pg", open)
	}
}

// TestGroupDialThroughTheRelay: a group dial's open names <service>@<group>
// and the service; the session reaches a machine of the group.
func TestGroupDialThroughTheRelay(t *testing.T) {
	t.Parallel()
	r := newDataRelay(t, true)
	cfg := r.config(true)
	cfg.Org = r.org.cli
	_, err := dial(t, dialer(t, cfg), Target{Kind: GroupTarget, Service: "pg", Group: "db"}, DialOptions{})
	// The stand-in serves machine web (group web), not of db: refused, with
	// web named and excluded.
	e := wantCode(t, "pg@db served by web", err, CodeE2EEPinMismatch, "")
	if !strings.Contains(e.Message, "web") {
		t.Fatalf("%q, want web named", e.Message)
	}
	first := <-r.opens
	if first.GetAgentId() != "pg@db" || first.GetTargetAddr() != "pg" || !first.GetE2Ee() {
		t.Fatalf("open %v", first)
	}
	if second := <-r.opens; !slices.Equal(second.GetExclude(), []string{"web"}) {
		t.Fatalf("second open %v, want web excluded", second)
	}
}

// TestLoadOrgBesideTheOpen (identity read beside the open): with
// Config.LoadOrg the identity is read while the open is on its way, the
// open is end to end encrypted before it is read, and a failed read fails
// the dial (CodeAuth), never a plain session. Listen and both fields set
// are refused.
func TestLoadOrgBesideTheOpen(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newDataRelay(t, true)
		cfg := r.config(true)
		cfg.LoadOrg = func() (*orgid.Identity, error) {
			// the relay has the open before the identity is read
			bound, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			select {
			case open := <-r.opens:
				if !open.GetE2Ee() {
					t.Errorf("open %v before the identity, want end to end", open)
				}
				return r.org.cli, nil
			case <-bound.Done():
				return nil, errors.New("no open while the identity was read")
			}
		}
		c, err := dial(t, dialer(t, cfg), Target{Kind: NameTarget, Where: "web", Service: "pg"}, DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		echoAndHalfClose(t, c, "identity read beside the open")

		cfg.LoadOrg = func() (*orgid.Identity, error) { return nil, os.ErrPermission }
		_, err = dial(t, dialer(t, cfg), Target{Kind: NameTarget, Where: "web", Service: "pg"}, DialOptions{})
		if e := wantCode(t, "an unreadable identity", err, CodeAuth, ""); !errors.Is(e, os.ErrPermission) {
			t.Fatalf("%v, want the read's error", e)
		}
		if open := <-r.opens; !open.GetE2Ee() {
			t.Fatalf("open %v, want end to end", open)
		}

		cfg.Org = r.org.cli
		if _, err := NewDialer(cfg); err == nil {
			t.Error("Org and LoadOrg both set: taken")
		}
		cfg.Org, cfg.Agent = nil, "web"
		if _, err := listenService(cfg, "pg", ListenOptions{}); err == nil {
			t.Error("Listen took LoadOrg")
		}
	})
}

// TestOrgSessionRevokedReadsItsReason: a session the serving machine
// ends because its organisation revoked the client (or the access reached
// its end) reads at the client as CodeReset with that reason, never a
// bare reset, which reads as a network fault. The session is framed
// inside its TLS, whose reset counts bytes and names no reason: the
// reason comes on the reset of the stream the session is on (client agent
// psConn.AbortWith), and ends the session at once.
func TestOrgSessionRevokedReadsItsReason(t *testing.T) {
	t.Parallel()
	for _, reason := range []relayv1.ErrorReason{relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED, relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED} {
		r := newDataRelay(t, true)
		cfg := r.config(true)
		cfg.Org = r.org.cli
		r.cutWith.Store(&link.Abort{Code: dataplane.AbortCode(reason), Msg: "cut"})
		c, err := dial(t, dialer(t, cfg), web("revoked"), DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(c)
		if string(got) != "hello" {
			t.Fatalf("%s: read %q, want hello first", reason, got)
		}
		wantCode(t, "a session cut with "+reason.String(), err, CodeReset, reason.String())
		if cerr := c.Close(); cerr == nil {
			t.Errorf("%s: Close returned nil after the cut", reason)
		}
	}
}

// TestOrgSessionCloseIsTheFarMachinesWord: every organisation session a
// dial opens is framed inside its TLS, one opened Early too (its
// ClientHello goes with the open), so EndConfirmedByPeer is true and its
// Close, nil here, is the serving machine's acknowledgement that its
// program read every byte and the end (relay spec/ConfirmedEnd.tla
// Confirmed, Completes).
func TestOrgSessionCloseIsTheFarMachinesWord(t *testing.T) {
	t.Parallel()
	for _, o := range []DialOptions{{}, {Early: true}} {
		r := newDataRelay(t, true)
		cfg := r.config(true)
		cfg.Org = r.org.cli
		c, err := dial(t, dialer(t, cfg), web("echo"), o)
		if err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		if !c.Info().E2EE || !c.EndConfirmedByPeer() {
			t.Fatalf("%+v: e2ee %v, end confirmed by the peer %v; want both", o, c.Info().E2EE, c.EndConfirmedByPeer())
		}
		echoAndHalfClose(t, c, "framed")
		if err := c.Close(); err != nil {
			t.Fatalf("%+v: Close: %v", o, err)
		}
	}
}
