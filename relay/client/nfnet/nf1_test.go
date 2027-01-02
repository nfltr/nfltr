// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// nf1Relay is a plaintext relay stand-in for nf1 addresses with the
// listener l behind it: each data connection's sessions are accepted and
// handed to l; the admitted conn arrives on srv, the relay's end of the
// session on raw (a test cuts it there).
func nf1Relay(t *testing.T, l *nf1.Listener) (Config, <-chan net.Conn, <-chan *dataplane.Session) {
	t.Helper()
	return nf1RelayGated(t, l, nil)
}

// nf1RelayGated is nf1Relay that hands a session to l only once the
// client's ClientHello came (hello set; nil: at once), within 3 s: hello
// says whether it came before.
func nf1RelayGated(t *testing.T, l *nf1.Listener, hello chan<- bool) (Config, <-chan net.Conn, <-chan *dataplane.Session) {
	t.Helper()
	ln := newPipeListener() // in memory: the test may run in a synctest bubble
	srv, raw := make(chan net.Conn, 4), make(chan *dataplane.Session, 4)
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close() //nolint:errcheck
		sniff := &helloSniff{Conn: nc, hello: make(chan struct{})}
		if hello != nil {
			nc = sniff
		}
		if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
			return
		}
		mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
		if err != nil {
			return
		}
		_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
			if s.Accept() != nil {
				return
			}
			if hello != nil {
				// The ClientHello, or the session's end: a client that waits
				// for the answer first sends none, and its dial's bound ends
				// the session (no fixed wait: a loaded runner's ClientHello
				// came past one of 3 s, relay 34bf45670).
				select {
				case <-sniff.hello:
					hello <- true
				case <-s.Done():
					hello <- false
				}
			}
			c, err := l.Accept(context.Background(), s)
			if err != nil {
				_ = mux.Close()
				return
			}
			raw <- s
			srv <- c
		})
	}()
	cfg := Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return ln.DialContext(ctx) }}
	return cfg, srv, raw
}

func dialNF1Addr(t *testing.T, cfg Config, addr capaddr.Address) *Conn {
	t.Helper()
	c, err := dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: addr}, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// An nf1 session keeps both half closes (close_notify), and the relay's
// cut reads as a reset, never as the server's clean end.
func TestNF1Session(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, raws := nf1Relay(t, l)
	c := dialNF1Addr(t, cfg, l.Address())
	if !c.Info().E2EE {
		t.Error("an nf1 session is not end-to-end encrypted")
	}
	srv := <-srvc
	<-raws
	defer srv.Close() //nolint:errcheck
	echoAndHalfCloseWith(t, c, srv)

	l2, _, _ := nf1.Mint("relay.example:443")
	cfg, srvc, raws = nf1Relay(t, l2)
	c = dialNF1Addr(t, cfg, l2.Address())
	srv = <-srvc
	defer srv.Close() //nolint:errcheck
	if _, err := srv.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = (<-raws).CloseWrite() // the relay ends the server's stream: no close_notify
	_ = stalltest.SetReadDeadline(c, 5*time.Second)
	b, err := io.ReadAll(c)
	if string(b) != "x" || CodeOf(err) != CodeReset {
		t.Fatalf("read %q, %v; want x then a reset", b, err)
	}
}

// TestNF1RelayedCloseIsNotThePeersWord: an nf1 session that is not
// framed for direct paths ends at the relay's acknowledgement, which the
// relay writes itself, so its nil Close is not the far end's confirmation
// and the Conn says so (what nfltr pipe's "delivered" asks first).
func TestNF1RelayedCloseIsNotThePeersWord(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, _ := nf1Relay(t, l)
	c := dialNF1Addr(t, cfg, l.Address())
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	if !c.Info().E2EE || c.Info().Path != "relayed" {
		t.Fatalf("session %+v: want end to end encrypted and relayed, else nothing is tested", c.Info())
	}
	if c.EndConfirmedByPeer() {
		t.Fatal("a relayed nf1 session with no path layer inside its TLS says its Close is confirmed by the far end")
	}
}

// echoAndHalfCloseWith: the client's bytes then EOF reach srv, srv's
// answer after it then EOF reach the client.
func echoAndHalfCloseWith(t *testing.T, c *Conn, srv net.Conn) {
	t.Helper()
	_ = stalltest.SetDeadline(srv, 5*time.Second)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(srv); err != nil || string(b) != "ping" {
		t.Fatalf("server read %q, %v; want ping then EOF", b, err)
	}
	if _, err := srv.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = srv.(interface{ CloseWrite() error }).CloseWrite()
	if b, err := io.ReadAll(c); err != nil || string(b) != "pong" {
		t.Fatalf("client read %q, %v; want pong then EOF", b, err)
	}
}

func TestNF1HandshakeErrors(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		err  error
		code Code
	}{
		{context.Background(), capaddr.ErrPin, CodeE2EEPinMismatch},
		{context.Background(), nf1.ErrAnswer, CodeE2EEPinMismatch},
		{context.Background(), capaddr.ErrProof, CodeE2EEClientRefused},
		{ended, io.EOF, CodeUnreachable},
		{context.Background(), io.EOF, CodeReset},
	} {
		if err := handshakeError(tc.ctx, tc.err); CodeOf(err) != tc.code || !errors.Is(err, tc.err) && tc.ctx.Err() == nil {
			t.Errorf("%v: %v, want %s", tc.err, err, tc.code)
		}
	}
	if _, err := dialer(t, Config{Plaintext: true}).DialTarget(context.Background(), Target{Kind: AddressTarget}, DialOptions{Plain: true}); CodeOf(err) != CodeUsage {
		t.Errorf("Plain to an nf1 address: %v, want usage", err)
	}
}

// TestDirectStatsCountNF1Sessions: the direct paths of nf1 sessions (kept
// per address relay) are in DirectStats beside the organisation's: nfltr
// cat perf's relay bytes to an address come from it.
func TestDirectStatsCountNF1Sessions(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	d := dialer(t, Config{Relay: "relay.example:443", Token: "k"})
	if _, ok := d.DirectStats(); ok {
		t.Fatal("stats before any session asked for a direct path")
	}
	if _, err := d.nf1Direct(t.Context(), l.Address(), DirectOn); err != nil {
		t.Fatal(err)
	}
	st, ok := d.DirectStats()
	if !ok || st.Sessions == nil {
		t.Fatalf("stats %+v, %v: an nf1 relay's direct paths are not counted", st, ok)
	}
}

// A refused nf1 dial closes its session, on every refusal after the open
// (here the kind's, nf1.ErrKind, both ways): built with -tags linkdebug
// (make test-linkdebug) a session left for the GC is a link debug report,
// which fails this package (leakcheck).
func TestNF1RefusalClosesSession(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	dg, err := l.WithDatagram()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		l        *nf1.Listener
		datagram bool
	}{{"a stream dial to a datagram address", dg, false}, {"a datagram dial to a stream address", l, true}} {
		cfg, _, _ := nf1Relay(t, tc.l)
		d := dialer(t, cfg)
		c, err := dial(t, d, Target{Kind: AddressTarget, Address: tc.l.Address(), datagram: tc.datagram}, DialOptions{})
		if !errors.Is(err, nf1.ErrKind) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("%s: %v, want nf1.ErrKind", tc.name, err)
		}
	}
}

// helloSniff is the relay's end of a plaintext data connection: seen once
// a TLS ClientHello's record (handshake, version 0x0301, type 1) passed it.
type helloSniff struct {
	net.Conn
	mu    sync.Mutex
	buf   []byte
	seen  bool
	hello chan struct{} // closed at the ClientHello
}

func (c *helloSniff) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.buf = append(c.buf, p[:n]...)
	if i := bytes.Index(c.buf, []byte{0x16, 0x03, 0x01}); !c.seen && i >= 0 && len(c.buf) > i+5 && c.buf[i+5] == 0x01 {
		c.seen = true
		close(c.hello)
	}
	c.mu.Unlock()
	return n, err
}

// The ClientHello goes with the open, before the agent's answer: the
// relay stand-in hands the session to the listener only once the client's
// ClientHello passed it. A client that waits for the answer first never
// sends it (the dial fails with no answer): the open's round trip through
// the relay and the agent is back.
func TestNF1ClientHelloGoesWithOpen(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	sawHello := make(chan bool, 1)
	cfg, srvc, _ := nf1RelayGated(t, l, sawHello)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dialer(t, cfg).DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if c != nil {
		defer c.Close() //nolint:errcheck
	}
	if !<-sawHello {
		t.Fatal("no ClientHello before the agent's answer: the client waits for the answer before it starts TLS")
	}
	if err != nil {
		t.Fatal(err)
	}
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	echoAndHalfCloseWith(t, c, srv)
}

// refusingNF1Relay is a plaintext relay stand-in that refuses every open
// with reason and msg.
func refusingNF1Relay(t *testing.T, reason relayv1.ErrorReason, msg string) Config {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		for { // every open, held or not, on a data connection of its own
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close() //nolint:errcheck
				if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
					return
				}
				mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
				if err != nil {
					return
				}
				_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
					_ = s.AbortWith(dataplane.Refusal(reason, msg))
				})
			}()
		}
	}()
	return Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}}
}

// A refused open keeps the relay's reason (exit 4 refused, not 6 reset):
// the ClientHello sent with the open fails at its write, before TLS reads
// the refusal (nf1.AnswerConn.Err; found by the connect conformance suite's
// per-address cap).
func TestNF1RefusedOpenKeepsItsReason(t *testing.T) {
	t.Parallel()
	cfg := refusingNF1Relay(t, relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "over the relay's limit")
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dialer(t, cfg).DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if c != nil {
		_ = c.Close()
	}
	if CodeOf(err) != CodeRefused {
		t.Fatalf("dial: %v (%s), want refused", err, CodeOf(err))
	}
}

// An address no service holds is not_found at once, with or without
// direct paths: the relay's nf1 answer (unknown, offline and every dial
// failed are one) is final, so the dial is not held for the open's bound
// (60 s with direct paths: nfltr cat pipe's DefaultOpenTimeout).
func TestNF1NotServedIsNotHeld(t *testing.T) {
	t.Parallel()
	cfg := refusingNF1Relay(t, relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE, "no nf1 service at this address")
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	for _, direct := range []DirectMode{DirectOff, DirectOn} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		start := stalltest.Start(t)
		c, err := dialer(t, cfg).DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: direct})
		cancel()
		if c != nil {
			_ = c.Close()
		}
		if took := start.Ran(); CodeOf(err) != CodeNotFound || took > 2*time.Second {
			t.Fatalf("direct %q: %v (%s) after %v, want not_found within 2 s", direct, err, CodeOf(err), took)
		}
	}
}

// A clean Close ends the session with every byte written before it and
// the close_notify: the server reads them then EOF, never a reset (Close
// once dropped the data connection at once, cutting the
// frames still buffered, and a relayed nfltr-pipe end exited 0 while its
// peer read a reset).
func TestNF1CloseKeepsWhatWasWritten(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, raws := nf1Relay(t, l)
	c, err := dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv := <-srvc
	<-raws
	msg := bytes.Repeat([]byte("x"), 1<<20)
	done := make(chan error, 1)
	go func() {
		if _, err := c.Write(msg); err != nil {
			done <- err
			return
		}
		done <- c.Close()
	}()
	_ = stalltest.SetReadDeadline(srv, 10*time.Second)
	b, err := io.ReadAll(srv)
	if err != nil || !bytes.Equal(b, msg) {
		t.Fatalf("server read %d of %d bytes, %v; want them all then EOF", len(b), len(msg), err)
	}
	// the server's Close takes the client's FIN: its ENDACK ends the
	// client's Close (the stand-in is a hop, which acknowledges an end
	// once its reader took it)
	_ = srv.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// An early nf1 session (a dial with direct paths off: nf1.AnswerConn over
// the relay's session) resets as the link session under it does: the relay
// reads a reset, never a clean end. nf1.AnswerConn's embedded net.Conn
// once hid the session's end from tlsend: Reset was a clean close, and
// Close sent no FIN and waited for no ENDACK (nf1
// TestAnswerConnPassesTheSessionsEnd), so a relayed nfltr-pipe listener's
// CloseWriteSync read the dialer's whole close as a reset (link
// the truthful end acknowledgement).
func TestNF1EarlySessionResetIsAReset(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, raws := nf1Relay(t, l)
	c, err := dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
	if err != nil {
		t.Fatal(err)
	}
	srv, raw := <-srvc, <-raws
	defer srv.Close() //nolint:errcheck
	_ = stalltest.SetReadDeadline(raw, 10*time.Second)
	_ = c.Reset()
	for err == nil { // past the TLS records, the session's end
		_, err = raw.Read(make([]byte, 4096))
	}
	if !errors.Is(err, link.ErrReset) {
		t.Fatalf("the relay's session ended %v, want a reset", err)
	}
}

// A Close after the peer's close_notify takes the peer's end below it too
// (the transport's FIN, which follows the close_notify) before it closes
// the session whole: the peer's CloseWriteSync then returns nil. A Close
// at the close_notify alone (crypto/tls reads no further) raced the FIN
// in flight, and the peer's wait read the whole close as a reset (link
// A relayed pipe dialer exited 6 when
// the listener's agent closed first). The server here sends its FIN only
// once the client's Close took its own end's acknowledgement.
func TestNF1CloseTakesThePeersEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		cfg, srvc, raws := nf1Relay(t, l)
		c, err := dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
		if err != nil {
			t.Fatal(err)
		}
		srv, raw := <-srvc, <-raws
		defer srv.Close() //nolint:errcheck
		// the close_notify alone
		if err := srv.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
			t.Fatalf("read %q, %v; want the close_notify's EOF", b, err)
		}
		closed := make(chan error, 1)
		go func() { closed <- c.Close() }()
		// the client's close_notify, then its FIN, which the server takes
		_ = raw.SetReadDeadline(time.Now().Add(10 * time.Second))
		if b, err := io.ReadAll(srv); err != nil || len(b) != 0 {
			t.Fatalf("server read %q, %v; want EOF", b, err)
		}
		if n, err := raw.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("the server's session read %d, %v; want the client's FIN", n, err)
		}
		synctest.Wait()
		select { // the client's Close closes now (before) or waits for the server's FIN
		case err := <-closed:
			closed <- err
		default:
		}
		if err := raw.CloseWriteSync(); err != nil {
			t.Fatalf("the server's end: %v, want nil (the client took it before its close)", err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	})
}

// A dial that its context ends while the session is open and not yet
// answered ends the session itself: the relay's end reads the session's
// reset at once (or its close, when the handshake's own came first), as
// the listener's side would. Before, the dial closed its data connection
// only, which reads there as a path that broke: a listener
// that had accepted the session waited for a dialer that was not coming
// back (a share's sender for a session its receiver was still opening
// when the share ended: 15 to 30 s, long enough to lose its end report).
func TestNF1DialEndedByItsContextResetsTheSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		// a relay stand-in that accepts the session and answers nothing more
		ln := newPipeListener()
		held := make(chan *dataplane.Session, 1)
		served := make(chan struct{})
		t.Cleanup(func() { _ = ln.Close(); <-served })
		go func() {
			defer close(served)
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			defer nc.Close() //nolint:errcheck
			if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
				return
			}
			mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
			if err != nil {
				return
			}
			_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
				if s.Accept() == nil {
					held <- s
				}
			})
		}()
		cfg := Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return ln.DialContext(ctx) }}
		ctx, cancel := context.WithCancel(context.Background())
		dialed := make(chan error, 1)
		go func() {
			_, err := dialer(t, cfg).DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
			dialed <- err
		}()
		s := <-held
		defer s.Reset() //nolint:errcheck // this side's end of what it accepted: the dialer's reset does not close it
		synctest.Wait() // the dial waits for its answer
		cancel()
		start := time.Now()
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		for err == nil { // past the ClientHello, the session's end
			_, err = s.Read(make([]byte, 4096))
		}
		if !errors.Is(err, link.ErrReset) && err != io.EOF || time.Since(start) > time.Second { // EOF: the handshake's own close of the session came first
			t.Fatalf("the relay's session ended %v after %v, want the session's end at once (a reset, or its close), not its connection's", err, time.Since(start))
		}
		if err := <-dialed; err == nil {
			t.Fatal("the dial returned a session after its context ended")
		}
	})
}

// Two ends that close a relayed session at the same time, each having
// read every byte of the other, both return at once: a Close reads no
// more, so it takes the peer's end itself while it waits for the peer to
// take its own, and the peer's Close returns nil. Before, each waited for
// the other's program to read an end that neither read again, until the
// idle bound of the end's acknowledgement (30 s) reset the session: a
// share whose two sides ended a session together ended half a minute
// late. The server here closes as a program that waits for its end's
// acknowledgement and then closes the session whole, the client's end
// unread: the client's Close then ends at that close (nil when its end
// was acknowledged first, else an error: not known delivered), at once
// either way.
func TestNF1ClosesThatCrossBothReturn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		cfg, srvc, raws := nf1Relay(t, l)
		c, err := dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
		if err != nil {
			t.Fatal(err)
		}
		srv, raw := <-srvc, <-raws
		for _, p := range [][2]net.Conn{{c, srv}, {srv, c}} { // a byte each way, read: nothing is unread at the closes
			if _, err := p[0].Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(p[1], make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		client, server := make(chan error, 1), make(chan error, 1)
		go func() { client <- c.Close() }()
		go func() { // its end (close_notify, then the FIN) taken by the peer, then the session whole
			err := srv.(interface{ CloseWrite() error }).CloseWrite()
			if err == nil {
				err = raw.CloseWriteSync()
			}
			_ = srv.Close()
			server <- err
		}()
		if err := <-server; err != nil {
			t.Errorf("the server's end: %v, want nil (the client's Close took it)", err)
		}
		<-client // nil, or how the server's whole close reached it
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("the two closes took %v: each waited for the other to read its end", took)
		}
	})
}

// A Close takes the peer's end, never the peer's data: whatever arrived
// before it, or while it waits for the peer to take its own end, a Read
// that runs on returns whole and in order (a receive that gives a slow
// session up resets and closes it beside its reader). Before, the Close
// read one byte and dropped it: the reader went on one byte late, in the
// middle of a frame, and a share of 256 MB ended in a protocol error. And
// the peer's wait for its end is not told that its bytes were read while
// they were not.
func TestCloseLeavesThePeersBytes(t *testing.T) {
	t.Parallel()
	open := func(t *testing.T) (c *Conn, srv net.Conn, raw *dataplane.Session) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		cfg, srvc, raws := nf1Relay(t, l)
		c, err = dial(t, dialer(t, cfg), Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
		if err != nil {
			t.Fatal(err)
		}
		srv, raw = <-srvc, <-raws
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(srv, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return c, srv, raw
	}
	const sent = "dhello, whole and in order"
	send := func(t *testing.T, srv net.Conn) {
		t.Helper()
		if _, err := srv.Write([]byte(sent)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}
	read := func(t *testing.T, c *Conn, want string) {
		t.Helper()
		b := make([]byte, len(want))
		if n, err := io.ReadFull(c, b); err != nil || string(b) != want {
			t.Errorf("the reader beside the Close got %q, %v; want %q", b[:n], err, want)
		}
	}
	t.Run("during", func(t *testing.T) { // the bytes come while the Close waits
		synctest.Test(t, func(t *testing.T) {
			c, srv, _ := open(t)
			closed := make(chan error, 1)
			go func() { closed <- c.Close() }()
			synctest.Wait()
			send(t, srv)
			read(t, c, sent)
			_ = srv.Close()
			<-closed
		})
	})
	t.Run("buffered", func(t *testing.T) { // half of a record is read, then the Close
		synctest.Test(t, func(t *testing.T) {
			c, srv, _ := open(t)
			send(t, srv)
			read(t, c, sent[:5])
			closed := make(chan error, 1)
			go func() { closed <- c.Close() }()
			synctest.Wait()
			read(t, c, sent[5:])
			_ = srv.Close()
			<-closed
		})
	})
	t.Run("reset", func(t *testing.T) { // the session given up: what was read off the wire stays readable
		synctest.Test(t, func(t *testing.T) {
			c, srv, _ := open(t)
			send(t, srv)
			read(t, c, sent[:5])
			_ = c.Reset()
			_ = c.Close()
			read(t, c, sent[5:])
			_ = srv.Close()
		})
	})
	t.Run("plain", func(t *testing.T) { // a session without TLS
		c, err := dial(t, dialer(t, newDataRelay(t, false).config(false)), web("speak"), DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		c.takeEnd()
		read(t, c, "hello")
	})
	t.Run("unread", func(t *testing.T) { // nobody reads: the peer's end is not known delivered
		for _, data := range []string{"d", sent} {
			synctest.Test(t, func(t *testing.T) {
				c, srv, raw := open(t)
				closed := make(chan error, 1)
				go func() { closed <- c.Close() }()
				synctest.Wait()
				if _, err := srv.Write([]byte(data)); err != nil {
					t.Fatal(err)
				}
				ended := make(chan error, 1)
				go func() {
					err := srv.(interface{ CloseWrite() error }).CloseWrite()
					if err == nil {
						err = raw.CloseWriteSync()
					}
					ended <- err
				}()
				synctest.Wait()
				if _, err := io.Copy(io.Discard, srv); err != nil { // the client's end taken: its Close returns
					t.Fatal(err)
				}
				<-closed
				if err := <-ended; err == nil {
					t.Errorf("the peer's end after %q that nobody read: nil, want an error (not known delivered)", data)
				}
			})
		}
	})
}

// CloseWrite under end-to-end TLS is the close_notify, then the
// transport's FIN (Conn.CloseWrite's contract): the server's session reads
// its end at once. tlsend's CloseWrite was crypto/tls's alone, the FIN
// left to Close: a peer's Close after the close_notify then waited for an
// end that was not sent (spec/TLSEnd.tla XFin).
func TestNF1CloseWriteEndsTheSession(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, raws := nf1Relay(t, l)
	c := dialNF1Addr(t, cfg, l.Address())
	srv, raw := <-srvc, <-raws
	defer srv.Close() //nolint:errcheck
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = stalltest.SetReadDeadline(raw, 10*time.Second)
	if b, err := io.ReadAll(srv); err != nil || len(b) != 0 {
		t.Fatalf("server read %q, %v; want the close_notify's EOF", b, err)
	}
	if n, err := raw.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("the server's session read %d, %v; want the client's FIN", n, err)
	}
}

// A connection to the relay that fails before any byte went (no route to
// host as a link comes back: the ARP entry still failed) is asked again
// within the open's bound, not unreachable at once: nfltr-pipe's dialler
// exited 5 after 0.66 s of its 30 s bound, right after a 60 s link drop,
// while its listener waited (pipe reliability drop-60s-relayed).
func TestNF1RelayDialFailureIsHeld(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	cfg, srvc, _ := nf1Relay(t, l)
	real, calls := cfg.DialRelay, 0
	cfg.DialRelay = func(ctx context.Context, addr string) (net.Conn, error) {
		if calls++; calls == 1 {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}
		}
		return real(ctx, addr)
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dialer(t, cfg).DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOff})
	if err != nil {
		t.Fatalf("dial: %v (%s), want the session after the relay's second connection", err, CodeOf(err))
	}
	defer c.Close() //nolint:errcheck
	srv := <-srvc
	defer srv.Close() //nolint:errcheck
	echoAndHalfCloseWith(t, c, srv)
}

// An organisation session's data connection is the same: a failed connect
// is Unopened (asked again), any later failure is not.
func TestRelayDialFailureIsUnopened(t *testing.T) {
	t.Parallel()
	if !unreachable(fmt.Errorf("pool: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED})).Unopened {
		t.Error("a failed connect to the relay is not Unopened")
	}
	if unreachable(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}).Unopened {
		t.Error("a connection cut after it opened is Unopened")
	}
}
