// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

const relay = "relay.example:443"

func mint(t *testing.T) (*Listener, ed25519.PrivateKey) {
	t.Helper()
	l, key, err := Mint(relay)
	if err != nil {
		t.Fatal(err)
	}
	return l, key
}

// run runs server on one end of a pipe and Handshake(addr) on the other:
// the client's conn and error, the server's error.
func run(t *testing.T, addr capaddr.Address, server func(net.Conn) error) (net.Conn, error, error) {
	t.Helper()
	c, s := net.Pipe()
	serr := make(chan error, 1)
	go func() {
		err := server(s)
		if err != nil {
			_ = s.Close()
		}
		serr <- err
	}()
	conn, err := Handshake(context.Background(), c, addr)
	if err != nil {
		_ = c.Close()
	}
	return conn, err, <-serr
}

func TestHandshakeAdmitsAndCarriesBytes(t *testing.T) {
	t.Parallel()
	l, _ := mint(t)
	var srv net.Conn
	conn, err, serr := run(t, l.Address(), func(s net.Conn) (err error) {
		srv, err = l.Accept(context.Background(), s)
		return err
	})
	if err != nil || serr != nil {
		t.Fatalf("Handshake = %v, Accept = %v", err, serr)
	}
	defer conn.(*tls.Conn).NetConn().Close() //nolint:errcheck // a TLS close_notify on a pipe waits for its reader
	defer srv.(*tls.Conn).NetConn().Close()  //nolint:errcheck
	go func() { _, _ = conn.Write([]byte("ping")) }()
	b := make([]byte, 4)
	if _, err := io.ReadFull(srv, b); err != nil || string(b) != "ping" {
		t.Fatalf("server read %q, %v", b, err)
	}
}

func TestReadAnswerBounds(t *testing.T) {
	t.Parallel()
	big := make([]byte, MaxAnswer)
	for _, b := range [][]byte{
		[]byte("nf1x"), appendAnswer(nil, big, nil, nil), []byte("nf1a\x00"),
	} {
		c, s := net.Pipe()
		go func() { _, _ = s.Write(b); _ = s.Close() }()
		if _, _, _, err := readAnswer(c); err == nil {
			t.Errorf("readAnswer(%.8q...) accepted", b)
		}
		_ = c.Close()
	}
	if _, err := NewListener(capaddr.Address{}, nil); err == nil {
		t.Fatal("NewListener accepted no key")
	}
}

// TestLaterHintIsPassedOver: a flag that this release does not know changes
// nothing of what it reads in the signed hints, and one that the record does
// not cover is refused, as is an answer of another kind.
func TestLaterHintIsPassedOver(t *testing.T) {
	t.Parallel()
	l, key := mint(t)
	l, err := l.WithDirect()
	if err != nil {
		t.Fatal(err)
	}
	read := func(l *Listener, change func([]byte) []byte) ([]byte, error) {
		c, s := net.Pipe()
		defer c.Close() //nolint:errcheck
		go func() { _, _ = s.Write(change(appendAnswer(nil, l.spki, l.rec, l.hints))); _ = s.Close() }()
		return ReadAnswer(c, l.Address())
	}
	same := func(b []byte) []byte { return b }
	later := *l
	later.hints = []byte("d2,z9")
	if _, err := read(&later, same); !errors.Is(err, capaddr.ErrRendezvous) {
		t.Errorf("hints that the record does not cover: %v, want ErrRendezvous", err)
	}
	if later.rec, err = capaddr.SignRecord(key, l.addr.Relay, l.addr.RID, later.hints); err != nil {
		t.Fatal(err)
	}
	h, err := read(&later, same)
	if err != nil || !TakesDirect(h) || Anonymous(h) || TakesBrowser(h) || TakesMessages(h) || CheckKind(h, false) != nil {
		t.Errorf("a later flag: hints %q, %v", h, err)
	}
	if _, err := read(l, func(b []byte) []byte { b[3] = 'b'; return b }); !errors.Is(err, ErrAnswer) {
		t.Errorf("an answer of another kind: %v, want ErrAnswer", err)
	}
}

// TestAnonymousHint: an anonymous listener signs a1 beside d2 (in the
// order d2, u1, a1, whichever copy adds which); the record covers it; a
// handshake that cannot go direct (Handshake: no framing) refuses an
// anonymous answer with ErrDirectRequired.
func TestAnonymousHint(t *testing.T) {
	t.Parallel()
	l, _ := mint(t)
	a, err := l.WithAnonymous()
	if err != nil {
		t.Fatal(err)
	}
	if a, err = a.WithDirect(); err != nil {
		t.Fatal(err)
	}
	if string(a.hints) != "d2,a1" || !a.Anonymous() || l.Anonymous() || !Anonymous(a.hints) {
		t.Fatalf("hints %q, anonymous %v (original %v)", a.hints, a.Anonymous(), l.Anonymous())
	}
	if err := a.Address().CheckAnswer(a.spki, a.rec, a.hints); err != nil {
		t.Fatalf("the record does not cover the hints: %v", err)
	}
	_, err, _ = run(t, a.Address(), func(s net.Conn) error {
		_, err := a.Accept(context.Background(), s)
		return err
	})
	if !errors.Is(err, ErrDirectRequired) {
		t.Fatalf("Handshake to an anonymous address = %v, want ErrDirectRequired", err)
	}
}

// TestAnonymousEarly: an early session (its ClientHello sent with the
// open, never framed for direct paths) refuses an anonymous answer.
func TestAnonymousEarly(t *testing.T) {
	t.Parallel()
	l, _ := mint(t)
	a, err := l.WithAnonymous()
	if err != nil {
		t.Fatal(err)
	}
	c, s := net.Pipe()
	defer c.Close() //nolint:errcheck
	go func() { _ = a.WriteAnswer(s); _ = s.Close() }()
	ac := EarlyAnswer(c, a.Address(), false, func() error { return nil })
	if err := ac.Err(); !errors.Is(err, ErrDirectRequired) {
		t.Fatalf("Err = %v, want ErrDirectRequired", err)
	}
}

// resetRead is a client conn whose peer's end reads as a reset, as a
// relayed or direct session's ABORT does.
type resetRead struct{ net.Conn }

var errSessionReset = errors.New("session reset")

func (c resetRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		err = errSessionReset
	}
	return n, err
}

// A session reset after the proof and before the verdict (a listener that
// admits it and then resets it: nfltr-pipe's second dial) is the reset,
// not a refused secret: ClientTLS returns the connection's error, never
// capaddr.ErrProof. The stream's end with no verdict stays the refusal.
func TestResetBeforeVerdictIsNotARefusal(t *testing.T) {
	t.Parallel()
	for _, reset := range []bool{true, false} {
		l, _ := mint(t)
		c, s := net.Pipe()
		go func() {
			defer s.Close() //nolint:errcheck
			tc := tls.Server(s, l.cfg)
			if tc.Handshake() == nil {
				_, _ = io.ReadFull(tc, make([]byte, capaddr.ProofSize))
			}
		}()
		var conn net.Conn = c
		if reset {
			conn = resetRead{c}
		}
		_, err := ClientTLS(context.Background(), conn, l.Address())
		_ = c.Close()
		if reset && (errors.Is(err, capaddr.ErrProof) || !errors.Is(err, errSessionReset)) {
			t.Errorf("a reset before the verdict: %v, want the reset", err)
		}
		if !reset && !errors.Is(err, capaddr.ErrProof) {
			t.Errorf("the end with no verdict: %v, want capaddr.ErrProof", err)
		}
	}
}

// TestKindRefused: a plain Accept (no direct paths) refuses a framed
// session, which the client reads as ErrKindRefused before its proof;
// AdmitKind takes it, and a plain one.
func TestKindRefused(t *testing.T) {
	t.Parallel()
	l, _ := mint(t)
	for _, c := range []struct {
		kind  byte
		admit bool // AdmitKind, not Admit
		ok    bool
	}{{KindFramed, false, false}, {KindFramed, true, true}, {KindPlain, true, true}, {KindPlain, false, true}} {
		cc, s := net.Pipe()
		serr := make(chan error, 1)
		go func() {
			var err error
			if err = l.WriteAnswer(s); err == nil {
				if c.admit {
					var k byte
					if _, k, err = l.AdmitKind(context.Background(), s); err == nil && k != c.kind {
						err = errors.New("another kind")
					}
				} else {
					_, err = l.Admit(context.Background(), s)
				}
			}
			_ = s.Close()
			serr <- err
		}()
		if _, err := ReadAnswer(cc, l.Address()); err != nil {
			t.Fatal(err)
		}
		framed := c.kind == KindFramed
		_, _, verdict, err := clientProof(context.Background(), cc, l.Address(), framed, func() bool { return true }, nil)
		if err == nil {
			err = verdict()
		}
		_ = cc.Close()
		serr2 := <-serr
		if (err == nil) != c.ok || (serr2 == nil) != c.ok || !c.ok && !errors.Is(err, ErrKindRefused) {
			t.Fatalf("kind %q (AdmitKind %v): client %v, server %v, want ok %v", c.kind, c.admit, err, serr2, c.ok)
		}
	}
}

// TestAdmitDropsWhatIsBehindARefusedProof: the listener reads a session's
// first bytes only once its proof passed: a refused one gives the service
// no conn, so nothing reads them, and an admitted one gives them all
// (relay spec/FirstWords.tla AfterVerdict).
func TestAdmitDropsWhatIsBehindARefusedProof(t *testing.T) {
	t.Parallel()
	l, _, err := Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	first := []byte("the transfer's id")
	for _, good := range []bool{true, false} {
		cc, sc := net.Pipe()
		type admitted struct {
			tc  net.Conn
			err error
		}
		in := make(chan admitted, 1)
		go func() {
			tc, err := l.Accept(t.Context(), sc)
			in <- admitted{tc, err}
		}()
		if _, err := ReadAnswer(cc, l.Address()); err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(cc, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) // #nosec G402 -- the test's own listener
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		exp, err := capaddr.Exporter(tc.ConnectionState())
		if err != nil {
			t.Fatal(err)
		}
		proof := capaddr.Proof(l.Address().Secret, exp)
		if !good {
			proof[0] ^= 1
		}
		sent := make(chan struct{})
		go func() { defer close(sent); _, _ = tc.Write(append(proof[:], first...)) }()
		a := make(chan admitted, 1)
		go func() { a <- <-in }()
		v := make([]byte, 1)
		_, verr := io.ReadFull(tc, v)
		got := <-a
		if good {
			b := make([]byte, len(first))
			if verr != nil || got.err != nil {
				t.Fatalf("a good proof: verdict %v, listener %v", verr, got.err)
			}
			if _, err := io.ReadFull(got.tc, b); err != nil || string(b) != string(first) {
				t.Errorf("the service read %q, %v; want %q", b, err, first)
			}
		} else if got.tc != nil || !errors.Is(got.err, capaddr.ErrProof) || verr == nil {
			t.Errorf("a refused proof: conn %v, listener %v, client's read %v; want none, ErrProof and the end", got.tc, got.err, verr)
		}
		_ = cc.Close()
		_ = sc.Close()
		<-sent
	}
}

// TestOfferedFramingAndTheProof: a client that offered the framing before
// it knew the answer (ClientTLSOffered on a CheckedAnswer) sends its proof
// only once the answer passed its check, and only when the TLS chose what
// the answer says; the session is framed when both say so (relay
// spec/FirstWords.tla ProofAfterAnswer, SameFraming).
func TestOfferedFramingAndTheProof(t *testing.T) {
	t.Parallel()
	errCheck := errors.New("not this answer")
	for _, c := range []struct {
		name          string
		takes, frames bool  // the answer's hints; the TLS of who sent it
		check         error // the client's of the hints
		want          error
	}{
		{name: "framed", takes: true, frames: true},
		{name: "plain"},
		{name: "the answer takes direct paths, the TLS does not", takes: true, want: ErrKindRefused},
		{name: "the TLS frames, the answer does not", frames: true, want: ErrKindRefused},
		{name: "a refused answer", takes: true, frames: true, check: errCheck, want: errCheck},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l, _ := mint(t)
			if c.takes {
				var err error
				if l, err = l.WithDirect(); err != nil {
					t.Fatal(err)
				}
			}
			cc, s := net.Pipe()
			proofs := make(chan bool, 1)
			go func() {
				defer s.Close() //nolint:errcheck
				// the ClientHello waits for no answer: read it first
				hello := make([]byte, 4096)
				n, _ := s.Read(hello)
				if err := l.WriteAnswer(s); err != nil {
					proofs <- false
					return
				}
				cfg := l.cfg
				if c.frames {
					cfg = l.framed
				}
				tc := tls.Server(&replayed{Conn: s, first: hello[:n]}, cfg)
				_, err := io.ReadFull(tc, make([]byte, capaddr.ProofSize))
				proofs <- err == nil
				if err == nil {
					_, _ = tc.Write([]byte{Admitted})
				}
			}()
			ac := CheckedAnswer(cc, l.Address(), func() error { return nil }, func([]byte) error { return c.check })
			_, framed, verdict, err := ClientTLSOffered(context.Background(), ac, l.Address(), func() bool { return TakesDirect(ac.Hints()) }, nil)
			if err == nil {
				err = verdict()
			}
			_ = cc.Close()
			if !errors.Is(err, c.want) || framed != (c.want == nil && c.takes) {
				t.Errorf("framed %v, %v; want %v, %v", framed, err, c.want == nil && c.takes, c.want)
			}
			if sent := <-proofs; sent != (c.want == nil) {
				t.Errorf("the proof was sent: %v, want %v", sent, c.want == nil)
			}
		})
	}
}

// replayed is a conn whose first bytes were read already.
type replayed struct {
	net.Conn
	first []byte
}

func (r *replayed) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}
