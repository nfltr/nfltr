// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/tlsend"
)

// endRecorder is a session that records how it was ended (first: how
// first, the end its peer reads).
type endRecorder struct {
	net.Conn
	reset, closed atomic.Bool
	first         atomic.Value
}

func (c *endRecorder) Reset() error {
	c.first.CompareAndSwap(nil, "reset")
	c.reset.Store(true)
	return c.Conn.Close()
}

func (c *endRecorder) Close() error {
	c.first.CompareAndSwap(nil, "close")
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestAcceptResetsAHandshakeItsContextEnded: Accept's context ending
// while the TLS handshake waits on the client (a slow chained path under
// loss) resets the session, never ends it cleanly first (crypto/tls's
// HandshakeContext closes the connection when its context ends), which
// the client reads as its secret refused, exit 10, and gives up.
func TestAcceptResetsAHandshakeItsContextEnded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _ := mint(t)
		c, s := net.Pipe()
		defer c.Close() //nolint:errcheck
		rec := &endRecorder{Conn: s}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := l.Accept(ctx, rec); done <- err }()
		if _, err := ReadAnswer(c, l.Address()); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = c.Write([]byte{0x16}) }() // the ClientHello's first byte; its rest never comes
		synctest.Wait()
		cancel()
		err := <-done
		if f, _ := rec.first.Load().(string); f != "reset" {
			t.Fatalf("the handshake's context ended (%v): first end %q; want a reset (a clean end reads as the secret refused)", err, f)
		}
	})
}

// TestAcceptEndsOnlyARefusalCleanly: the client reads the stream's end
// with no verdict as its secret refused (capaddr.ErrProof, exit 10, not
// tried again), so Accept ends a session cleanly only when it refused the
// proof; one it could not admit for another reason (its handshake bound
// passed: a slow chained path under loss) is reset, which the client
// reads as no verdict and opens again. The same through tlsend.Wrap, as
// the agent's serveNF1 hands Accept the session (its reset once ended
// cleanly: a chained share's receiver under 20 % loss read its secret
// refused and gave up).
func TestAcceptEndsOnlyARefusalCleanly(t *testing.T) {
	t.Parallel()
	for _, k := range []struct{ wrong, wrap bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		wrong, wrap := k.wrong, k.wrap
		synctest.Test(t, func(t *testing.T) {
			l, _ := mint(t)
			c, s := net.Pipe()
			defer c.Close() //nolint:errcheck
			rec := &endRecorder{Conn: s}
			done := make(chan error, 1)
			var sc net.Conn = rec
			if wrap {
				sc, _ = tlsend.Wrap(rec)
			}
			go func() { _, err := l.Accept(context.Background(), sc); done <- err }()
			if _, err := ReadAnswer(c, l.Address()); err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, ServerName: "nf1"}) // #nosec G402 -- the test's own server
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			if wrong { // a proof under another secret
				exp, _ := capaddr.Exporter(tc.ConnectionState())
				p := capaddr.Proof([capaddr.SecretSize]byte{1}, exp)
				go func() { _, _ = tc.Write(p[:]) }()
			} // else no proof: Accept's bound passes
			err := <-done
			switch {
			case wrong && (rec.reset.Load() || !rec.closed.Load()):
				t.Fatalf("wrapped %v, a refused proof (%v): reset %v, closed %v; want a clean end", wrap, err, rec.reset.Load(), rec.closed.Load())
			case !wrong && !rec.reset.Load():
				t.Fatalf("wrapped %v, no proof within the bound (%v): not reset (closed %v): the client reads a refused secret", wrap, err, rec.closed.Load())
			}
		})
	}
}
