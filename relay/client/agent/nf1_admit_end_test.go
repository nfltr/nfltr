// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
)

// admitEnd is a session that records how it was ended.
type admitEnd struct {
	net.Conn
	reset, closed atomic.Bool
}

func (c *admitEnd) Reset() error { c.reset.Store(true); return c.Conn.Close() }
func (c *admitEnd) Close() error { c.closed.Store(true); return c.Conn.Close() }

// TestNF1AdmitEndsOnlyARefusalCleanly: the client reads a session's end
// with no verdict as its secret refused (exit 10, not tried again), so
// the agent ends one cleanly only for a refused proof; a session whose
// header bound passed first (a chained path under loss) is reset, which
// the client opens again.
func TestNF1AdmitEndsOnlyARefusalCleanly(t *testing.T) {
	t.Parallel()
	for _, wrong := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			l, _, err := nf1.Mint("relay.example")
			if err != nil {
				t.Fatal(err)
			}
			c, s := net.Pipe()
			defer c.Close() //nolint:errcheck
			rec := &admitEnd{Conn: s}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _, _ = admitNF1Kind(context.Background(), l, rec, false, slog.New(slog.DiscardHandler))
			}()
			tc := tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, ServerName: "nf1"}) // #nosec G402 -- the test's own server
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			if wrong { // a proof under another secret
				exp, _ := capaddr.Exporter(tc.ConnectionState())
				p := capaddr.Proof([capaddr.SecretSize]byte{1}, exp)
				go func() { _, _ = tc.Write(p[:]) }()
			} // else no proof: the header bound passes
			<-done
			switch {
			case wrong && (rec.reset.Load() || !rec.closed.Load()):
				t.Fatalf("a refused proof: reset %v, closed %v; want a clean end", rec.reset.Load(), rec.closed.Load())
			case !wrong && !rec.reset.Load():
				t.Fatalf("no proof within the header bound: not reset (closed %v): the client reads a refused secret", rec.closed.Load())
			}
		})
	}
}
