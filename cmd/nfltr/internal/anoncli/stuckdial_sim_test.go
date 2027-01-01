// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// stuckConn is a connection that opened and then carries nothing: TCP whose
// first packets were lost, waiting out its retransmission timer.
type stuckConn struct {
	net.Conn
	far net.Conn
}

func newStuck() net.Conn {
	near, far := net.Pipe()
	go func() { // takes what is written, answers nothing
		b := make([]byte, 4096)
		for {
			if _, err := far.Read(b); err != nil {
				return
			}
		}
	}()
	return stuckConn{near, far}
}

func (c stuckConn) Close() error { _ = c.far.Close(); return c.Conn.Close() }

// stuckLab is a TLS relay whose share client's first n connections stick.
func stuckLab(t *testing.T, n int32) (relay, src string) {
	t.Helper()
	f := simTLSRelay(t, "r1.sim", anonshare.DefaultLimits)
	te := tenv(t)
	nt := simNet(t)
	tr := relaytrust.Transport(f.Pin).(*http.Transport).Clone()
	var dials atomic.Int32
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) <= n {
			return newStuck(), nil
		}
		return nt.Dial(ctx, network, addr)
	}
	te.trust.Store(&relayTrust{http: &http.Client{Transport: tr}, pin: f.Pin})
	src = filepath.Join(t.TempDir(), "one.bin")
	must(t, os.WriteFile(src, []byte("one"), 0o644))
	return f.Host, src
}

// TestShareOpensPastAStuckConnection: the share's first connection to its
// relay opens and then carries nothing. The share gets its code over
// another one within seconds; it waited 10 s for the first and ended.
func TestShareOpensPastAStuckConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		relay, src := stuckLab(t, 1)
		start := time.Now()
		o, err := Share(tctx(t), relay, []string{src})
		if err != nil {
			t.Fatalf("share after %v: %v", time.Since(start), err)
		}
		defer o.Close()
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("the code came after %v, want within 4 s", took)
		}
	})
}

// TestShareAtARelayThatNeverAnswers: no connection to the named relay
// carries anything. The share says that the relay was not reached, not
// that it answered as something else.
func TestShareAtARelayThatNeverAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		relay, src := stuckLab(t, 1<<20)
		start := time.Now()
		_, err := Share(tctx(t), relay, []string{src})
		if !errors.As(err, new(ErrUnreachable)) || errors.As(err, new(ErrNotShareRelay)) {
			t.Errorf("share: %v; want the relay not reached", err)
		}
		if took := time.Since(start); took > 15*time.Second {
			t.Errorf("it said so after %v, want within 15 s", took)
		}
	})
}
