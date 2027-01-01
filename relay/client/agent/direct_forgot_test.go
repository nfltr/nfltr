// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/nfltr/relay/client/tlsend"
)

// TestDirectReattachOfForgottenSessionEndsIt (nfltr
// conformance TestGroupDialHealth, TestGroupDial, TestE2EEPolicy/require
// under load): an agent that no longer holds a session (it forgot it, or
// restarted) answers its client's relayed re-attach with ABORT
// (pathswitch.Refuse), so the client's session ends and its Close returns
// at once. A plain stream reset left the client re-attaching once a second
// and its Close waiting out psCloseBound (10 min).
func TestDirectReattachOfForgottenSessionEndsIt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		d := &directServer{sessions: map[*directSession]struct{}{}, logger: slog.New(slog.DiscardHandler)}
		key := []byte("session exporter, 32 bytes long.")
		first, gone := net.Pipe()
		_ = gone.Close() // the session's first stream: its agent end is gone
		cli := newPSConn(pathswitch.Client(pathStream{Conn: first}, PathRelayed, pathswitch.Config{Detach: time.Minute}), first)
		// the re-attach's own TLS, as serveService runs it, then the OPEN inside
		rs, rc := net.Pipe()
		cert := newTestOrg(t).machine(t, "web", nil, time.Hour, false)
		go func() {
			tc := tlsend.Server(rs, &tls.Config{Certificates: []tls.Certificate{cert}})
			if tc.Handshake() != nil {
				return
			}
			d.reattach(tc, rs, func(o pathswitch.Open, x []byte) func(*directSession) bool { return tokenMatch(o, x) })
		}()
		// the client's own re-attach, its token check included
		st, tok, err := (&DirectClient{}).reattachOn(t.Context(), rc, &tls.Config{InsecureSkipVerify: true}, key, new(atomic.Bool), func() {}) // #nosec G402 -- a test's own stream
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cli.Move(st, PathRelayed, tok); err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		go func() { _ = cli.Close(); close(closed) }()
		select {
		case <-closed:
		case <-after(t, 5*time.Second): // well under psCloseBound: a bound against the wait only
			t.Fatal("Close waited for an END ack from an agent that no longer holds the session")
		}
		select {
		case <-cli.Done():
		case <-after(t, 5*time.Second):
			t.Fatal("the refused session did not end")
		}
	})
}

// TestDirectClearReattachIsRefused: a relayed re-attach is a fresh TLS
// with the OPEN and both tokens inside (reattachOn, directServer.reattach).
// An OPEN in the clear on the reserved service's stream, as a re-attach
// was before every epoch had a channel, with the session's own token for
// the next epoch, attaches nothing: the stream is no TLS, so it is
// refused, the session stays on its path and its bytes go on (relay
// spec/ConfirmedEnd.tla Prefix: no frame of a re-attach counts outside its
// TLS; BIND:once.plain).
func TestDirectClearReattachIsRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		clearOpenAttachesNothing(t)
	})
}

// clearOpenAttachesNothing is TestDirectClearReattachIsRefused in a
// bubble (direct_once.pv BIND:once.org.tls's row too).
func clearOpenAttachesNothing(t *testing.T) {
	r, ds, tc, key := orgOnceRig(t)
	epoch := ds.c.Epoch() + 1
	tok := pathToken(key, roleClient, epoch, nil)
	sess := r.agentSession(t, key)
	before := sess.c.Epoch()
	st, err := r.open(t, DirectServiceName)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck
	if _, err := st.Write(clearOpen(epoch, tok)); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if got := sess.c.Epoch(); got != before || sess.c.Path() != PathDirect {
		t.Fatalf("the agent's session: epoch %d on %s after a clear OPEN, want epoch %d on %s still", got, sess.c.Path(), before, PathDirect)
	}
	if _, err := io.WriteString(tc, "ping"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tc, make([]byte, 4)); err != nil {
		t.Fatalf("the session's echo after a clear OPEN: %v", err)
	}
}

// orgOnceRig is an organisation session on a direct path, its token key.
func orgOnceRig(t *testing.T) (*directRig, *DirectSession, *orgConn, []byte) {
	t.Helper()
	r := newDirectRig(t, DirectOn, rigMem)
	ds, tc, events := r.session(t)
	waitPath(t, events, PathDirect)
	key, err := sessionKey(tc.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	return r, ds, tc, key
}

// agentSession is the agent's end of the session whose token key is key.
func (r *directRig) agentSession(t *testing.T, key []byte) *directSession {
	t.Helper()
	d := r.l.targets.services.direct
	d.mu.Lock()
	defer d.mu.Unlock()
	sess := d.matchLocked(func(s *directSession) bool { return string(s.key) == string(key) })
	if sess == nil {
		t.Fatal("the agent holds no session of the key: nothing was tested")
	}
	return sess
}

// clearOpen is pathswitch's OPEN frame for epoch with tok, nothing
// received: epoch, bytes received, flags, token.
func clearOpen(epoch uint64, tok []byte) []byte {
	b := binary.AppendUvarint([]byte{'O'}, epoch)
	b = binary.AppendUvarint(b, 0)
	b = binary.AppendUvarint(append(b, 0), uint64(len(tok)))
	return append(b, tok...)
}
