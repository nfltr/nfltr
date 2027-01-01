// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/pathswitch"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// newShareRig is newNF1Rig for a share's address (Service.Share).
func newShareRig(t *testing.T) *nf1Rig {
	r := newNF1Rig(t, DirectOn, rigMem)
	r.l.targets.services.byName["blob"].share, r.untold = true, true
	return r
}

// TestShareSessionTellsNoInstance: after the handshake of a share's
// session, or of one of an address served with no account, the agent says
// nothing of its own: the first bytes in the session's TLS are the path
// layer's, as the apps in the stores have it (mutants share-told,
// anon-told). Another address's session starts with the 16 bytes of its
// process's instance.
func TestShareSessionTellsNoInstance(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rig  func(*testing.T) *nf1Rig
		told int
	}{
		"a share":                           {newShareRig, 0},
		"an address served with no account": {func(t *testing.T) *nf1Rig { r, _ := newNF1AnonRig(t); return r }, 0},
		"an address":                        {func(t *testing.T) *nf1Rig { return newNF1Rig(t, DirectOn, rigMem) }, dataplane.InstanceSize},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := tc.rig(t)
				first, err := r.open(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := nf1.ReadAnswer(first, r.lis.Address()); err != nil {
					t.Fatal(err)
				}
				w, bind := tlsend.Wrap(first)
				ttc, verdict, err := nf1.ClientTLSFramed(t.Context(), w, r.lis.Address())
				if err == nil {
					err = verdict()
				}
				if err != nil {
					t.Fatal(err)
				}
				_ = first.SetReadDeadline(time.Now().Add(time.Second))
				b := make([]byte, 64)
				if n, err := io.ReadFull(ttc, b); n != tc.told || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("the agent's first bytes are %x (%v), want %d bytes and then none", b[:n], err, tc.told)
				}
				_ = bind(ttc).Reset()
			})
		})
	}
}

// TestShareSessionMovesAndFallsBack: a share's session takes a bare path
// layer at its client, and one of StartUntold moves to a direct path and,
// when that dies, comes back relayed though it names no process: every
// byte back once, in order (mutant share-waits-for-it).
func TestShareSessionMovesAndFallsBack(t *testing.T) {
	t.Parallel()
	t.Run("the path layer alone", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settleAtEnd(t)
			r := newShareRig(t)
			first, err := r.open(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := nf1.ReadAnswer(first, r.lis.Address()); err != nil {
				t.Fatal(err)
			}
			w, bind := tlsend.Wrap(first)
			ttc, verdict, err := nf1.ClientTLSFramed(t.Context(), w, r.lis.Address())
			if err == nil {
				err = verdict()
			}
			if err != nil {
				t.Fatal(err)
			}
			c := pathswitch.Client(pathStream{Conn: bind(ttc)}, PathRelayed, pathswitch.Config{})
			echo(t, c, 1<<20, func() {})
			_ = c.Close()
		})
	})
	t.Run("to a direct path and back", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settleAtEnd(t)
			r := newShareRig(t)
			ds, tc := r.handshake(t)
			b := []byte("relayed first") // epoch 0's own bytes
			if _, err := tc.Write(b); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(tc, b); err != nil || string(b) != "relayed first" {
				t.Fatalf("relayed: %q, %v", b, err)
			}
			events := r.run(t, ds, tc)
			echo(t, tc, 4<<20, func() {
				waitPath(t, events, PathDirect)
				p := r.d.nf1Pair(NF1Route{Addr: r.lis.Address()})
				p.mu.Lock()
				_ = p.q.CloseWithError(0, "the direct path dies")
				p.mu.Unlock()
				if e := waitPath(t, events, PathRelayed); e.Reason != ReasonDirectLost {
					t.Fatalf("fallback reason %q", e.Reason)
				}
			})
		})
	})
}

// TestShareWindow is TestNF1AnonWindow for a share's own session, the kind
// both apps open: a sender keeps as little for one whose receiver reads
// nothing, relayed and once it is direct.
func TestShareWindow(t *testing.T) {
	t.Parallel()
	for _, path := range []string{PathRelayed, PathDirect} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newShareRig(t)
				srv, target := net.Pipe()
				r.l.targets.services.dial = func(context.Context, string, string) (net.Conn, error) { return target, nil }
				ds, tc := r.handshake(t)
				if path == PathDirect {
					waitPath(t, r.run(t, ds, tc), PathDirect)
				}
				sendToOneThatReadsNothing(t, srv, tc)
			})
		})
	}
}
