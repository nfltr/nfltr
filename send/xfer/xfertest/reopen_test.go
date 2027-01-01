// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfertest_test

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

// reopened receives a file of 16 chunks (one piece: one session at a
// time) with K 4 over sessions the nth of which wrap(n, ...) makes, and
// returns the receive's result, what each session sent, the bytes the
// receive wrote in all and those it had written when each session opened.
func reopened(t *testing.T, wrap func(n int, x *xfertest.Conn) xfer.Session) (a xfer.Answer, err error, served []xfertest.Served, wrote int64, at []int64, same bool) {
	t.Helper()
	src := offer(t, 1, 16*xferChunk)
	dst := t.TempDir()
	snd := &xfertest.Sender{Source: source(t, src)}
	var written atomic.Int64
	open := func(ctx context.Context) (xfer.Session, error) { // one piece: the calls never overlap
		c, err := snd.Open(ctx)
		if err != nil {
			return nil, err
		}
		at = append(at, written.Load())
		return wrap(len(at), c.(*xfertest.Conn)), nil
	}
	f, _ := open(ctx(t))
	a, err = xfer.ReceiveFrom(ctx(t), f, xfer.Receiving{Dir: dst, K: 4, Open: open, Progress: func(w int64) { written.Store(w) }})
	served = snd.Wait()
	return a, err, served, written.Load(), at, digest(t, src) == digest(t, filepath.Join(dst, "offer"))
}

// A transfer of one piece (a share under 64 MiB) runs on one session. One
// that ends in a plain error (the relay reset it, or restarted) is opened
// again and the transfer resumes from what the receiver holds verified:
// the new session sends exactly the rest, no chunk is written twice. It
// was never reopened: the failures a receive allows were counted in its
// sessions at once, one for a transfer of one piece (spec Stripe.tla
// Patient, mutant budget-per-piece).
func TestOnePieceTransferResumesAfterAReset(t *testing.T) {
	t.Parallel()
	for name, n := range map[string]int{"mid-file": 8 * xferChunk, "before its first chunk": xferChunk / 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, err, served, wrote, at, same := reopened(t, func(k int, x *xfertest.Conn) xfer.Session {
					if k == 1 {
						return session{cutAfter(x, n), x}
					}
					return x
				})
				if err != nil || !a.OK {
					t.Fatalf("receive %+v, %v: want the reset session reopened", a, err)
				}
				if len(served) != 2 || served[1].Sent != 16*xferChunk-at[1] || wrote != 16*xferChunk {
					t.Fatalf("sessions %+v, %d written (%d when the second opened): want the second to send the rest only, each chunk written once", served, wrote, at[1])
				}
				if n > xferChunk && at[1] < 4*xferChunk {
					t.Fatalf("%d bytes held at the reopen: want what the first session verified", at[1])
				}
				if !same {
					t.Fatal("differs from the source")
				}
			})
		})
	}
}

// A reopened session whose opening exchange breaks part way (cut inside
// the manifest) is a failed session like any other: the next is opened
// and the transfer commits. It ended the receive, after a reset session
// and after one whose path went away alike.
func TestReopenThatBreaksPartWayIsOpenedAgain(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]func(x *xfertest.Conn) xfer.Session{
		"after a reset": func(x *xfertest.Conn) xfer.Session { return session{cutAfter(x, 8*xferChunk), x} },
		"after a move":  func(x *xfertest.Conn) xfer.Session { return session{&moved{cutAfter(x, 8*xferChunk)}, x} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, err, served, wrote, at, same := reopened(t, func(k int, x *xfertest.Conn) xfer.Session {
					switch k {
					case 1:
						return first(x)
					case 2:
						return session{cutAfter(x, 10), x} // inside its manifest
					}
					return x
				})
				if err != nil || !a.OK {
					t.Fatalf("receive %+v, %v: want a session after the broken open", a, err)
				}
				if len(served) != 3 || served[1].Sent != 0 || served[2].Sent != 16*xferChunk-at[2] || wrote != 16*xferChunk {
					t.Fatalf("sessions %+v, %d written (%d when the third opened): want the third to send the rest only, each chunk written once", served, wrote, at[2])
				}
				if !same {
					t.Fatal("differs from the source")
				}
			})
		})
	}
}

// A peer whose every session fails before a chunk is written is not tried
// for ever: a receive of one piece ends after K failed sessions in a row,
// its stage kept.
func TestOnePieceTransferEndsAfterKFailuresInARow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, err, served, wrote, _, _ := reopened(t, func(k int, x *xfertest.Conn) xfer.Session {
			if k%2 == 0 {
				return session{cutAfter(x, 10), x} // inside its manifest
			}
			return session{cutAfter(x, xferChunk/2), x} // inside its first chunk
		})
		if err == nil || a.OK {
			t.Fatalf("receive %+v, %v: want it to fail", a, err)
		}
		if len(served) != 4 || wrote != 0 {
			t.Fatalf("%d sessions, %d written: want the receive to end after K (4) failures in a row", len(served), wrote)
		}
	})
}
