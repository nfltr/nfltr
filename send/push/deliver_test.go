// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
)

// linkInbox is an inbox behind a link, one receive a session: what a cut one
// left is on its disk for the next.
type linkInbox struct {
	t       *testing.T
	dir     string
	receipt func(m xfer.Manifest) *xfer.Receipt
	all     sync.WaitGroup
	dials   int
	dial    func(try int) error // the network's word on each open (nil: it opens)
	cut     int64               // the first session's bytes to it before it is cut (0: none)
}

func (l *linkInbox) open(context.Context) (Conn, error) {
	l.dials++
	if l.dial != nil {
		if err := l.dial(l.dials); err != nil {
			return nil, err
		}
	}
	a, b := net.Pipe()
	l.all.Go(func() {
		defer b.Close() //nolint:errcheck
		if _, err := b.Write([]byte(RecvHello)); err != nil {
			return
		}
		if _, err := ReadTransfer(b); err != nil {
			return
		}
		var m xfer.Manifest
		_, _ = xfer.ReceiveFrom(context.Background(), cpPipe{b}, xfer.Receiving{Dir: l.dir, K: 1,
			Manifest:  func(x xfer.Manifest) { m = x },
			Committed: func(a *xfer.Answer, _ []string) { a.Receipt = l.receipt(m) }})
	})
	if l.cut > 0 && l.dials == 1 {
		return &cutPipe{cpPipe{a}, int(l.cut)}, nil
	}
	return cpPipe{a}, nil
}

// TestDeliver: an outage in the middle is waited out, and one before the
// start is not waited out for long; an end says which it was.
func TestDeliver(t *testing.T) {
	t.Parallel()
	down := &nfnet.Error{Code: nfnet.CodeUnreachable, Message: "no network"}
	away := &nfnet.Error{Code: nfnet.CodeNotFound, Message: "nothing serves it"}
	good := func(m xfer.Manifest) *xfer.Receipt { return &xfer.Receipt{ID: "0011aabb", Hash: m.Hash()} }
	for name, c := range map[string]struct {
		dial    func(at time.Duration, try int) error
		cut     int64
		receipt func(xfer.Manifest) *xfer.Receipt
		ends    func(error) bool // nil: delivered
		dials   int              // 0: any number
		within  time.Duration
	}{
		"at once": {dials: 1, within: time.Second},
		"no network for 100 s in the middle": {cut: 1 << 20, dial: func(at time.Duration, try int) error {
			if try > 1 && at < 100*time.Second {
				return down
			}
			return nil
		}, within: 110 * time.Second},
		"the machine starts again in the middle": {cut: 1 << 20, dial: func(at time.Duration, try int) error {
			if try > 1 && at < 40*time.Second {
				return away
			}
			return nil
		}, within: 50 * time.Second},
		"no network at all": {dial: func(time.Duration, int) error { return down }, within: StartWait + 10*time.Second,
			ends: func(err error) bool { c, ok := errors.AsType[*CutError](err); return ok && !c.Began && !c.Landed }},
		"the machine is off": {dial: func(time.Duration, int) error { return away }, dials: 1, within: time.Second,
			ends: func(err error) bool { return errors.Is(err, ErrAway) }},
		"the machine goes off in the middle": {cut: 1 << 20, dial: func(_ time.Duration, try int) error {
			if try > 1 {
				return away
			}
			return nil
		}, within: AwayWait + 10*time.Second,
			ends: func(err error) bool { return errors.Is(err, ErrAway) && !errors.As(err, new(*CutError)) }},
		"no network from the middle on": {cut: 1 << 20, dial: func(_ time.Duration, try int) error {
			if try > 1 {
				return down
			}
			return nil
		}, within: Outage + 10*time.Second,
			ends: func(err error) bool { c, ok := errors.AsType[*CutError](err); return ok && c.Began && !c.Landed }},
		"another key": {dial: func(time.Duration, int) error {
			return &nfnet.Error{Code: nfnet.CodeE2EEPinMismatch, Message: "another"}
		}, dials: 1, within: time.Second,
			ends: func(err error) bool { return nfnet.CodeOf(err) == nfnet.CodeE2EEPinMismatch }},
		"no receipt": {receipt: func(xfer.Manifest) *xfer.Receipt { return nil }, within: time.Second,
			ends: func(err error) bool { return errors.Is(err, ErrNoReceipt) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				src, want := endSource(t, 3<<20)
				l := &linkInbox{t: t, dir: t.TempDir(), receipt: c.receipt, cut: c.cut}
				if l.receipt == nil {
					l.receipt = good
				}
				began := time.Now()
				if c.dial != nil {
					l.dial = func(try int) error { return c.dial(time.Since(began), try) }
				}
				var held []int64
				got, err := Grant{Address: anInbox(t), Secret: NewSecret()}.Deliver(t.Context(), src, Delivery{Dial: l.open, Progress: func(n int64) { held = append(held, n) }})
				if took := time.Since(began); took > c.within {
					t.Errorf("it ended after %v, want within %v", took, c.within)
				}
				l.all.Wait()
				if c.dials != 0 && l.dials != c.dials {
					t.Errorf("%d opens, want %d", l.dials, c.dials)
				}
				if c.ends != nil {
					if err == nil || !c.ends(err) {
						t.Errorf("it ended with %v (%T)", err, err)
					}
					return
				}
				if err != nil || got.Receipt.ID != "0011aabb" || got.Bytes != 3<<20 {
					t.Fatalf("%+v, %v", got, err)
				}
				if len(held) == 0 || held[len(held)-1] != 3<<20 {
					t.Errorf("progress %d", held)
				}
				in, err := os.ReadFile(filepath.Join(l.dir, src.Manifest.Entries[0].Path))
				if err != nil || !bytes.Equal(in, want) {
					t.Errorf("it did not land whole: %v", err)
				}
			})
		})
	}
}

// A sender's secret never prints itself.
func TestSecretPrintsNoByte(t *testing.T) {
	t.Parallel()
	s := NewSecret()
	if len(s) != 32 || s.String() != "(secret)" || s.GoString() != "(secret)" {
		t.Errorf("%d bytes, %s, %#v", len(s), s, s)
	}
}
