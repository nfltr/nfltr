// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
)

// openFDs counts the process's open file descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	d := "/proc/self/fd"
	if _, err := os.Stat(d); err != nil {
		d = "/dev/fd" // macOS
	}
	es, err := os.ReadDir(d)
	check(t, err)
	return len(es)
}

// pullSeen tells when the issuer's round reads its requests (its
// directory watcher is up by then).
type pullSeen struct {
	Mailbox
	seen chan struct{}
}

func (p pullSeen) Pull(ctx context.Context, box string, after uint64, max int, wait time.Duration) ([]mailboxmsg.Envelope, string, error) {
	select {
	case p.seen <- struct{}{}:
	default:
	}
	return p.Mailbox.Pull(ctx, box, after, max, wait)
}

// An issuer started and stopped again and again (nfltr up's restarts)
// gives back every descriptor it opened: fsnotify v1.9's kqueue Close
// kept one per watched file (dir and each file in it) open on macOS.
func TestIssuerStartStopLeaksNoFDs(t *testing.T) {
	clk := &clock{t: time.Now().Truncate(time.Second)}
	o := newOrg(t, clk.Now())
	mb := pullSeen{newRelay(), make(chan struct{}, 1)}
	cycle := func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Service{Mailbox: mb, Dir: o.dir, Logger: quiet(), Now: clk.Now, Wait: 50 * time.Millisecond}.Run(ctx)
		}()
		select {
		case <-mb.seen:
		case err := <-done:
			t.Fatalf("issuer stopped before it served: %v", err)
		case <-stalltest.After(hang):
			t.Fatal("issuer never read its requests")
		}
		cancel()
		<-done
	}
	cycle()
	base := openFDs(t)
	const n = 20
	for range n {
		cycle()
	}
	if got := openFDs(t); got > base+2 {
		t.Fatalf("%d open descriptors after %d issuer start/stops, %d before", got, n, base)
	}
}
