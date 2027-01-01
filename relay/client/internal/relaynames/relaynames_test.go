// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaynames

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const relay = "relay.example:443"

// lab is a name server that answers after half a second.
type lab struct {
	*Names
	mu     sync.Mutex
	asked  int
	answer []string
	err    error
	from   string
}

func newLab(answer ...string) *lab {
	synctest.Wait() // in a bubble only: its time is the bubble's
	l := &lab{answer: answer, from: "10.0.0.1"}
	l.Names = New(func(ctx context.Context, host string) ([]netip.Addr, error) {
		l.mu.Lock()
		l.asked++
		var as []netip.Addr
		for _, a := range l.answer {
			as = append(as, netip.MustParseAddr(a))
		}
		err := l.err
		l.mu.Unlock()
		select {
		case <-time.After(500 * time.Millisecond):
			return as, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	l.route = func(netip.Addr, int) string { return l.from }
	return l
}

// pass lets d of the bubble's time go by.
func pass(d time.Duration) {
	synctest.Wait()
	time.Sleep(d)
}

// want resolves name and checks the address and the lookups so far.
func (l *lab) want(t *testing.T, when, name, addr string, asked int) {
	t.Helper()
	at, err := l.Resolve(t.Context(), name)
	if err != nil || at.String() != addr {
		t.Errorf("%s: %v, %v; want %s", when, at, err, addr)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.asked != asked {
		t.Errorf("%s: %d lookups, want %d", when, l.asked, asked)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(t *testing.T){
		"one lookup for a start's connections": func(t *testing.T) {
			l := newLab("2001:db8::1", "192.0.2.1")
			at := time.Now()
			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() { l.want(t, "at once", relay, "192.0.2.1:443", 1) })
			}
			wg.Wait()
			l.want(t, "later, another port", "Relay.Example:8443", "192.0.2.1:8443", 1)
			if d := time.Since(at); d != 500*time.Millisecond {
				t.Errorf("took %v, want one lookup's 500ms", d)
			}
		},
		"another name is another lookup": func(t *testing.T) {
			l := newLab("192.0.2.1")
			l.want(t, "the first", relay, "192.0.2.1:443", 1)
			l.want(t, "the other", "other.example:443", "192.0.2.1:443", 2)
		},
		"a failed address is left out, and after the last one the name is looked up": func(t *testing.T) {
			l := newLab("192.0.2.1", "192.0.2.2")
			l.want(t, "the first", relay, "192.0.2.1:443", 1)
			l.Failed(relay, netip.MustParseAddrPort("192.0.2.1:443"))
			l.want(t, "the next", relay, "192.0.2.2:443", 1)
			l.Failed(relay, netip.MustParseAddrPort("192.0.2.1:443")) // a second connection's, to the same one
			l.want(t, "the next again", relay, "192.0.2.2:443", 1)
			l.Failed(relay, netip.MustParseAddrPort("192.0.2.2:443"))
			l.want(t, "all failed", relay, "192.0.2.1:443", 2)
		},
		"a changed network looks up again": func(t *testing.T) {
			l := newLab("192.0.2.1")
			l.want(t, "the first", relay, "192.0.2.1:443", 1)
			l.answer, l.from = []string{"192.0.2.9"}, "172.16.0.1"
			l.want(t, "another local address", relay, "192.0.2.9:443", 2)
			l.Forget()
			l.want(t, "forgotten", relay, "192.0.2.9:443", 3)
		},
		"an answer ends after a minute": func(t *testing.T) {
			l := newLab("192.0.2.1")
			l.want(t, "the first", relay, "192.0.2.1:443", 1)
			pass(kept - time.Second)
			l.want(t, "just before", relay, "192.0.2.1:443", 1)
			pass(time.Second)
			l.want(t, "after", relay, "192.0.2.1:443", 2)
		},
		"a relay that left the list is asked no more": func(t *testing.T) {
			l := newLab("192.0.2.1", "192.0.2.2")
			l.want(t, "the first", relay, "192.0.2.1:443", 1)
			l.answer = []string{"192.0.2.2", "192.0.2.3"}
			pass(kept)
			l.want(t, "it left", relay, "192.0.2.2:443", 2)
			l.Failed(relay, netip.MustParseAddrPort("192.0.2.2:443"))
			l.want(t, "the next", relay, "192.0.2.3:443", 2)
			l.Failed(relay, netip.MustParseAddrPort("192.0.2.3:443"))
			l.want(t, "all failed", relay, "192.0.2.2:443", 3)
		},
		"an error is not kept": func(t *testing.T) {
			l := newLab()
			l.err = errors.New("no name server")
			if _, err := l.Resolve(t.Context(), relay); !errors.Is(err, l.err) {
				t.Errorf("err %v, want the lookup's", err)
			}
			l.err = nil
			if at, err := l.Resolve(t.Context(), relay); err == nil {
				t.Errorf("an empty answer gave %v", at)
			}
			l.answer = []string{"192.0.2.1"}
			l.want(t, "the name server is back", relay, "192.0.2.1:443", 3)
		},
		"a caller that gives up leaves the others' lookup": func(t *testing.T) {
			l := newLab("192.0.2.1")
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			if _, err := l.Resolve(ctx, relay); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err %v, want the caller's own end", err)
			}
			l.want(t, "the next caller", relay, "192.0.2.1:443", 1)
		},
		"an address needs no lookup": func(t *testing.T) {
			l := newLab()
			l.want(t, "IPv4", "192.0.2.7:443", "192.0.2.7:443", 0)
			l.want(t, "IPv6", "[2001:db8::7]:443", "[2001:db8::7]:443", 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, f)
		})
	}
}
