// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Relays are ephemeral (one may vanish at any time without
// draining). A listed relay that does not answer, or answers nothing for
// openWait, is skipped as one that refuses for room is (ErrNotHere,
// notice 19), and the relay list is fetched again then, not at its TTL:
// the list may already have dropped the relay, or named its replacement.

// sendVia shares tree(t) from the list and receives it: the code must be
// on relay 7, and stderr says the skip.
func sendVia(t *testing.T, skipped, said string) {
	t.Helper()
	src := tree(t)
	s, code, _, sdone := startSend(t, []string{src}, false)
	if !codeAt(code, 7) {
		t.Fatalf("code %q, want one on relay 7: %s%s", code, s.out, s.err)
	}
	if e := s.err.String(); !strings.Contains(e, "nfltr: skipped share relay "+skipped+" ("+said+"); this share uses share relay ") {
		t.Fatalf("stderr %q", e)
	}
	to := t.TempDir()
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--to", to, code}, r.io); c != 0 {
		t.Fatalf("receive %d: %s%s", c, r.out, r.err)
	}
	if c := wait(t, sdone); c != 0 {
		t.Fatalf("send %d: %s%s", c, s.out, s.err)
	}
	same(t, src, filepath.Join(to, "photos"))
}

// TestRelaySilentTimesOut: a listed relay that takes the connection and
// answers nothing is skipped after openWait (kept short here), as one
// that refuses the connection.
func TestRelaySilentTimesOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tenv(t).openWait = 300 * time.Millisecond
		firstListed(t) // the silent relay is tried first, every run (1000:1 odds left 1 run in 1001 skipping nothing)
		f := simTLSRelay(t, "r7.sim", anonshare.DefaultLimits)
		hold := make(chan struct{})
		silent := simTLSRelay(t, "r3.sim", anonshare.DefaultLimits) // the sim relays' one certificate: the pin trusts it
		silent.Seen = func(*http.Request) { <-hold }                // takes each request (past its proof) and answers nothing
		defer close(hold)
		simListServer(t, list(10, simRL(3, silent, 1000), simRL(7, f, 1)))
		sendVia(t, silent.Host, "no answer")
	})
}

// firstListed makes every relay pick draw the first relay left in list
// order (by weight odds alone, a lighter relay listed after is drawn at
// times and the relay a test means to skip is never tried).
func firstListed(t *testing.T) {
	t.Helper()
	tenv(t).pickRnd = func(int) int { return 0 }
}

// TestRelayKilledMidPairing: the share's relay dies (and its address
// comes back empty) while the receiver pairs: the receiver's code fails,
// the sender gets a new code at once on the relay the list, fetched
// again, names now (no TTL passed), and that code works.
func TestRelayKilledMidPairing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f1 := simTLSRelay(t, "r3.sim", anonshare.DefaultLimits)
		f2 := simTLSRelay(t, "r7.sim", anonshare.DefaultLimits)
		ls := simListServer(t, list(10, simRL(3, f1, 1)))
		var once sync.Once
		f1.Seen = func(r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/claim") { // the receiver's carrier: the handshake is next
				once.Do(func() { go restart(f1) })
			}
		}
		src := tree(t)
		s, old, _, sdone := startSend(t, []string{src}, false)
		ls.set(t, list(11, simRL(3, f1, 1000), simRL(7, f2, 1)))
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), old}, r.io); c != 1 {
			t.Fatalf("the code of the killed relay received %d: %s%s", c, r.out, r.err)
		}
		code := newCode(t, s)
		if !codeAt(code, 7) || !strings.Contains(s.out.String(), "the code "+old+" no longer works; a new code on another relay follows.") {
			t.Fatalf("new code %q: %s%s", code, s.out, s.err)
		}
		to := t.TempDir()
		r = newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", to, code}, r.io); c != 0 {
			t.Fatalf("receive %d: %s%s", c, r.out, r.err)
		}
		if c := wait(t, sdone); c != 0 {
			t.Fatalf("send %d: %s%s", c, s.out, s.err)
		}
		same(t, src, filepath.Join(to, "photos"))
	})
}

// TestAllRelaysSilent: the one listed relay answers nothing: nothing is
// shared, and the message says it did not answer in time.
func TestAllRelaysSilent(t *testing.T) {
	t.Parallel()
	tenv(t).openWait = 300 * time.Millisecond
	newFakeRelay(t, anonshare.DefaultLimits) // its pin trusts httptest's one certificate
	hold := make(chan struct{})
	silent := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	defer silent.Close()
	defer close(hold)
	host := strings.TrimPrefix(silent.URL, "https://")
	newListServer(t, list(10, rl(3, host, 1)))
	// Again if the machine stalled: past the connection's own deadline too,
	// that is the one named.
	if err := stalltest.Try(t, func() error {
		s := newTerm(t, "", false)
		c := sendCmd([]string{tree(t)}, s.io)
		if e := s.err.String(); c != 1 || !strings.Contains(e, "nfltr: could not reach any share relay (tried "+host+"; the last: could not reach the relay "+host+" (no answer in 300ms)); nothing was shared: check the network, then run nfltr send ") {
			return fmt.Errorf("%d %s%s", c, s.out, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestUseListNeverFetched: a list set with UseList (a lab's, the
// binding's tests) is not fetched again for a relay that does not answer.
func TestUseListNeverFetched(t *testing.T) {
	t.Parallel()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	tenv(t).listURL = srv.URL
	defer tenv(t).useList(list(10, rl(3, "127.0.0.1:1", 1)))()
	if _, err := Share(tctx(t), "", []string{tree(t)}); !errors.As(err, new(ErrNoRelay)) {
		t.Fatalf("share: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d list fetches, want none", n)
	}
}

// TestRelayGoneWorded: relay-core's anonshare.ErrRelayGone (by its text)
// and the sentences it replaced are ErrRelayGone on both sides; before
// pairing, the sender's reissue line names it without the next step.
func TestRelayGoneWorded(t *testing.T) {
	t.Parallel()
	for _, core := range []string{
		"share ended: the relay went away; send again",
		"the share ended while the connection to the relay was down; ask the sender to share again",
		"the connection to the relay broke and did not come back within a minute; nothing more will arrive; ask the sender to share again (connection refused)",
	} {
		err := sessionErr(errors.New(core), ErrReceiverGone)
		var lost ErrConnLost
		if !errors.As(err, &lost) || !errors.Is(err, ErrRelayGone) {
			t.Fatalf("%q: %v", core, err)
		}
		if e := (ErrRelayLost{"r.test", lost}).Error(); e != "the connection to the relay r.test was lost before a receiver joined (share ended: the relay went away)" {
			t.Fatalf("%q: reissue line %q", core, e)
		}
		if e := recvErr(tctx(t), err, true).Error(); e != "share ended: the relay went away; send again" {
			t.Fatalf("%q: receiver %q", core, e)
		}
	}
	if err := forgotten(anonshare.ErrUsedOrWrong, ErrReceiverGone); !errors.Is(err, ErrRelayGone) {
		t.Fatalf("a token the relay no longer knows: %v", err)
	}
}
