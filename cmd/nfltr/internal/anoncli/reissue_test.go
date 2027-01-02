// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// Relays store
// nothing, so a sender whose relay dies before a receiver joined shares
// again on another relay of the list, and says so; after pairing both
// sides say the share stopped and the one next step.

// TestAllRelaysDead: no listed relay answers: nothing is shared, every
// relay tried is named, and the next step.
func TestAllRelaysDead(t *testing.T) {
	t.Parallel()
	newListServer(t, list(10, rl(3, "127.0.0.1:1", 1), rl(4, "127.0.0.1:2", 1)))
	s := newTerm(t, "", false)
	c := sendCmd([]string{tree(t)}, s.io)
	e := s.err.String()
	if c != 1 || !strings.Contains(e, "could not reach any share relay (tried ") || !strings.Contains(e, "127.0.0.1:1") || !strings.Contains(e, "127.0.0.1:2") ||
		!strings.Contains(e, "; nothing was shared: check the network, then run nfltr send ") || strings.Contains(s.out.String(), "Code:") {
		t.Fatalf("%d %s%s", c, s.out, e)
	}
}

var newCodeRE = regexp.MustCompile(`no longer works; a new code (?:on another relay )?follows\.\n(?s:.*)Code: (\S+)`)

// newCode waits for nfltr send to show the code it reissued.
func newCode(t *testing.T, s *tterm) string {
	t.Helper()
	for deadline := stalltest.NewDeadline(20 * time.Second); !deadline.Passed(); sleepIn(20 * time.Millisecond) {
		if m := newCodeRE.FindStringSubmatch(s.out.String()); m != nil {
			return m[1]
		}
	}
	t.Fatalf("no new code: %s%s", s.out, s.err)
	return ""
}

// TestRelayLostBeforePairing: the sender's relay dies (and comes back
// empty) before the receiver joined: nfltr send shows a new code on
// another relay, the old code does not work, the new one does.
func TestRelayLostBeforePairing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f1 := simTLSRelay(t, "r3.sim", anonshare.DefaultLimits)
		f2 := simTLSRelay(t, "r7.sim", anonshare.DefaultLimits)
		ls := simListServer(t, list(10, simRL(3, f1, 1)))
		src := tree(t)
		s, old, _, sdone := startSend(t, []string{src}, false)
		ls.set(t, list(11, simRL(3, f1, 1000), simRL(7, f2, 1))) // the lost relay is back and heavier: avoided all the same
		restart(f1)
		code := newCode(t, s)
		if !codeAt(code, 7) || !strings.Contains(s.out.String(), "the code "+old+" no longer works; a new code on another relay follows.") {
			t.Fatalf("new code %q: %s", code, s.out)
		}
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), old}, r.io); c != 1 {
			t.Fatalf("the old code worked: %s%s", r.out, r.err)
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

// TestRelayLostBeforePairingOnlyRelay: a list of one relay (as shipped):
// the relay that came back is the only one, so the new code is on it.
func TestRelayLostBeforePairingOnlyRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := simTLSRelay(t, "r3.sim", anonshare.DefaultLimits)
		simListServer(t, list(10, simRL(3, f, 1)))
		s, old, _, sdone := startSend(t, []string{tree(t)}, false)
		restart(f)
		code := newCode(t, s)
		if code == old || !codeAt(code, 3) {
			t.Fatalf("new code %q (old %q)", code, old)
		}
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), code}, r.io); c != 0 {
			t.Fatalf("receive %d: %s%s", c, r.out, r.err)
		}
		if c := wait(t, sdone); c != 0 {
			t.Fatalf("send %d: %s%s", c, s.out, s.err)
		}
	})
}

// A relay at its admission cap (anonshare
// Limits.Sessions) refuses a new open with ErrBusy; nfltr send opens on
// another listed relay, as for one that does not answer. A share over the
// cap (ErrBudget, the same at every relay) is said as it is and no other
// relay is tried (the day budget fails over, below).

// busyLimits are a relay at its cap: every open is ErrBusy.
func busyLimits() anonshare.Limits {
	lim := anonshare.DefaultLimits
	lim.Sessions = 0
	return lim
}

// TestFallbackRelayIsTheRelay: a skipped relay sets FallbackRelay to the
// host of the relay that took the share, nothing more (the apps' words wrap
// it); the first relay taking it leaves both Fallback and FallbackRelay "".
func TestFallbackRelayIsTheRelay(t *testing.T) {
	t.Parallel()
	busy := newFakeRelay(t, busyLimits())
	asked := 0
	busy.Opened = func(int64) { asked++ }
	f := newFakeRelay(t, anonshare.DefaultLimits)
	newListServer(t, list(10, rl(3, busy.Host, 1000), rl(7, f.Host, 1)))
	src := tree(t)
	for skipped := false; !skipped; {
		asked = 0
		o, err := Share(tctx(t), "", []string{src})
		if err != nil {
			t.Fatal(err)
		}
		o.Close()
		skipped = asked > 0
		want := ""
		if skipped {
			want = f.Host
		}
		if o.FallbackRelay != want || (o.Fallback == "") != !skipped {
			t.Fatalf("busy relay asked %d: FallbackRelay %q, want %q (Fallback %q)", asked, o.FallbackRelay, want, o.Fallback)
		}
	}
}

// TestAllRelaysBusy: every listed relay is busy: nothing is shared, every
// relay tried is named, and the next step is to wait, not the network.
func TestAllRelaysBusy(t *testing.T) {
	t.Parallel()
	b1, b2 := newFakeRelay(t, busyLimits()), newFakeRelay(t, busyLimits())
	newListServer(t, list(10, rl(3, b1.Host, 1), rl(4, b2.Host, 1)))
	s := newTerm(t, "", false)
	c := sendCmd([]string{tree(t)}, s.io)
	e := s.err.String()
	if c != 1 || !strings.Contains(e, "no share relay took the share (tried ") || !strings.Contains(e, b1.Host) || !strings.Contains(e, b2.Host) ||
		!strings.Contains(e, "; nothing was shared: try again in a minute: run nfltr send ") || strings.Contains(e, "check the network") || strings.Contains(s.out.String(), "Code:") {
		t.Fatalf("%d %s%s", c, s.out, e)
	}
}

// TestNamedRelayBusy: a relay named with --relay that is busy is not
// replaced; the refusal names the two next steps.
func TestNamedRelayBusy(t *testing.T) {
	t.Parallel()
	b := newFakeRelay(t, busyLimits())
	s := newTerm(t, "", false)
	src := tree(t)
	c := sendCmd([]string{"--relay", b.Host, src}, s.io)
	if e := s.err.String(); c != 1 || !strings.Contains(e, "no free share code right now") ||
		!strings.Contains(e, "; nothing was shared: run nfltr send "+src+" --relay "+b.Host+" again in a minute, or without --relay to use another share relay") {
		t.Fatalf("%d %s%s", c, s.out, e)
	}
}

// TestBudgetDoesNotFailOver: a relay's budget refusal (ErrBudget) is not
// retried on another relay: one open is asked, its sentence is said.
func TestBudgetDoesNotFailOver(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.Cap = 1000
	f1, f2 := newFakeRelay(t, lim), newFakeRelay(t, lim)
	asked := 0
	f1.Opened = func(int64) { asked++ }
	f2.Opened = func(int64) { asked++ }
	newListServer(t, list(10, rl(3, f1.Host, 1), rl(4, f2.Host, 1)))
	big := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(big, make([]byte, 2000), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTerm(t, "", false)
	if c := sendCmd([]string{big}, s.io); c != 1 || asked != 1 || !strings.Contains(s.err.String(), "a share without an account carries at most 1 kB through the relay") {
		t.Fatalf("%d, %d relays asked (want 1): %s%s", c, asked, s.out, s.err)
	}
}

// A relay with no room
// for a new share is skipped for the next listed one, at most once each,
// and nfltr send says which relay it skipped and which it used (whose
// number the code carries). Retryable elsewhere: busy (the relay's
// session cap) and the relay's day budget for this network (each relay
// keeps its own); not: a share over the cap (the same everywhere), the
// rate limit (said as it is), a wrong code (the code names its relay).

// fullRelaySend shares a small file with full (weight 1000) and free
// (weight 1) listed, until full is the one asked first; it checks the
// share opened on free, said so, and arrived.
func fullRelaySend(t *testing.T, lim anonshare.Limits, why string) {
	t.Helper()
	fullRelaySendOn(t, newFakeRelay(t, lim), why)
}

func fullRelaySendOn(t *testing.T, full *anonrelaytest.Relay, why string) {
	t.Helper()
	asked := 0
	full.Opened = func(int64) { asked++ }
	free := newFakeRelay(t, anonshare.DefaultLimits)
	newListServer(t, list(10, rl(3, full.Host, 1000), rl(7, free.Host, 1)))
	src := filepath.Join(t.TempDir(), "a.bin")
	must(t, os.WriteFile(src, make([]byte, 2000), 0o600))
	for asked == 0 {
		s, code, _, sdone := startSend(t, []string{src}, false)
		if !codeAt(code, 7) {
			t.Fatalf("code %q, want one on relay 7: %s%s", code, s.out, s.err)
		}
		said := "nfltr: skipped share relay " + full.Host + " (" + why + "); this share uses share relay " + free.Host + ", which its code names\n"
		if e := s.err.String(); (asked > 0) != strings.Contains(e, said) {
			t.Fatalf("asked %d; stderr %q, want %q only when the full relay was asked", asked, e, said)
		}
		to := t.TempDir()
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", to, code}, r.io); c != 0 {
			t.Fatalf("receive %d: %s%s", c, r.out, r.err)
		}
		if c := wait(t, sdone); c != 0 {
			t.Fatalf("send %d: %s%s", c, s.out, s.err)
		}
	}
}

// TestNotHereNamedRelay: a relay named with --relay that does not carry
// the share: nothing is shared, and the next step is another relay.
func TestNotHereNamedRelay(t *testing.T) {
	t.Parallel()
	f := newFakeRelay(t, anonshare.DefaultLimits)
	f.NotHere.Store(true)
	src := filepath.Join(t.TempDir(), "a.bin")
	must(t, os.WriteFile(src, make([]byte, 10), 0o600))
	s := newTerm(t, "", false)
	if c := sendCmd([]string{"--relay", f.Host, src}, s.io); c != 1 || !strings.Contains(s.err.String(), "nothing was shared: run nfltr send without --relay to use the next listed share relay") {
		t.Fatalf("%d: %s%s", c, s.out, s.err)
	}
}

// TestAllRelaysOverDayBudget: every relay refuses for its day budget:
// nothing is shared, each relay is named once, the next step is the wait.
func TestAllRelaysOverDayBudget(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.DayBytes = 1000
	f1, f2 := newFakeRelay(t, lim), newFakeRelay(t, lim)
	asked := 0
	f1.Opened = func(int64) { asked++ }
	f2.Opened = func(int64) { asked++ }
	newListServer(t, list(10, rl(3, f1.Host, 1), rl(4, f2.Host, 1)))
	src := filepath.Join(t.TempDir(), "a.bin")
	must(t, os.WriteFile(src, make([]byte, 2000), 0o600))
	s := newTerm(t, "", false)
	c := sendCmd([]string{src}, s.io)
	e := s.err.String()
	if c != 1 || asked != 2 || !strings.Contains(e, "no share relay took the share (tried ") || !strings.Contains(e, f1.Host) || !strings.Contains(e, f2.Host) ||
		!strings.Contains(e, "; nothing was shared: run nfltr send "+src+" after that wait") || strings.Contains(e, "check the network") || strings.Contains(s.out.String(), "Code:") {
		t.Fatalf("%d, %d asked: %s%s", c, asked, s.out, e)
	}
}

// TestRateLimitDoesNotFailOver: the rate limit (opens an hour from this
// network) is said as it is: the share that meets it asks one relay.
func TestRateLimitDoesNotFailOver(t *testing.T) {
	t.Parallel()
	lim := anonshare.DefaultLimits
	lim.PerHour = 1
	f1, f2 := newFakeRelay(t, lim), newFakeRelay(t, lim)
	asked := 0
	f1.Opened = func(int64) { asked++ }
	f2.Opened = func(int64) { asked++ }
	newListServer(t, list(10, rl(3, f1.Host, 1), rl(4, f2.Host, 1)))
	src := tree(t)
	for i := 0; ; i++ {
		asked = 0
		o, err := Share(tctx(t), "", []string{src})
		if err == nil {
			o.Close()
			if i > 4 {
				t.Fatal("no rate refusal after 5 shares at relays of 1 an hour")
			}
			continue
		}
		if asked != 1 || !errors.Is(err, anonshare.ErrBudget) || !strings.Contains(err.Error(), "this network started 1 shares in the last hour") {
			t.Fatalf("%d relays asked (want 1): %v", asked, err)
		}
		return
	}
}

// codeAt is whether code's number ends in relay id's two digits (the test
// lists' code_relay_digits).
func codeAt(code string, id int) bool {
	n, _, _ := strings.Cut(code, "-")
	r, _, ok := relaylist.Split(n, 2)
	return ok && r == id
}

// TestFullRelayNextInSameRegion: after a relay in region de refuses for
// room, the next pick is another de relay, even when a relay of another
// region answers the nearness probe first (here the de relay does not
// answer TCP at all; only the pick is checked). No de relay left: the
// nearest other region.
func TestFullRelayNextInSameRegion(t *testing.T) {
	t.Parallel()
	us := httptest.NewServer(http.NotFoundHandler())
	defer us.Close()
	usHost := strings.TrimPrefix(us.URL, "http://")
	far := relaylist.Relay{ID: 5, URL: "https://" + usHost, Region: "us", Weight: 1, Pin: testPin}
	newListServer(t, list(10, far, rl(3, "full.example", 1), rl(4, "127.0.0.1:1", 1)))
	for range 20 {
		if r, ok := pickRelay(tctx(t), map[string]bool{"full.example": true}, "", "de"); !ok || r.ID != 4 {
			t.Fatalf("picked %d %v, want relay 4 (same region as the full relay 3)", r.ID, ok)
		}
	}
	if r, ok := pickRelay(tctx(t), map[string]bool{"full.example": true, "127.0.0.1:1": true}, "", "de"); !ok || r.ID != 5 {
		t.Fatalf("picked %d %v, want relay 5 (no de relay left)", r.ID, ok)
	}
}

// TestAllRelaysNotHere: no listed relay carries the share:
// each is asked once and named, and the next step is later or --relay.
func TestAllRelaysNotHere(t *testing.T) {
	t.Parallel()
	f1, f2 := newFakeRelay(t, anonshare.DefaultLimits), newFakeRelay(t, anonshare.DefaultLimits)
	f1.NotHere.Store(true)
	f2.NotHere.Store(true)
	asked := 0
	f1.Opened = func(int64) { asked++ }
	f2.Opened = func(int64) { asked++ }
	newListServer(t, list(10, rl(3, f1.Host, 1), rl(4, f2.Host, 1)))
	src := filepath.Join(t.TempDir(), "a.bin")
	must(t, os.WriteFile(src, make([]byte, 10), 0o600))
	s := newTerm(t, "", false)
	c := sendCmd([]string{src}, s.io)
	e := s.err.String()
	if c != 1 || asked != 2 || !strings.Contains(e, "no share relay took the share (tried ") || !strings.Contains(e, f1.Host) || !strings.Contains(e, f2.Host) ||
		!strings.Contains(e, "; nothing was shared: run nfltr send "+src+" later, or name a relay that carries it with --relay") || strings.Contains(s.out.String(), "Code:") {
		t.Fatalf("%d, %d asked: %s%s", c, asked, s.out, e)
	}
}
