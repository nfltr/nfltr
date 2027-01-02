// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The version of the root's rules and members a checkpoint names
// (relay spec/rootheld/RulesFloor.tla) against a relay that signs, with its
// own key, that nothing changed.

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// checkpoint gives h's verifier the root's checkpoint at at that names n.
func (h *hostedOrg) checkpoint(t *testing.T, at time.Time, n orglog.Numbers) {
	t.Helper()
	line, err := orglog.SignCheckpoint(h.root, orglog.NewCheckpoint(h.vlog.log, nil, n, at.Truncate(time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.ver.TakeCheckpoint(line, at); !ok || err != nil {
		t.Fatalf("checkpoint not taken: %v %v", ok, err)
	}
}

// lie gives h's verifier the relay's stamp at at that names version n as the
// newest.
func (h *hostedOrg) lie(t *testing.T, at time.Time, n int64) {
	t.Helper()
	was := h.n
	h.n = n
	h.stamp(t, t0, at)
	h.n = was
}

// atT0 runs f in a bubble whose clock stands at the fixtures' t0.
func atT0(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(t0))
		f(t)
	})
}

// lying is a hosted organisation whose version 2 lets s use a's pg, under a
// checkpoint of `at` (which names it) alone.
func lying(t *testing.T) (*hostedOrg, time.Time) {
	t.Helper()
	h, _ := ruled(t)
	at := t0.Add(2 * time.Minute)
	h.checkpoint(t, at, orglog.Numbers{Rules: 1, Version: h.n})
	h.takeVersion(t, h.version(t, at))
	return h, at
}

// older-rules: the root removed the rule, and the relay keeps that version
// back and stamps the one before as the newest. The next checkpoint names
// the removal's version: no stamp brings the older one back.
func TestAFalseStampEndsWithTheNextCheckpoint(t *testing.T) {
	t.Parallel()
	atT0(t, func(t *testing.T) {
		h, at := lying(t)
		held := h.n
		h.rules(t, 2, false)
		next := h.version(t, at)
		h.lie(t, at, held)
		if err := h.admits(t, &orgid.Rules{}, at); err != nil {
			t.Fatalf("before a checkpoint names the removal, the lie holds (the remaining limit): %v", err)
		}
		now := at.Add(orglog.CheckpointRenew)
		h.lie(t, now, held)
		h.checkpoint(t, now, orglog.Numbers{Rules: 2, Version: h.n})
		for _, d := range []time.Duration{time.Second, time.Hour} {
			h.lie(t, now.Add(d), held)
			refusedFor(t, h.admits(t, &orgid.Rules{}, now.Add(d)), "holds only")
			c := h.renew(t, h.delegate, h.s, now, now.Add(2*time.Hour))
			if _, err := h.ver.Check(c, nil, orgid.Peer{}, now.Add(d)); err == nil {
				t.Fatal("a member admitted by a member list the root replaced")
			}
		}
		h.takeVersion(t, next)
		refusedFor(t, h.admits(t, &orgid.Rules{}, now.Add(time.Hour)), "no access rule lets s use a/pg")
	})
}

// A relay that keeps the next checkpoint back too: the older rules end with
// the last checkpoint that did not name the removal, at most its life (7
// days) after it (RulesFloor.tla Bound).
func TestAFalseStampAndAWithheldCheckpointEndInSevenDays(t *testing.T) {
	t.Parallel()
	atT0(t, func(t *testing.T) {
		h, at := lying(t)
		h.takeVersion(t, h.version(t, at.Add(time.Hour))) // whose own 7 days end after the checkpoint's
		h.rules(t, 2, false)
		h.version(t, at) // kept back
		end := at.Add(orglog.MaxCheckpointLife)
		last := end.Add(-2 * time.Second)
		h.lie(t, last, h.n-1)
		if h.ver.VersionBehind() {
			t.Fatal("the machine cannot know yet")
		}
		h.lie(t, end, h.n-1)
		refusedFor(t, h.admits(t, &orgid.Rules{}, end), "lapsed")
	})
}

// word-is-floor, signs-the-word: a false high number of the relay's is in no
// checkpoint a member signs, and keeps no honest version out.
func TestAFalseHighStampRaisesNothing(t *testing.T) {
	t.Parallel()
	atT0(t, func(t *testing.T) {
		h, at := lying(t)
		want := h.ver.Newest()
		h.lie(t, at, 1<<60)
		if got := h.ver.Newest(); got != want {
			t.Fatalf("a stamp raised the newest to %+v, from %+v", got, want)
		}
		line, err := h.ver.SignCheckpoint(h.root, at)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := orglog.ParseCheckpoint(line); err != nil || c.Numbers != want {
			t.Fatalf("the checkpoint names %+v (%v), want %+v", c, err, want)
		}
		h.stamp(t, t0, at.Add(time.Minute))
		if err := h.admits(t, &orgid.Rules{}, at.Add(time.Minute)); err != nil {
			t.Fatalf("after an honest stamp: %v", err)
		}
	})
}

// An older version is not taken once a newer one was shown, also by a
// machine that holds none.
func TestAnOlderVersionIsNotTaken(t *testing.T) {
	t.Parallel()
	atT0(t, func(t *testing.T) {
		h, at := lying(t)
		older := h.version(t, at)
		h.checkpoint(t, at.Add(time.Second), orglog.Numbers{Version: h.n + 1})
		if took, err := h.ver.TakeDelegation(older); took || err == nil {
			t.Fatalf("took %v, %v", took, err)
		} else {
			refusedFor(t, err, "holds only")
		}
		h.takeVersion(t, h.version(t, at))
		if h.ver.VersionBehind() {
			t.Fatal("behind the version it was just given")
		}
	})
}
