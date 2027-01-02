// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

type activePlay struct{}

func (activePlay) Purchase(_ context.Context, product, _ string) (pluspass.Purchase, error) {
	return pluspass.Purchase{ID: "GPA.test", Product: product, Active: true, Ends: time.Now().Add(30 * 24 * time.Hour)}, nil
}

// spends is a relay's Spender: the issuer, each share id asked recorded;
// down: the issuer does not answer; refuse: the relay refuses every pass
// and asks the issuer nothing.
type spends struct {
	is     pluspass.Spender
	skew   atomic.Int64 // the issuer's clock ahead of time.Now, ns
	mu     sync.Mutex
	shares [][16]byte
	down   bool
	refuse bool
}

func (s *spends) Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (uint64, int64, error) {
	s.mu.Lock()
	s.shares = append(s.shares, share)
	down, refuse := s.down, s.refuse
	s.mu.Unlock()
	if refuse {
		return 0, 0, errors.New("already used, says the relay")
	}
	if down {
		return 0, 0, pluspass.ErrIssuerDown
	}
	return s.is.Spend(ctx, tok, share, relay)
}

func (s *spends) Renew(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry int64) error {
	return s.is.Renew(ctx, tok, share, relay, gen, peer, carry)
}

func (s *spends) End(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error {
	return s.is.End(ctx, tok, share, relay, gen, carried, finished)
}

// hung is a relay that dies right after its spend: the issuer spent the
// pass for the share, the client never hears (its open times out).
type hung struct{ *spends }

func (h hung) Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (uint64, int64, error) {
	if _, _, err := h.spends.Spend(ctx, tok, share, relay); err != nil {
		return 0, 0, err
	}
	sleepIn(time.Second)
	return 0, 0, pluspass.ErrIssuerDown // too late: the client is gone
}

func (s *spends) asked() [][16]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.shares)
}

// issued is a Plus key whose cap is 50 GB, its issuer and n of its passes.
func issued(t *testing.T, n int) (pluspass.Key, *spends, []HeldPass) {
	t.Helper()
	k, err := pluspass.NewSignKey("plus", 1, time.Now().Add(24*time.Hour), 50_000_000_000)
	must(t, err)
	l, _ := pluspass.OpenLedger("")
	is := pluspass.NewIssuer(map[string]pluspass.Store{"play": activePlay{}}, map[string]map[string]string{"play": {"plus_monthly": "plus"}}, l, map[string]int{"plus": 20}, k)
	spent, _ := pluspass.OpenSpent("")
	must(t, is.UseSpent(spent))
	sp := &spends{is: is}
	is.Now = func() time.Time { return time.Now().Add(time.Duration(sp.skew.Load())) }
	blinded, pend, err := pluspass.Request(k.Key, n)
	must(t, err)
	_, sigs, err := is.Issue(tctx(t), "play", "plus_monthly", "tok", k.Key.ID(), blinded)
	must(t, err)
	var ps []HeldPass
	for i, s := range sigs {
		tok, err := pend[i].Finalize(s)
		must(t, err)
		ps = append(ps, HeldPass{Tier: "plus", Expires: k.Key.Expires, Pass: tok})
	}
	return k.Key, sp, ps
}

// linkLab is two listed relays whose free cap is 1 MiB and whose Plus
// key's 50 GB, spending at one issuer (sp): relay 3 (picked first) dies
// right after its spend (hung; openWait is short here), relay 7 takes
// the share; and n passes in the CLI's pass file (a temporary config
// dir). Relay 7. On t's in-memory network (simRelay): call it in t's
// synctest bubble.
func linkLab(t *testing.T, n int) (*anonrelaytest.Relay, *spends) {
	t.Helper()
	lim := anonshare.DefaultLimits
	lim.Cap = 1 << 20
	dead, f := simRelay(t, "r3.sim", lim, nil), simRelay(t, "r7.sim", lim, nil)
	k, sp, ps := issued(t, n)
	for r, s := range map[*anonrelaytest.Relay]pluspass.Spender{dead: hung{sp}, f: sp} {
		v, err := pluspass.NewVerifier([]pluspass.Key{k}, s)
		must(t, err)
		r.RV.Passes = v
	}
	tenv(t).openWait = 300 * time.Millisecond
	firstListed(t) // relay 3 first, every run: by weight alone relay 7 took 1 share in 1001 and nothing failed over
	t.Cleanup(tenv(t).useList(relaylist.List{Seq: 1, Epoch: 1, CodeRelayDigits: 2, Expires: time.Now().Add(time.Hour), PlusKeys: []pluspass.Key{k}, Relays: []relaylist.Relay{
		{ID: 3, URL: "https://" + dead.Host, Region: "de", Weight: 1000},
		{ID: 7, URL: "https://" + f.Host, Region: "de", Weight: 1},
	}}))
	tenv(t).passFile = filepath.Join(t.TempDir(), "plus-passes.json")
	must(t, UpdatePasses(tenv(t).passes(), func([]HeldPass) []HeldPass { return ps }))
	return f, sp
}

// bigFile is 3 MiB: past the free cap, within the Plus key's.
func bigFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "big.bin")
	b := make([]byte, 3<<20)
	_, _ = rand.Read(b)
	must(t, os.WriteFile(p, b, 0o600))
	return p
}

// TestLinkedPassAnyRelay (a pass has no home relay, the
// issuer's holder lease): relay 3 spends the pass and dies before it
// answers; relay 7 is refused (ErrHeld: relay 3 holds the share), so
// nfltr send stops there, keeps the pass and names the re-run. Past the
// lease (pluspass.IssuerLease) the re-run, with relay 3 off the list,
// shares through relay 7 with the same pass: the same share id (derived
// from the pass), taken over.
func TestLinkedPassAnyRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, sp := linkLab(t, 1)
		src := bigFile(t)
		s := newTerm(t, "", false)
		if c := sendCmd([]string{src}, s.io); c != 1 || !strings.Contains(s.err.String(), "nfltr: "+anonshare.ErrHeld.Error()+"; nothing was shared: run nfltr send "+src+" again in two minutes\n") {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
		if n := len(sp.asked()); n != 2 {
			t.Fatalf("%d spends, want 2 (relay 3's, relay 7's held; no other relay): %s", n, s.err)
		}
		if n := len(ReadPasses(tenv(t).passes())); n != 1 {
			t.Fatalf("%d passes left, want the 1 kept", n)
		}
		sp.skew.Store(int64(pluspass.IssuerLease + time.Second))
		t.Cleanup(tenv(t).useList(relaylist.List{Seq: 2, Epoch: 1, CodeRelayDigits: 2, Expires: time.Now().Add(time.Hour), PlusKeys: PlusKeys(tctx(t)), Relays: []relaylist.Relay{
			{ID: 7, URL: "https://" + f.Host, Region: "de", Weight: 1},
		}}))
		s, code, _, sdone := startSend(t, []string{src}, false)
		if !codeAt(code, 7) {
			t.Fatalf("code %s: not at relay 7: %s", code, s.err)
		}
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), code}, r.io); c != 0 {
			t.Fatalf("receive %d: %s%s", c, r.out, r.err)
		}
		if c := wait(t, sdone); c != 0 {
			t.Fatalf("send %d: %s%s", c, s.out, s.err)
		}
		if n := len(ReadPasses(tenv(t).passes())); n != 0 {
			t.Fatalf("%d passes left, want 0", n)
		}
		asked := sp.asked()
		if len(asked) != 3 {
			t.Fatalf("%d spends, want 3: %s", len(asked), s.err)
		}
		for _, sh := range asked {
			if sh != asked[0] {
				t.Fatalf("share ids %x: one pass, one id", asked)
			}
		}
		if _, err := (&filePasses{file: tenv(t).passes()}).Take(tctx(t), "t"); err == nil || !strings.Contains(err.Error(), "no linked Plus pass is left; link this computer again") {
			t.Fatalf("no pass left: %v", err)
		}
	})
}

// TestShareIDFromPass: a share's id at the issuer is its pass's, one for
// the pass's life (a re-run after its relay died is a takeover, not a
// second spend: ErrSpent), and another pass's differs.
func TestShareIDFromPass(t *testing.T) {
	t.Parallel()
	a, b := []byte("pass a"), []byte("pass b")
	h := sha256.Sum256(append([]byte("nfltr plus share id\x00"), a...))
	if ShareID(a) != [16]byte(h[:16]) || ShareID(a) != ShareID(a) || ShareID(a) == ShareID(b) {
		t.Fatalf("ShareID %x, want %x, one a pass", ShareID(a), h[:16])
	}
}

// TestIssuerDownKeepsPass: the issuer does not answer the relay's spend:
// nothing is shared, no other relay is tried (the same issuer), nfltr
// send says so with the next step, and the pass is kept.
func TestIssuerDownKeepsPass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, sp := linkLab(t, 1)
		sp.down = true
		s := newTerm(t, "", false)
		if c := sendCmd([]string{bigFile(t)}, s.io); c != 1 || !strings.Contains(s.err.String(), "nfltr: the Plus pass issuer did not answer, so the share did not open and the pass was kept: share again in a minute (or share without a pass, at the free cap)\n") {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
		if n := len(sp.asked()); n != 1 {
			t.Fatalf("%d spends asked, want 1 (no other relay)", n)
		}
		if n := len(ReadPasses(tenv(t).passes())); n != 1 {
			t.Fatalf("%d passes left, want the 1 kept", n)
		}
	})
}

// TestHeldPassOldFile: a pass file of an older nfltr (each pass with its
// home relay) still reads; the relay is ignored.
func TestHeldPassOldFile(t *testing.T) {
	t.Parallel()
	f := filepath.Join(t.TempDir(), "plus-passes.json")
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	must(t, os.WriteFile(f, []byte(`[{"relay":7,"tier":"plus","expires":"`+exp+`","pass":"AQI="}]`), 0o600))
	if ps := ReadPasses(f); len(ps) != 1 || ps[0].Tier != "plus" || string(ps[0].Pass) != "\x01\x02" {
		t.Fatalf("%+v", ps)
	}
}

// TestPassLinkNotAsFiles: a share naming the pass link's file among
// others is no pass link: nfltr receive declines it, keeps no pass and
// writes no file.
func TestPassLinkNotAsFiles(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := linkLab(t, 1)
		host := f.Host
		must(t, os.Remove(tenv(t).passes()))
		src := t.TempDir()
		for _, n := range []string{PassLinkName, "a.txt"} {
			must(t, os.WriteFile(filepath.Join(src, n), []byte("[]"), 0o600))
		}
		s, code, _, sdone := startSend(t, []string{"--relay", host, filepath.Join(src, PassLinkName), filepath.Join(src, "a.txt")}, false)
		r := newTerm(t, "", false)
		to := t.TempDir()
		if c := receiveCmd([]string{"--yes", "--relay", host, "--to", to, code}, r.io); c == 0 || !strings.Contains(r.err.String(), "Link a computer") {
			t.Fatalf("receive %d: %s%s", c, r.out, r.err)
		}
		if c := wait(t, sdone); c == 0 {
			t.Fatalf("send delivered: %s", s.out)
		}
		if es, _ := os.ReadDir(to); len(es) != 0 || ReadPasses(tenv(t).passes()) != nil {
			t.Fatalf("landed %v, passes %v", es, ReadPasses(tenv(t).passes()))
		}
	})
}
