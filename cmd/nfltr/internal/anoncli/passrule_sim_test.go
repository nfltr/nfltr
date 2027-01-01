// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// The Plus pass rule at the client: a pass is used up by a transfer the
// relay carried to its end, and by nothing less.

// passLab is newDirectLab whose relay carries free shares no more, so every
// share needs one of the two passes of its counted.
func passLab(t *testing.T, size int) (*directLab, *counted, *spends) {
	t.Helper()
	d := newDirectLab(t, sharelab.Direct, size, 512<<10)
	k, sp, held := issued(t, 2)
	v, err := pluspass.NewVerifier([]pluspass.Key{k}, sp)
	must(t, err)
	d.HomeRV.Passes = v
	d.HomeRV.SetFreeRelayPaused(true)
	c := &counted{held: held}
	d.send = WithPasses(WithMaxShare(d.send, k.Cap), c)
	return d, c, sp
}

// TestPassGivenBackAfterADirectTransfer: the share took a pass to open and
// its file went directly: the pass is back, as it was.
func TestPassGivenBackAfterADirectTransfer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, c, _ := passLab(t, 16<<20)
		in, done := d.start(t, d.send)
		if !in.Offer.Plus {
			t.Error("the offer does not ask what came by the relay")
		}
		_, rerr := in.Accept(d.recv, d.dir, nil)
		d.arrived(t, rerr, <-done)
		if c.taken != 1 || c.back != 1 || c.used != 0 || len(c.held) != 2 || c.held[1].For != "" || c.held[1].Arrived != 0 {
			t.Fatalf("taken %d, back %d, used up %d, held %+v; want it back as it was", c.taken, c.back, c.used, c.held)
		}
	})
}

// TestPassOutlivesAFailedTransfer: a relayed transfer cancelled after its
// first file arrived gives its pass back, which notes that file; its next
// try uses the same pass, and one that finishes uses it up. Another
// transfer meanwhile takes another pass once the first counts.
func TestPassOutlivesAFailedTransfer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, c, sp := passLab(t, 3<<20)
		d.CutDirect()
		dir := t.TempDir()
		first, second := make([]byte, 3<<20), make([]byte, 16<<20)
		_, _ = rand.Read(first)
		_, _ = rand.Read(second)
		must(t, os.WriteFile(filepath.Join(dir, "a.bin"), first, 0o600))
		must(t, os.WriteFile(filepath.Join(dir, "b.bin"), second, 0o600))
		d.src = dir

		ctx, cancel := context.WithCancel(d.send)
		defer cancel()
		in, done := d.start(t, ctx)
		_, rerr := in.Accept(d.recv, d.dir, func(n int64) {
			if n > 14<<20 {
				cancel()
			}
		})
		if serr := <-done; rerr == nil || serr == nil {
			t.Fatalf("accept %v, run %v: want it cancelled", rerr, serr)
		}
		if c.back != 1 || c.used != 0 || len(c.held) != 2 || c.held[1].Arrived != int64(len(first)) || c.held[1].For == "" {
			t.Fatalf("back %d, used up %d, held %+v; want the pass back, noting the one file of %d bytes", c.back, c.used, c.held, len(first))
		}
		c.held[1].Arrived = MaxShare + 1 // as if that file had been one of more than the free plan carries
		if p := PickPass(c.held, "", "another", false, nil); p == nil || string(p.Pass) != string(c.held[0].Pass) {
			t.Fatalf("another transfer takes %+v", p)
		}
		if p := PickPass(c.held[1:], "", "another", false, nil); p != nil {
			t.Fatal("another transfer takes a pass that counts for the first")
		}

		in, done = d.start(t, d.send)
		_, rerr = in.Accept(d.recv, d.dir, nil)
		if serr := <-done; rerr != nil || serr != nil {
			t.Fatalf("again: accept %v, run %v", rerr, serr)
		}
		if asked := sp.asked(); c.used != 1 || c.back != 1 || len(c.held) != 1 || asked[0] != asked[len(asked)-1] {
			t.Fatalf("used up %d, back %d, held %d, asked for %x; want the same pass used up", c.used, c.back, len(c.held), asked)
		}
	})
}

// TestPassOfARunThatDied: a run that dies with its pass leaves it in the
// file, for its next run; until then no other run is given it.
func TestPassOfARunThatDied(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "plus-passes.json")
	must(t, UpdatePasses(file, func([]HeldPass) []HeldPass {
		return []HeldPass{{Tier: "plus", Expires: time.Now().Add(time.Hour), Pass: []byte("p")}}
	}))
	a, b := &filePasses{file: file}, &filePasses{file: file}
	p, err := a.Take(t.Context(), "t")
	must(t, err)
	if q, err := b.Take(t.Context(), "t"); q != nil || err == nil {
		t.Fatalf("a pass in use was given out again: %+v", q)
	}
	p.release() // what the system does as the process ends
	q, err := b.Take(t.Context(), "t")
	if err != nil || string(q.Pass) != "p" {
		t.Fatalf("after the run died: %+v, %v", q, err)
	}
	b.Drop(q)
	if left := ReadPasses(file); len(left) != 0 {
		t.Fatalf("used up, still held: %+v", left)
	}
	if _, err := os.Stat(b.lock(*q)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("its lock is left: %v", err)
	}
}

// TestOverTheFreeCapWithPlus: a file past what the free plan carries and
// within the Plus cap takes a pass before it opens, and the relay carries
// it; with none to be had it goes only directly, and says so.
func TestOverTheFreeCapWithPlus(t *testing.T) {
	t.Parallel()
	for name, held := range map[string]bool{"with a pass": true, "without": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d, c, _ := passLab(t, 3<<20)
				d.HomeRV.SetFreeRelayPaused(false)
				d.envs[sharelab.Sender].freeShare = 1 << 20
				if held {
					d.CutDirect()
				} else {
					c.held = nil
				}
				in, done := d.start(t, d.send)
				if (in.Offer.Direct == 0) != held {
					t.Errorf("only directly from %d bytes on, with a pass %v", in.Offer.Direct, held)
				}
				_, rerr := in.Accept(d.recv, d.dir, nil)
				d.arrived(t, rerr, <-done)
				if want := map[bool]int{true: 1}[held]; c.used != want {
					t.Errorf("%d passes used up, want %d", c.used, want)
				}
			})
		})
	}
}
