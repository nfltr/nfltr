// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// A Plus pass is money: a share the person started uses at most one, and
// a relay that refuses it or drops the share costs none beyond it.

// onlyRelay makes f, as id, the one listed relay of a list with keys.
func onlyRelay(t *testing.T, f *anonrelaytest.Relay, id int, keys []pluspass.Key) {
	t.Helper()
	t.Cleanup(tenv(t).useList(relaylist.List{Seq: 2, Epoch: 1, CodeRelayDigits: 2, Expires: time.Now().Add(time.Hour), PlusKeys: keys,
		Relays: []relaylist.Relay{{ID: id, URL: "https://" + f.Host, Region: "de", Weight: 1}}}))
}

// heldPasses is how many passes the CLI holds, and how many of them a
// relay refused.
func heldPasses(t *testing.T) (n, refused int) {
	t.Helper()
	ps := ReadPasses(tenv(t).passes())
	for _, p := range ps {
		if p.Refused {
			refused++
		}
	}
	return len(ps), refused
}

// received takes code into a new folder and waits for its sender.
func received(t *testing.T, code string, s *tterm, sdone <-chan int) {
	t.Helper()
	r := newTerm(t, "", false)
	if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), code}, r.io); c != 0 {
		t.Fatalf("receive %d: %s%s", c, r.out, r.err)
	}
	if c := wait(t, sdone); c != 0 {
		t.Fatalf("send %d: %s%s", c, s.out, s.err)
	}
}

// TestRefusedPassKept: a relay refuses the pass on its word alone. nfltr
// send hands it no second pass and the other listed relay none, shares nothing, keeps the pass and says so
// with the next step. The next share takes the other pass; then one within
// the free cap goes without a pass, and one past it uses the refused pass,
// which was good.
func TestRefusedPassKept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, sp := linkLab(t, 2)
		big, small := bigFile(t), filepath.Join(t.TempDir(), "small.txt")
		must(t, os.WriteFile(small, []byte("hello"), 0o600))

		sp.refuse = true
		s := newTerm(t, "", false)
		if c := sendCmd([]string{big}, s.io); c != 1 || s.err.String() != "nfltr: the relay refused this share's Plus pass; nothing was shared and the pass was kept: run nfltr send "+big+" to try again\n" {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
		if n, refused := heldPasses(t); n != 2 || refused != 1 || len(sp.asked()) != 1 {
			t.Fatalf("%d passes left, %d of them refused, %d handed to the relay; want 2, 1 and 1", n, refused, len(sp.asked()))
		}

		sp.refuse = false
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		s, code, _, sdone := startSend(t, []string{big}, false)
		received(t, code, s, sdone)
		if n, refused := heldPasses(t); n != 1 || refused != 1 || sp.asked()[1] == sp.asked()[0] {
			t.Fatalf("%d passes left, %d refused, spent for %x; want the refused one left and the other spent", n, refused, sp.asked())
		}

		s, code, _, sdone = startSend(t, []string{small}, false)
		received(t, code, s, sdone)
		if n, _ := heldPasses(t); n != 1 || len(sp.asked()) != 2 {
			t.Fatalf("%d passes left, %d asked; a share within the free cap used the refused pass", n, len(sp.asked()))
		}

		s, code, _, sdone = startSend(t, []string{big}, false)
		received(t, code, s, sdone)
		if n, _ := heldPasses(t); n != 0 || len(sp.asked()) != 3 || sp.asked()[2] != sp.asked()[0] {
			t.Fatalf("%d passes left, spent for %x; want the refused pass used last", n, sp.asked())
		}
	})
}

// TestReissueUsesTheSharesPass: a relay that loses the share before anyone
// joined, again and again, gets the same pass each time.
func TestReissueUsesTheSharesPass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, sp := linkLab(t, 2)
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		s, code, _, sdone := startSend(t, []string{bigFile(t)}, false)
		for range 3 {
			old := code
			restart(f)
			for deadline := time.Now().Add(20 * time.Second); code == old && time.Now().Before(deadline); sleepIn(20 * time.Millisecond) {
				code = newCode(t, s)
			}
			if code == old {
				t.Fatalf("no new code: %s%s", s.out, s.err)
			}
		}
		received(t, code, s, sdone)
		asked := sp.asked()
		if n, _ := heldPasses(t); n != 1 || len(asked) != 4 {
			t.Fatalf("%d passes left after %d opens, want 1 after 4", n, len(asked))
		}
		for _, sh := range asked {
			if sh != asked[0] {
				t.Fatalf("one share spent for %x: more than one pass", asked)
			}
		}
	})
}

// TestReissueStopsWhileThePassIsHeld: the lost relay still holds the
// share's pass at the issuer: another relay is not handed a new one; the
// share ends, says when to try again and keeps both passes.
func TestReissueStopsWhileThePassIsHeld(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, sp := linkLab(t, 2)
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		src := bigFile(t)
		s, _, _, sdone := startSend(t, []string{src}, false)
		keys := PlusKeys(tctx(t)) // before simRelay: it sets a list of its own
		other := simRelay(t, "r9.sim", anonshare.DefaultLimits, nil)
		v, err := pluspass.NewVerifier(keys, sp)
		must(t, err)
		other.RV.Passes = v
		onlyRelay(t, other, 9, keys)
		restart(f)
		if c := wait(t, sdone); c != 1 || !strings.Contains(s.err.String(), anonshare.ErrHeld.Error()+"; nothing was shared: run nfltr send "+src+" again in two minutes\n") {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
		asked := sp.asked()
		if n, refused := heldPasses(t); n != 2 || refused != 0 || len(asked) != 2 || asked[0] != asked[1] {
			t.Fatalf("%d passes left, %d refused, asked for %x; want both kept and one asked twice", n, refused, asked)
		}
		store := &filePasses{file: tenv(t).passes()}
		for range 2 { // neither is the ended share's still
			if _, err := store.Take(tctx(t), "another"); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// TestNextRelayGetsTheSharesPass: relay 3 dies with the pass, and relay 7
// is handed the same one, not the next.
func TestNextRelayGetsTheSharesPass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, sp := linkLab(t, 2)
		s := newTerm(t, "", false)
		if c := sendCmd([]string{bigFile(t)}, s.io); c != 1 {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
		asked := sp.asked()
		if n, _ := heldPasses(t); n != 2 || len(asked) != 2 || asked[0] != asked[1] {
			t.Fatalf("%d passes left, asked for %x; want both kept and one asked twice", n, asked)
		}
	})
}

// counted is a Passes that counts what is taken and given back.
type counted struct {
	mu          sync.Mutex
	held        []HeldPass
	taken, back int
	used        int
}

func (c *counted) Take(_ context.Context, transfer string) (*HeldPass, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := PickPass(c.held, "", transfer, false, nil)
	if p == nil {
		return nil, errors.New("none left")
	}
	c.held, c.taken = DropPass(c.held, *p), c.taken+1
	return p, nil
}

func (c *counted) Retake(string) *HeldPass { return nil }

func (c *counted) Drop(*HeldPass) { c.used++ }

func (c *counted) Return(p *HeldPass) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held, c.back = append(c.held, *p), c.back+1
	return nil
}

// patient lets nfltr send wait past the code's life (newTerm's 30 s do not).
func patient(t *testing.T) func(*tterm) {
	return func(tm *tterm) {
		ctx, cancel := context.WithTimeout(tctx(t), time.Hour)
		t.Cleanup(cancel)
		tm.cancel = cancel
		tm.io.interruptAfter = func(context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	}
}

// TestUnjoinedShareKeepsItsPass: a share that opened and ended before a
// receiver joined costs no pass: cancelled, expired, or closed by a wrong
// guess. The pass is back once and carries the next share, which spends it.
func TestUnjoinedShareKeepsItsPass(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, s *tterm, code string){
		"cancelled": func(_ *testing.T, s *tterm, _ string) { s.cancel() },
		"expired":   func(*testing.T, *tterm, string) { sleepIn(anonshare.Unclaimed + time.Second) },
		"wrong guess": func(t *testing.T, _ *tterm, code string) {
			number, _, _ := strings.Cut(code, "-")
			r := newTerm(t, "", false)
			if c := receiveCmd([]string{"--yes", "--to", t.TempDir(), number + "-orbit-velvet-canyon"}, r.io); c == 0 {
				t.Errorf("a wrong code received: %s%s", r.out, r.err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f, sp := linkLab(t, 1)
				onlyRelay(t, f, 7, PlusKeys(tctx(t)))
				src := bigFile(t)
				s, code, _, sdone := startSend(t, []string{src}, false, patient(t))
				if p, _ := (&filePasses{file: tenv(t).passes()}).Take(tctx(t), "another"); p != nil || len(ReadPasses(tenv(t).passes())) != 1 {
					t.Fatal("the pass a share has was offered to another, or left the file before it was used")
				}
				end(t, s, code)
				if c := wait(t, sdone); c != 1 {
					t.Fatalf("send %d: %s%s", c, s.out, s.err)
				}
				if n, refused := heldPasses(t); n != 1 || refused != 0 {
					t.Fatalf("%d passes held (%d refused) after a share nobody joined, want the 1 back: %s%s", n, refused, s.out, s.err)
				}
				s, code, _, sdone = startSend(t, []string{src}, false)
				received(t, code, s, sdone)
				if n, _ := heldPasses(t); n != 0 || len(sp.asked()) != 2 || sp.asked()[0] != sp.asked()[1] {
					t.Fatalf("%d passes held, asked for %x; want the same pass spent by the second share", n, sp.asked())
				}
			})
		})
	}
}

// TestCancelledTransferKeepsItsPass: a Close (the app's Cancel) after a
// receiver joined gives the pass back, once: no file arrived. The next share
// goes through with it.
func TestCancelledTransferKeepsItsPass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := linkLab(t, 1)
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		pass := ReadPasses(tenv(t).passes())[0]
		c := &counted{held: []HeldPass{pass}}
		src := bigFile(t)
		ctx, cancel := context.WithCancel(WithPasses(WithMaxShare(tctx(t), 8<<20), c))
		defer cancel()
		o, err := Share(ctx, "", []string{src})
		must(t, err)
		done := make(chan error, 1)
		go func() { _, err := o.Run(ctx, nil, nil); done <- err }()
		tg, err := ParseTarget("", o.Code)
		must(t, err)
		in, err := Claim(tctx(t), tg)
		must(t, err)
		defer in.Close()
		cancel()
		must(t, o.Close())
		if err := <-done; err == nil || c.back != 1 || c.used != 0 {
			t.Fatalf("Run %v, the pass given back %d times and used up %d, want 1 and 0", err, c.back, c.used)
		}
		in.Close()
		synctest.Wait() // the relay told the issuer
		s, code, _, sdone := startSend(t, []string{src}, false)
		received(t, code, s, sdone)
		if n, _ := heldPasses(t); n != 0 {
			t.Fatalf("%d passes held after a relayed transfer that finished, want 0", n)
		}
	})
}

// TestPassBackOnce: Close, a second Close and the Run they end give the
// pass back once between them; so does a Close with no Run.
func TestPassBackOnce(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]bool{"running": true, "never run": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f, _ := linkLab(t, 1)
				onlyRelay(t, f, 7, PlusKeys(tctx(t)))
				c := &counted{held: ReadPasses(tenv(t).passes())}
				ctx, cancel := context.WithCancel(WithPasses(WithMaxShare(tctx(t), 8<<20), c))
				defer cancel()
				o, err := Share(ctx, "", []string{bigFile(t)})
				must(t, err)
				var wg sync.WaitGroup
				if run {
					wg.Go(func() { _, _ = o.Run(ctx, nil, nil) })
					synctest.Wait()
				}
				cancel()
				wg.Go(func() { _ = o.Close() })
				wg.Go(func() { _ = o.Close() })
				wg.Wait()
				if c.taken != 1 || c.back != 1 || len(c.held) != 1 {
					t.Fatalf("taken %d, given back %d, held %d; want 1 each", c.taken, c.back, len(c.held))
				}
			})
		})
	}
}

// TestPassBackAfterRelayLost: the pass of a share whose relay was lost
// stays the share's for a Reissue; a Close instead gives it back.
func TestPassBackAfterRelayLost(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := linkLab(t, 1)
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		c := &counted{held: ReadPasses(tenv(t).passes())}
		ctx := WithPasses(WithMaxShare(tctx(t), 8<<20), c)
		o, err := Share(ctx, "", []string{bigFile(t)})
		must(t, err)
		done := make(chan error, 1)
		go func() { _, err := o.Run(ctx, nil, nil); done <- err }()
		synctest.Wait()
		restart(f)
		if err := <-done; !errors.As(err, new(ErrRelayLost)) || c.back != 0 {
			t.Fatalf("%v, given back %d; want the relay lost and the pass still the share's", err, c.back)
		}
		must(t, o.Close())
		if c.back != 1 {
			t.Fatalf("given back %d, want 1", c.back)
		}
	})
}

// TestPassReturnsFromManyRuns: nfltr send runs that share the pass file
// (each its own store, as each process has) give their passes back at
// once: every one is kept, once, in a file only its owner reads.
func TestPassReturnsFromManyRuns(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "nfltr", "plus-passes.json")
	const runs, each = 8, 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	for r := range runs {
		wg.Go(func() {
			f := &filePasses{file: file}
			<-start
			for i := range each {
				p := &HeldPass{Tier: "plus", Expires: time.Now().Add(time.Hour), Pass: []byte{byte(r), byte(i)}}
				for range 2 { // given back twice, kept once
					if err := f.Return(p); err != nil {
						t.Errorf("run %d: %v", r, err)
					}
				}
			}
		})
	}
	close(start)
	wg.Wait()
	seen := map[string]int{}
	for _, p := range ReadPasses(file) {
		seen[string(p.Pass)]++
	}
	if len(seen) != runs*each {
		t.Fatalf("%d of %d passes kept", len(seen), runs*each)
	}
	for p, n := range seen {
		if n != 1 {
			t.Fatalf("pass %x kept %d times", p, n)
		}
	}
	es, err := os.ReadDir(filepath.Dir(file))
	must(t, err)
	for _, e := range es {
		fi, err := e.Info()
		must(t, err)
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 || strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("%s left with mode %v", e.Name(), fi.Mode())
		}
	}
}

// TestPassNotKeptIsSaid: a pass that cannot be written back is no silent
// loss: nfltr send says so, why, and the next step.
func TestPassNotKeptIsSaid(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, _ := linkLab(t, 1)
		onlyRelay(t, f, 7, PlusKeys(tctx(t)))
		s, _, _, sdone := startSend(t, []string{bigFile(t)}, false)
		file := tenv(t).passes()
		must(t, os.Remove(file))
		must(t, os.Mkdir(file, 0o700)) // nothing can be read from or renamed over it
		s.cancel()
		if c := wait(t, sdone); c != 1 || !strings.Contains(s.err.String(), "this share's Plus pass could not be written back to "+file+" (") ||
			!strings.Contains(s.err.String(), "then link this computer again") || !strings.Contains(s.err.String(), "nfltr: cancelled; nothing was sent") {
			t.Fatalf("%d: %s%s", c, s.out, s.err)
		}
	})
}

// TestUnreadablePassFileKept: a pass file that does not read is never
// replaced: it may hold passes. An empty one (a crash's) holds none.
func TestUnreadablePassFileKept(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "plus-passes.json")
	p := &HeldPass{Tier: "plus", Expires: time.Now().Add(time.Hour), Pass: []byte("p")}
	must(t, os.WriteFile(file, []byte(`[{"tier":"pl`), 0o600))
	if err := (&filePasses{file: file}).Return(p); err == nil || !strings.Contains(err.Error(), file) {
		t.Fatalf("%v, want an error naming the file", err)
	}
	if b, _ := os.ReadFile(file); string(b) != `[{"tier":"pl` {
		t.Fatalf("the file was replaced: %s", b)
	}
	must(t, os.WriteFile(file, nil, 0o600))
	must(t, (&filePasses{file: file}).Return(p))
	if n := len(ReadPasses(file)); n != 1 {
		t.Fatalf("%d passes, want 1", n)
	}
}

// TestFailedPassWriteIsAnError: a write that fails (here: no name is left
// for the temporary file) is Return's error, and leaves the file as it was.
func TestFailedPassWriteIsAnError(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), strings.Repeat("p", 245))
	old := `[{"tier":"plus","expires":"2999-01-01T00:00:00Z","pass":"AQI="}]`
	must(t, os.WriteFile(file, []byte(old), 0o600))
	f := &filePasses{file: file}
	if err := f.Return(&HeldPass{Tier: "plus", Expires: time.Now().Add(time.Hour), Pass: []byte("p")}); err == nil {
		t.Fatal("a pass that was not written was reported kept")
	}
	if p, err := f.Take(t.Context(), "t"); p != nil || err == nil {
		t.Fatalf("took %v (%v): the file still offers it", p, err)
	}
	if b, _ := os.ReadFile(file); string(b) != old {
		t.Fatalf("the file changed: %s", b)
	}
}

// TestAFetchedPassCountsOnce: a phone whose app died after its files were in place has
// the pass that brought them used up when it starts again, and no other when that one
// was used up before (relaycore/spec/PlusLend.tla, settles-again).
func TestAFetchedPassCountsOnce(t *testing.T) {
	t.Parallel()
	pass := func(s string) HeldPass { return HeldPass{Pass: []byte(s), Expires: time.Now().Add(time.Hour)} }
	mine := pass("mine")
	for name, c := range map[string]struct {
		held HeldPass
		used int
	}{"still held": {mine, 1}, "dropped before": {pass("the next one"), 0}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			has := &counted{held: []HeldPass{c.held}}
			p := NewLeavePass(WithPasses(t.Context(), has), "")
			p.For("fetch/an item", nil)
			p.Fetched(t.Context(), nil, passName(&mine))
			p.End(true)
			if has.used != c.used || has.back != 1-c.used {
				t.Errorf("%d used up and %d back, want %d and %d", has.used, has.back, c.used, 1-c.used)
			}
		})
	}
}
