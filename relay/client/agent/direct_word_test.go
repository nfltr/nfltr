// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// wordRig is a share's sender, its direct paths on a socket of the test's,
// and a receiver that is told of nothing by its own host.
type wordRig struct {
	*nf1Rig
	mu    sync.Mutex
	conns []net.Conn // the receiver's ends of its relayed sessions
}

// newWordRig is a wordRig whose sender's socket is pc(host).
func newWordRig(t *testing.T, pc func(*memHost) net.PacketConn) (*wordRig, *directServer) {
	r := &wordRig{nf1Rig: newShareRig(t)}
	r.opened = func(c net.Conn) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.conns = append(r.conns, c)
	}
	return r, serveDirectOn(t, r.nf1Rig, pc(r.host))
}

// serveDirectOn has r's agent take its direct paths on c.
func serveDirectOn(t *testing.T, r *nf1Rig, c net.PacketConn) *directServer {
	table := r.l.targets.services
	old := table.direct
	ep := &DirectEndpoint{pc: c, tr: &quic.Transport{Conn: c}, loopback: true}
	d, err := newDirectServerOn(ep, old.org, old.services, old.modes, old.logger)
	if err != nil {
		t.Fatal(err)
	}
	table.direct = d
	t.Cleanup(func() { closeTestDirect(d) })
	return d
}

// session is a session of the share, its path changes on events.
func (r *wordRig) session(t *testing.T) (*DirectSession, *nf1Conn, chan PathEvent) {
	t.Helper()
	ds, tc := r.handshake(t)
	return ds, tc, r.run(t, ds, tc)
}

// movingRig is a wordRig whose sender's socket can move (rebindConn).
func movingRig(t *testing.T) (*wordRig, *rebindConn, *directServer) {
	var rc *rebindConn
	r, d := newWordRig(t, func(h *memHost) net.PacketConn { rc = newRebindConn(t, h); return rc })
	return r, rc, d
}

// deafRig is a wordRig whose sender's socket can drop everything (dropConn),
// a round there 5 s long.
func deafRig(t *testing.T) (*wordRig, *dropConn, *directServer) {
	var dc *dropConn
	r, d := newWordRig(t, func(h *memHost) net.PacketConn { dc = &dropConn{c: h.listen(t)}; return dc })
	r.d.punchBound = 5 * time.Second
	return r, dc, d
}

// sayHi has tc echo two bytes, within 10 s.
func sayHi(t *testing.T, tc io.ReadWriter) {
	t.Helper()
	stop := context.AfterFunc(deadline(t, 10*time.Second), func() { t.Error("no echo in 10 s") })
	defer stop()
	b := make([]byte, 2)
	if _, err := tc.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tc, b); err != nil || string(b) != "hi" {
		t.Fatalf("echo %q: %v", b, err)
	}
}

// deadline is a context that ends after d.
func deadline(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// untilPath is the next event of path, others passed over, within bound.
func untilPath(t *testing.T, events <-chan PathEvent, path string, bound time.Duration) PathEvent {
	t.Helper()
	end := time.Now().Add(bound)
	for {
		if e := nextPath(t, events, time.Until(end)); e.Path == path {
			return e
		}
	}
}

// watched waits until d tells n clients of its changes.
func watched(t *testing.T, d *directServer, n int) {
	t.Helper()
	for range 1000 {
		if watching(d) == n {
			synctest.Wait() // its client has read the answer: a watch cut before that never opened
			return
		}
		pause(100 * time.Millisecond)
	}
	t.Fatalf("%d clients watch, want %d", watching(d), n)
}

func watching(d *directServer) int {
	d.watches.mu.Lock()
	defer d.watches.mu.Unlock()
	return len(d.watches.by)
}

// TestDirectAgentsWordEndsADeadPath: the agent's address changes while the
// session runs direct, and its host says so. The client hears it over the
// relay, finds its path dead and is direct again in 2 s, where the path's
// silence alone takes 4.5 s to end it (spec/PunchAgain.tla Told, Regain).
func TestDirectAgentsWordEndsADeadPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, rc, d := movingRig(t)
		_, tc, events := r.session(t)
		echo(t, tc, 8<<20, func() {
			waitPath(t, events, PathDirect)
			watched(t, d, 1)
			start := time.Now()
			rc.rebind(t)
			d.netChanged()
			if e := nextPath(t, events, 2*time.Second); e.Path != PathRelayed || e.Reason != ReasonDirectLost {
				t.Fatalf("after the agent's change: %+v, want relayed %s", e, ReasonDirectLost)
			}
			if e := nextPath(t, events, 3*time.Second); e.Path != PathDirect {
				t.Fatalf("after the fallback: %+v, want direct", e)
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("direct again after %v, want 3 s", took)
			}
		})
	})
}

// TestDirectWordLeavesALivePath: the agent's network changes and its direct
// path carries on (an interface of another network came or went), or the
// relay ends the watch: the client tests the path and the session stays on
// it, no round begun (spec/PunchAgain.tla DirectStays).
func TestDirectWordLeavesALivePath(t *testing.T) {
	t.Parallel()
	for _, cut := range []bool{false, true} {
		t.Run(fmt.Sprintf("cut %v", cut), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, _, d := movingRig(t)
				ds, tc, events := r.session(t)
				sayHi(t, tc)
				if e := nextPath(t, events, 10*time.Second); e.Path != PathDirect {
					t.Fatalf("%+v, want direct", e)
				}
				watched(t, d, 1)
				epoch, punches := ds.c.Epoch(), r.d.Stats().Punches["ok"]
				for range 10 {
					if cut {
						r.cutWatch()
						watched(t, d, 0)
						watched(t, d, 1) // opened again, a minute after the last at the soonest
					} else {
						d.netChanged()
						pause(5 * time.Second)
					}
				}
				if ds.Path() != PathDirect || ds.c.Epoch() != epoch || r.d.Stats().Punches["ok"] != punches {
					t.Errorf("on %s, epoch %d of %d, %d punches of %d: the session moved off a path that carries", ds.Path(), ds.c.Epoch(), epoch, r.d.Stats().Punches["ok"], punches)
				}
				sayHi(t, tc)
			})
		})
	}
}

// TestDirectWordStartsTheNextRound: the agent's network changes between two
// rounds and its probes do not pass the client's NAT: the word alone starts
// the client's next round (spec/PunchAgain.tla Told, Prompt).
func TestDirectWordStartsTheNextRound(t *testing.T) {
	t.Parallel()
	for failed := 1; failed <= len(directBackoff); failed++ {
		t.Run(fmt.Sprintf("%d failed", failed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, drop, d := deafRig(t)
				drop.drop.Store(true)
				_, tc, events := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				failRounds(t, events, failed)
				watched(t, d, 1)
				pause(3 * time.Second)
				d.asked.mu.Lock()
				d.asked.last = nil // no probe of the change
				d.asked.mu.Unlock()
				drop.drop.Store(false)
				d.netChanged()
				if e := nextPath(t, events, time.Second); e.Path != PathDirect {
					t.Fatalf("%+v, want direct within 1 s of the agent's change", e)
				}
			})
		})
	}
}

// TestDirectWatchCutEndsADeadPath: the agent's address goes with nothing
// said, and its connections to the relay with it: the end of the client's
// watch has it test the path (spec/PunchAgain.tla Cut).
func TestDirectWatchCutEndsADeadPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, rc, d := movingRig(t)
		_, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		watched(t, d, 1)
		sayHi(t, tc)
		rc.rebind(t)
		r.cutWatch()
		if e := nextPath(t, events, 2*time.Second); e.Path != PathRelayed || e.Reason != ReasonDirectLost {
			t.Fatalf("after the watch's end: %+v, want relayed %s", e, ReasonDirectLost)
		}
		untilPath(t, events, PathDirect, 3*time.Second)
	})
}

// TestDirectWatchCutStartsNoRound: a relay that ends idle sessions, as it
// pleases, brings no round forward (spec/PunchAgain.tla Cut).
func TestDirectWatchCutStartsNoRound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, d := deafRig(t)
		drop.drop.Store(true)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 3)
		watched(t, d, 1)
		r.cutWatch() // opened again at once: it is older than watchAgain
		pause(5 * time.Second)
		watched(t, d, 1)
		r.cutWatch()
		watched(t, d, 0)
		select {
		case e := <-events:
			t.Fatalf("%+v: a round after the watch's end", e)
		case <-after(t, time.Minute):
		}
	})
}

// cutWatch ends every relayed stream but the first, the one session's own:
// the pair's watch, and exchanges that are over.
func (r *wordRig) cutWatch() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns[1:] {
		_ = c.Close()
	}
}

// TestDirectWatchEndsWithItsSessions: a watch lasts the detach bound past
// its pair's last session, and a pair has one, however many sessions.
func TestDirectWatchEndsWithItsSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, d := movingRig(t)
		ds, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		ds2, tc2, events2 := r.session(t)
		waitPath(t, events2, PathDirect)
		watched(t, d, 1)
		_ = tc.Close()
		<-ds.Done()
		pause(2 * r.d.detach)
		if n := watching(d); n != 1 {
			t.Fatalf("%d watches with a session of two left, want 1", n)
		}
		_ = tc2.Close()
		<-ds2.Done()
		pause(r.d.detach / 2)
		ds3, tc3, events3 := r.session(t) // a transfer's next one
		waitPath(t, events3, PathDirect)
		pause(r.d.detach)
		if n := watching(d); n != 1 {
			t.Errorf("%d watches with the next session on, want 1", n)
		}
		_ = tc3.Close()
		<-ds3.Done()
		pause(r.d.detach + time.Second)
		if n := watching(d); n != 0 {
			t.Fatalf("%d watches after the last session, want none", n)
		}
		_, _, events = r.session(t) // a later one's round has one again
		waitPath(t, events, PathDirect)
	})
}

// TestDirectIdleConnectionCloses: the pair's direct connection lasts the
// detach bound past its last session, so that transfers in a row keep one
// path, and no longer: its two ends ping each other for as long as it lasts.
func TestDirectIdleConnectionCloses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, _ := movingRig(t)
		transfer := func() *quic.Conn {
			ds, tc, events := r.session(t)
			untilPath(t, events, PathDirect, 10*time.Second)
			sayHi(t, tc)
			p := r.d.nf1Pair(NF1Route{Addr: r.lis.Address()})
			p.mu.Lock()
			defer p.mu.Unlock()
			_ = tc.Close()
			<-ds.Done()
			return p.q
		}
		q := transfer()
		for range 3 {
			pause(r.d.detach * 3 / 4)
			if next := transfer(); next != q {
				t.Fatal("the next transfer has another connection")
			}
		}
		pause(r.d.detach + time.Second)
		if q.Context().Err() == nil {
			t.Fatal("the connection outlives its last session's detach bound")
		}
		if transfer() == q {
			t.Fatal("a later transfer on a closed connection")
		}
	})
}

// TestDirectPairsAreForgotten: a client that dials ever new peers keeps no
// pair of one it has no session with, but for a pair whose next round waits.
func TestDirectPairsAreForgotten(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _ := deafRig(t)
		drop.drop.Store(true)
		pairs := func() int {
			r.d.mu.Lock()
			defer r.d.mu.Unlock()
			return len(r.d.pairs)
		}
		ds, tc, events := r.session(t)
		untilPath(t, events, PathRelayed, time.Minute)
		_ = tc.Close()
		<-ds.Done()
		r.d.left(ds.pairNow()) // its loop's own may not have run yet
		p := ds.pairNow()
		p.mu.Lock()
		p.next = time.Now().Add(directBackoff[2])
		p.mu.Unlock()
		pause(r.d.detach + 5*time.Second)
		p.mu.Lock()
		waits := time.Until(r.d.due(p))
		p.mu.Unlock()
		if n := pairs(); n != 1 || waits <= 0 {
			t.Fatalf("%d pairs, the next round in %v, want the one whose round waits", n, waits)
		}
		pause(waits + time.Second)
		if n := pairs(); n != 0 {
			t.Errorf("%d pairs kept with no session", n)
		}
	})
}

// TestWatchOfAnAgentWithoutTheWord: an agent that does not know the word
// takes the request for an exchange's: its offer is no word, and the client
// asks no more. One that ends the session with nothing said is asked again.
func TestWatchOfAnAgentWithoutTheWord(t *testing.T) {
	t.Parallel()
	for answer, want := range map[string][2]bool{ // known, opened
		`{"candidates":["192.0.2.1:5"],"changed":true}` + "\n": {false, false},
		`{"error":"off"}` + "\n":                               {false, false},
		"":                                                     {true, false},
		`{"watching":true}` + "\n":                             {true, true},
	} {
		c, s := net.Pipe()
		go func() {
			_, _ = bufio.NewReader(s).ReadBytes('\n')
			_, _ = s.Write([]byte(answer))
			_ = s.Close()
		}()
		if known, opened := watchOn(c, "blob", func() { t.Errorf("%q told of a change", answer) }); known != want[0] || opened != want[1] {
			t.Errorf("%q: known %v, opened %v, want %v", answer, known, opened, want)
		}
	}
	// Each word is heard, also two in one write.
	c, s := net.Pipe()
	go func() {
		_, _ = bufio.NewReader(s).ReadBytes('\n')
		_, _ = s.Write([]byte(`{"watching":true}` + "\n" + `{"changed":true}` + "\n" + `{"changed":true}` + "\n"))
		_ = s.Close()
	}()
	n := 0
	if known, _ := watchOn(c, "blob", func() { n++ }); !known || n != 2 {
		t.Errorf("%d words heard, want 2", n)
	}
}

// TestWatchesAreBounded: an agent tells watchMax clients; one more is
// refused, and has a place once another left.
func TestWatchesAreBounded(t *testing.T) {
	t.Parallel()
	var w watches
	var ends []func()
	for range watchMax {
		word, end := w.add()
		if word == nil {
			t.Fatal("refused with room")
		}
		ends = append(ends, end)
	}
	if word, _ := w.add(); word != nil {
		t.Fatalf("watch %d taken", watchMax+1)
	}
	w.changed()
	w.changed() // a client not yet told is told once
	ends[0]()
	if word, _ := w.add(); word == nil {
		t.Fatal("no place after one left")
	}
	if b, _ := json.Marshal(directRequest{Service: "x"}); string(b) != `{"service":"x"}` {
		t.Errorf("an exchange's request reads %s", b)
	}
}

// TestOnlyASharesPathIsWatched: a session of an organisation's service or of
// an address with an account holds nothing at the relay once it is direct,
// for an hour: no session but its own was opened after its punch.
func TestOnlyASharesPathIsWatched(t *testing.T) {
	t.Parallel()
	quiet := func(t *testing.T, d *directServer, opens func() int, events chan PathEvent) {
		waitPath(t, events, PathDirect)
		pause(time.Second)
		was := opens()
		for range 60 {
			pause(time.Minute)
			if n := watching(d); n != 0 || opens() != was {
				t.Fatalf("%d watches, %d sessions opened since the session is direct; want none", n, opens()-was)
			}
		}
	}
	t.Run("organisation", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settleAtEnd(t)
			r := newDirectRig(t, DirectOn, rigMem)
			_, tc, events := r.session(t)
			go func() { _, _ = tc.Write([]byte("x")) }()
			quiet(t, r.l.targets.services.direct, func() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.conns) }, events)
		})
	})
	t.Run("address", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settleAtEnd(t)
			r := newNF1Rig(t, DirectOn, rigMem)
			var n atomic.Int32
			r.opened = func(net.Conn) { n.Add(1) }
			ds, tc := r.handshake(t)
			events := r.run(t, ds, tc)
			go func() { _, _ = tc.Write([]byte("x")) }()
			quiet(t, r.l.targets.services.direct, func() int { return int(n.Load()) }, events)
		})
	})
}

// TestARefusedWatchTestsNoPath: a watch that did not open is no word of the
// sender's network, so the path is not tested then: one that dies in that
// moment ends by its silence (4.5 s), not by a test (under 2 s). The watch is
// asked for again a minute later, and taken once there is a place.
func TestARefusedWatchTestsNoPath(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, rc, d := movingRig(t)
		var ends []func()
		for range watchMax { // no place for one more
			_, end := d.watches.add()
			ends = append(ends, end)
		}
		_, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		sayHi(t, tc)
		pause(5 * time.Second)
		asked := make(chan time.Time, 1)
		note := r.opened
		var once sync.Once
		r.nf1Rig.mu.Lock()
		r.opened = func(c net.Conn) {
			note(c)
			once.Do(func() { rc.rebind(t); asked <- time.Now() }) // the next watch, before its refusal
		}
		r.nf1Rig.mu.Unlock()
		var start time.Time
		select {
		case start = <-asked:
		case <-after(t, 2*watchAgain):
			t.Fatal("the refused watch was not asked for again")
		}
		// Its path test ends it in under a second; the silence, in 2.4 to 4.
		if e := nextPath(t, events, 10*time.Second); e.Path != PathRelayed || time.Since(start) < 2*time.Second {
			t.Errorf("%+v %v after a refused watch, want the path ended by its silence", e, time.Since(start))
		}
		untilPath(t, events, PathDirect, 10*time.Second)
		ends[0]()
		pause(2 * watchAgain)
		if n := watching(d); n != watchMax {
			t.Errorf("%d watches once a place was free, want %d", n, watchMax)
		}
	})
}

// TestWatchTakesNoUnadmittedPlace: a watch lasts as long as its share; its
// client is admitted, so it takes none of the places of sessions whose
// client is not (sessionAdmission).
func TestWatchTakesNoUnadmittedPlace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, d := movingRig(t)
		adm := newSessionAdmission(slog.New(slog.DiscardHandler))
		r.l.targets.admission = adm
		_, _, events := r.session(t)
		waitPath(t, events, PathDirect)
		watched(t, d, 1)
		pause(time.Minute)
		adm.slots.mu.Lock()
		defer adm.slots.mu.Unlock()
		if n := adm.slots.running; n != 0 {
			t.Errorf("%d sessions wait for their client's admission, want none: the watch holds a place", n)
		}
	})
}

// TestAnAgentThatLeavesEndsItsWatches: an agent whose connection waits for
// its sessions to end (its stop, a relay that restarts, a move) does not wait
// for a watch; the client keeps its live path and watches again later.
func TestAnAgentThatLeavesEndsItsWatches(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, d := movingRig(t)
		ds, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		watched(t, d, 1)
		g := &tcpStreamGrowth{unwatch: d.cutWatches}
		g.active.Store(1) // the watch's session
		go func() {
			for watching(d) > 0 {
				pause(time.Millisecond)
			}
			g.active.Store(0)
		}()
		start := time.Now()
		g.waitIdleDraining(t.Context(), 0, time.Time{}, slog.New(slog.DiscardHandler))
		if took := time.Since(start); took > 2*moveTCPQuiet {
			t.Errorf("the connection waited %v for a watch, want %v", took, moveTCPQuiet)
		}
		watched(t, d, 1)
		if ds.Path() != PathDirect {
			t.Errorf("on %s: the watch's end took the session off its live path", ds.Path())
		}
		sayHi(t, tc)
	})
}

// diesYoung ends r's direct path age after its punch and says how long after
// that punch the next one began.
func diesYoung(t *testing.T, r *directRig, events chan PathEvent, age time.Duration) time.Duration {
	t.Helper()
	untilPath(t, events, PathDirect, 30*time.Second)
	p := r.d.pair("web", "web")
	p.mu.Lock()
	q, punched := p.q, p.punched
	p.mu.Unlock()
	pause(time.Until(punched.Add(age)))
	_ = q.CloseWithError(0, "the direct path dies")
	for range 200000 {
		p.mu.Lock()
		again := p.punched
		p.mu.Unlock()
		if again != punched {
			return again.Sub(punched)
		}
		pause(10 * time.Millisecond)
	}
	t.Fatal("no punch after the path died")
	return 0
}

// TestDirectLostPathIsPunchedForAtOnce: a direct path that dies 5 s after
// its punch is punched for again at once; the next one in a row that did not
// last waits the first backoff from its punch, and each after it longer, from
// its death: one that dies each minute has its sessions stall thrice, not each
// minute. One that lasted is punched for at once again (spec/PunchAgain.tla
// Regain, FlapBounded).
func TestDirectLostPathIsPunchedForAtOnce(t *testing.T) {
	t.Parallel()
	const young, minute, lasted = 5 * time.Second, time.Minute, pathLasts + time.Second
	type death struct{ age, next time.Duration }
	for name, deaths := range map[string][]death{
		"young": {
			{young, young},
			{young, directBackoff[0]},
			{young, young + directBackoff[0]},
			{young, young + directBackoff[1]},
			{young, young + directBackoff[2]},
			{young, young + directBackoff[2]},
			{lasted, lasted},
			{young, young},
			{100 * time.Millisecond, directBackoff[0]},
			{lasted, lasted},
			{100 * time.Millisecond, netRepunch},
		},
		"each minute": {
			{minute, minute},
			{minute, minute},
			{minute, minute + directBackoff[0]},
			{minute, minute + directBackoff[1]},
			{minute, minute + directBackoff[2]},
			{lasted, lasted},
			{minute, minute},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				_, tc, events := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				for i, c := range deaths {
					if took := diesYoung(t, r, events, c.age); took < c.next || took > c.next+2*time.Second {
						t.Errorf("path %d, dead after %v: the next punch %v after its own, want %v", i+1, c.age, took, c.next)
					}
				}
			})
		})
	}
}

// TestDirectNetChangeForgetsPathsThatDied: a pair whose paths did not last
// waits for its next one; a network change begins it at once, and the paths
// on the new network are counted from none (spec/PunchAgain.tla
// FlapForgotten).
func TestDirectNetChangeForgetsPathsThatDied(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, _, mon := watchedDropRig(t, 5*time.Second)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		for range 4 {
			diesYoung(t, r, events, time.Minute)
		}
		untilPath(t, events, PathDirect, 30*time.Second)
		p := r.d.pair("web", "web")
		pause(time.Minute)
		_ = p.live.Load().q.CloseWithError(0, "the direct path dies") // the fifth: 10 min
		untilPath(t, events, PathRelayed, 10*time.Second)
		pause(time.Minute)
		start := time.Now()
		mon.fire()
		untilPath(t, events, PathDirect, 10*time.Minute)
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("direct %v after the network change, want 3 s", took)
		}
		pause(time.Minute)
		if took := nextPunch(t, r); took > 3*time.Second {
			t.Errorf("the first path lost on the new network is punched for after %v, want at once", took)
		}
	})
}

// nextPunch ends r's direct path now and says how long its next punch waits.
func nextPunch(t *testing.T, r *directRig) time.Duration {
	t.Helper()
	p := r.d.pair("web", "web")
	start := time.Now()
	_ = p.live.Load().q.CloseWithError(0, "the direct path dies")
	for {
		p.mu.Lock()
		again := p.punched
		p.mu.Unlock()
		if again.After(start) {
			return again.Sub(start)
		}
		pause(10 * time.Millisecond)
	}
}

// TestDirectLostPathBacksOffAfresh: the round after a lost path fails: the
// next comes 20 s later, not a minute, as after a pair's first
// (spec/PunchAgain.tla LostFresh).
func TestDirectLostPathBacksOffAfresh(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _, _ := watchedDropRig(t, 5*time.Second)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		waitPath(t, events, PathDirect)
		pause(30 * time.Second)
		drop.drop.Store(true)
		p := r.d.pair("web", "web")
		_ = p.live.Load().q.CloseWithError(0, "the direct path dies")
		waitPath(t, events, PathRelayed)
		failRounds(t, events, 1)
		start := time.Now()
		failRounds(t, events, 1)
		if took, want := time.Since(start), directBackoff[0]+3*5*time.Second; took < want-time.Second || took > want+time.Second {
			t.Fatalf("the second round after the loss ended %v after the first, want %v", took, want)
		}
	})
}

// TestDirectRelayBackStartsARound: between two rounds the session's relayed
// stream is cut and comes back, as when one end's network was away: the next
// round begins with it, not at the backoff's end.
func TestDirectRelayBackStartsARound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _, _ := watchedDropRig(t, 5*time.Second)
		drop.drop.Store(true)
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 3)
		pause(3 * time.Second)
		drop.drop.Store(false)
		start := time.Now()
		r.mu.Lock()
		for _, c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
		if e := untilPath(t, events, PathDirect, time.Minute); time.Since(start) > 3*time.Second {
			t.Fatalf("%+v %v after the relay came back, want 3 s", e, time.Since(start))
		}
	})
}
