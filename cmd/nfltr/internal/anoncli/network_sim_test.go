// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// netLog is what a share said of its network (NetFunc), each with the
// bubble's time since the log was made.
type netLog struct {
	mu   sync.Mutex
	t0   time.Time
	said []string
	at   []time.Duration
}

func (l *netLog) on(reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.said, l.at = append(l.said, reason), append(l.at, time.Since(l.t0))
}

func (l *netLog) get() ([]string, []time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.said), slices.Clone(l.at)
}

func (l *netLog) String() string {
	said, at := l.get()
	var b bytes.Buffer
	for i := range said {
		fmt.Fprintf(&b, "%s at %v; ", said[i], at[i])
	}
	return b.String()
}

// stallShare is a relayed share of one 4 MiB file whose receiver's nf1
// sessions go through legs at 1 MiB/s (the file takes seconds of the
// bubble's clock). hole is called once, off xfer's callback, when a
// quarter of the file is in. It returns Accept's and Run's results, what
// each side said of its network, when hole ran (on the logs' clock) and
// the receiving directory.
type stallShare struct {
	legs       *anonrelaytest.Lossy
	slog, rlog *netLog
	holeAt     time.Duration
	res        Result        // Accept's
	sres       Result        // Run's
	sendAt     time.Duration // when Run returned (on the logs' clock)
	rerr, serr error
	want       []byte
	dir        string
	some       chan struct{} // closed: a quarter of the file came in
}

func runStallShare(t *testing.T, hole func(legs *anonrelaytest.Lossy)) *stallShare {
	t.Helper()
	return runStallShareWith(t, hole, func(*anonrelaytest.Lossy) {})
}

// runStallShareWith is runStallShare after setup, which may change the
// lab and legs before the share opens.
func runStallShareWith(t *testing.T, hole func(legs *anonrelaytest.Lossy), setup func(legs *anonrelaytest.Lossy)) *stallShare {
	t.Helper()
	return runStallShareOn(t, hole, setup, nil)
}

// lossyTrust is a relay trust whose connections go through box on t's
// in-memory network: a side's connections to the share relay (its box),
// which a test then holds apart from the other side's.
func lossyTrust(t *testing.T, box *anonrelaytest.Lossy) *relayTrust {
	tr := box.HTTPClient(simNet(t)).Transport.(*http.Transport)
	tr.DialTLSContext = tr.DialContext
	return &relayTrust{http: &http.Client{Transport: tr}}
}

// runStallShareOn is runStallShareWith whose receiver reaches the share
// relay through recvBox (nil: as the sender does).
func runStallShareOn(t *testing.T, hole func(legs *anonrelaytest.Lossy), setup func(legs *anonrelaytest.Lossy), recvBox *relayTrust) *stallShare {
	t.Helper()
	st := startStallShare(t, hole, setup, recvBox)
	select {
	case <-st.some:
	default:
		t.Fatal("the transfer ended before a quarter was in: no hole was made")
	}
	return st
}

// deadReceiver is a share whose receiver's every connection goes through
// its own lossy links, the ones to the share relay too (box), and hole
// runs on both at a quarter of the file: the receiver's network up but
// dead, the sender's working throughout.
func deadReceiver(t *testing.T, hole func(l *anonrelaytest.Lossy)) *stallShare {
	t.Helper()
	box := anonrelaytest.NewLossy(2, 0, time.Millisecond)
	t.Cleanup(box.Stop)
	return runStallShareOn(t, func(legs *anonrelaytest.Lossy) { hole(box); hole(legs) }, func(*anonrelaytest.Lossy) {}, lossyTrust(t, box))
}

// startStallShare runs the share to both ends; some is closed if a
// quarter of the file came in before the end.
func startStallShare(t *testing.T, hole func(legs *anonrelaytest.Lossy), setup func(legs *anonrelaytest.Lossy), recvBox *relayTrust) *stallShare {
	t.Helper()
	return startStallShareOf(t, 4<<20, hole, setup, recvBox)
}

// startStallShareOf is startStallShare with one file of size bytes.
func startStallShareOf(t *testing.T, size int, hole func(legs *anonrelaytest.Lossy), setup func(legs *anonrelaytest.Lossy), recvBox *relayTrust) *stallShare {
	t.Helper()
	l := newNF1Lab(t)
	n := simNet(t)
	te := tenv(t)
	legs := anonrelaytest.NewLossy(1, 0, time.Millisecond)
	legs.SetRate(1 << 20)
	t.Cleanup(legs.Stop)
	setup(legs)
	dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
	nr := relaycoretest.NewSim(t, n, "10.0.0.2") // the lab's nf1 relay again, the receiver's sessions through legs
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return dial(ctx, "tcp", nr.Proxy)
		}}
	}
	st := &stallShare{legs: legs, want: make([]byte, size), dir: t.TempDir()}
	_, _ = rand.Read(st.want)
	src := filepath.Join(t.TempDir(), "one.bin")
	must(t, os.WriteFile(src, st.want, 0o644))
	t0 := time.Now()
	st.slog, st.rlog = &netLog{t0: t0}, &netLog{t0: t0}
	o, err := Share(l.ctx, "", []string{src})
	must(t, err)
	o.OnNetwork = st.slog.on
	sdone := make(chan error, 1)
	go func() {
		res, err := o.Run(l.ctx, nil, nil)
		st.sres, st.sendAt = res, time.Since(t0)
		sdone <- err
	}()
	if recvBox != nil { // the receiver's connections to the share relay: its own from here on (a Client keeps the HTTP client it was made with)
		was := te.trust.Load()
		te.trust.Store(recvBox)
		defer te.trust.Store(was)
	}
	in := l.claim(t, o.Code)
	in.OnNetwork = st.rlog.on
	var once sync.Once
	some, holed, quit := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() { // never from xfer's callback
		defer close(holed)
		select {
		case <-some:
			st.holeAt = time.Since(t0)
			hole(legs)
		case <-quit: // the share ended before a quarter was in
		}
	}()
	st.res, st.rerr = in.Accept(l.ctx, st.dir, func(got int64) {
		if got >= int64(size)/4 && got < int64(size) {
			once.Do(func() { close(some) })
		}
	})
	st.some = some
	select {
	case <-some:
	default:
		close(quit)
	}
	<-holed
	st.serr = <-sdone
	// a cut session's ends linger (pathswitch's Detach, 30 s)
	wait, done := context.WithTimeout(context.Background(), 31*time.Second)
	defer done()
	<-wait.Done()
	t.Logf("hole at %v; the receiver said %q and ended: %v; the sender said %q and ended: %v; %v in all", st.holeAt, st.rlog, st.rerr, st.slog, st.serr, time.Since(t0))
	return st
}

// stallWant is the stall's bound: 15 s; relayWant is how lately the relay
// must have been heard for a stall to be the other device's: 20 s.
const (
	stallWant = 15 * time.Second
	relayWant = 20 * time.Second
)

// stalledAt checks that l's first word is reason, said at least
// stallWant-early and less than late after the hole, and returns when it
// was said. The receiver's last progress is the hole (early 0; the bytes
// in flight then arrive within the second after it); the sender's is the
// receiver's last word to it before the hole, up to early before it (it
// reads the receiver's count as chunks land, at 1 MiB/s). late is
// stallWant plus a second for the other device's stall, relayWant plus a
// second for this device's (the relay's last word may be that old).
func stalledAt(t *testing.T, who string, l *netLog, reason string, hole, early, late time.Duration) time.Duration {
	t.Helper()
	said, at := l.get()
	if len(said) == 0 || said[0] != reason {
		t.Fatalf("%s said %q of its network, want %s first", who, l, reason)
	}
	if d := at[0] - hole; d < stallWant-early || d >= late {
		t.Fatalf("%s said %s %v after every packet began to vanish, want %v to %v", who, reason, d, stallWant-early, late)
	}
	return at[0]
}

// TestNetworkStalledThenDead: every connection of the receiver swallows
// its packets from a quarter of the file on, its connection to the share
// relay too (its Wi-Fi up but dead). It says network_stalled 15 to 20 s
// later (no byte for 15 s, the relay not heard for 20 s), once, never
// peer_stalled, and goes on trying: nothing ends then. Its connection to
// the relay does not come back, and 90 to 105 s in Accept ends as
// ErrNetworkDead, which keeps what was verified.
func TestNetworkStalledThenDead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := deadReceiver(t, func(l *anonrelaytest.Lossy) { l.Blackout(time.Hour) })
		at := stalledAt(t, "the receiver", st.rlog, ReasonNetworkStalled, st.holeAt, 0, relayWant+time.Second)
		if said, _ := st.rlog.get(); len(said) != 1 {
			t.Fatalf("the receiver said %q, want %s once and nothing after it", st.rlog, ReasonNetworkStalled)
		}
		var dead ErrNetworkDead
		var kept ErrKept
		if !errors.As(st.rerr, &dead) || !errors.As(st.rerr, &kept) || kept.Bytes == 0 {
			t.Fatalf("accept on a dead network: %v, want ErrNetworkDead with what came kept", st.rerr)
		}
		// the sender ends within anonshare.PeerLeftAfter of the receiver; then the 31 s linger wait
		ended := time.Since(st.rlog.t0) - 31*time.Second - st.holeAt
		if ended < 90*time.Second || ended > 150*time.Second {
			t.Fatalf("the share ended about %v after every packet began to vanish (the stall was said at %v): want it to go on trying until its connection to the relay is given up (90 to 105 s, then the sender's end)", ended, at-st.holeAt)
		}
	})
}

// TestPeerSilentIsNotThisNetwork: the same share from the sender's side,
// whose own network works throughout while the receiver's is dead. It
// still hears the share relay, so the silence is the other device's: it
// says peer_stalled 15 s after the receiver's last word, never
// network_stalled, and its share ends as the receiver's leaving, never as
// ErrNetworkDead.
func TestPeerSilentIsNotThisNetwork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := deadReceiver(t, func(l *anonrelaytest.Lossy) { l.Blackout(time.Hour) })
		stalledAt(t, "the sender", st.slog, ReasonPeerStalled, st.holeAt, time.Second, stallWant+time.Second)
		if said, _ := st.slog.get(); len(said) != 1 {
			t.Errorf("the sender, whose own network works, said %q: want %s once, and no %s while only the receiver's network is dead", st.slog, ReasonPeerStalled, ReasonNetworkStalled)
		}
		if st.serr == nil || errors.As(st.serr, new(ErrNetworkDead)) || !errors.Is(st.serr, ErrReceiverGone) {
			t.Errorf("run with only the receiver's network dead: %v, want the receiver's leaving, not ErrNetworkDead", st.serr)
		}
	})
}

// TestRelayHeardSessionsSilent: the receiver's sessions swallow every
// packet from a quarter of the file on while its connection to the share
// relay works (the sender fell silent, or only the transfer's path is
// cut). The relay is heard, so the receiver says peer_stalled at 15 s,
// once, and never network_stalled. It goes on opening sessions to the
// engine's own limit (receiveOutage, 4 minutes with no session open) and
// ends there as the lost connection, what came kept: not as
// ErrNetworkDead, whose network it is not.
func TestRelayHeardSessionsSilent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := runStallShare(t, func(legs *anonrelaytest.Lossy) { legs.Blackout(time.Hour) })
		at := stalledAt(t, "the receiver", st.rlog, ReasonPeerStalled, st.holeAt, 0, stallWant+2*time.Second)
		stalledAt(t, "the sender", st.slog, ReasonPeerStalled, st.holeAt, time.Second, stallWant+time.Second)
		for who, l := range map[string]*netLog{"the receiver": st.rlog, "the sender": st.slog} {
			if said, _ := l.get(); len(said) != 1 {
				t.Fatalf("%s said %q, want %s once", who, l, ReasonPeerStalled)
			}
		}
		var out *xfer.OutageError
		var kept ErrKept
		if errors.As(st.rerr, new(ErrNetworkDead)) || !errors.As(st.rerr, &out) || !errors.As(st.rerr, &kept) || kept.Bytes == 0 {
			t.Fatalf("accept with the relay heard and every session silent: %v, want the receive's outage limit with what came kept, not ErrNetworkDead", st.rerr)
		}
		if out.For != receiveOutage || receiveOutage != 4*time.Minute {
			t.Fatalf("the receive gave up after %v with no session, want the engine's limit %v (4 minutes)", out.For, receiveOutage)
		}
		// Accept returned before the 31 s linger wait and the sender's end
		if ended := time.Since(st.rlog.t0) - 32*time.Second; ended < at+receiveOutage-stallWant {
			t.Fatalf("accept ended about %v into the share: the stall at %v ended it early, want it to go on to the %v limit", ended, at, receiveOutage)
		}
		if st.serr == nil || errors.As(st.serr, new(ErrNetworkDead)) {
			t.Fatalf("run, told by the receiver that it gave up: %v, want that end as it is", st.serr)
		}
	})
}

// TestRelayBackWithoutTheShareIsNoDeadNetwork: the share's relay restarts
// with the transfer and is away for as long as a drain and a start take,
// or for most of what the share waits for it (anonshare.Abandon). Both
// sides hear nothing from it meanwhile, so each says network_stalled; then
// it answers that it does not know the share. That answer came over a
// network that works: both ends are ErrRelayGone (send it again), never
// ErrNetworkDead (check your network), and what came is kept.
func TestRelayBackWithoutTheShareIsNoDeadNetwork(t *testing.T) {
	t.Parallel()
	for _, away := range []time.Duration{30 * time.Second, 55 * time.Second} {
		t.Run(away.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var box *anonrelaytest.Lossy
				st := runStallShareWith(t, func(legs *anonrelaytest.Lossy) {
					legs.Blackout(time.Hour)
					box.Blackout(away)
					tenv(t).relay.Restart()
				}, func(*anonrelaytest.Lossy) {
					box = anonrelaytest.NewLossy(2, 0, time.Millisecond)
					t.Cleanup(box.Stop)
					tenv(t).trust.Store(lossyTrust(t, box))
				})
				stalledAt(t, "the receiver", st.rlog, ReasonNetworkStalled, st.holeAt, 0, relayWant+time.Second)
				stalledAt(t, "the sender", st.slog, ReasonNetworkStalled, st.holeAt, time.Second, relayWant+time.Second)
				var kept ErrKept
				if errors.As(st.rerr, new(ErrNetworkDead)) || !errors.Is(st.rerr, ErrRelayGone) || !errors.As(st.rerr, &kept) || kept.Bytes == 0 {
					t.Errorf("accept with the relay back without the share: %v, want ErrRelayGone with what came kept, not ErrNetworkDead", st.rerr)
				}
				if errors.As(st.serr, new(ErrNetworkDead)) || !errors.Is(st.serr, ErrRelayGone) {
					t.Errorf("run with the relay back without the share: %v, want ErrRelayGone, not ErrNetworkDead", st.serr)
				}
			})
		})
	}
}

// TestNetworkDeadOnBothSides: every connection of both sides swallows its
// packets from a quarter of the file on, the ones to the share relay too
// (each device's network up but dead). Both say network_stalled 15 to
// 20 s later and go on; the share's connection to its relay is the first
// limit to pass then (it does not come back, 90 to 105 s), and both
// ends are ErrNetworkDead, not "the relay went away" alone; the receiver
// keeps what it verified.
func TestNetworkDeadOnBothSides(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var box *anonrelaytest.Lossy
		st := runStallShareWith(t, func(legs *anonrelaytest.Lossy) { box.Blackout(time.Hour); legs.Blackout(time.Hour) }, func(*anonrelaytest.Lossy) {
			box = anonrelaytest.NewLossy(2, 0, time.Millisecond)
			t.Cleanup(box.Stop)
			tenv(t).trust.Store(lossyTrust(t, box))
		})
		at := stalledAt(t, "the receiver", st.rlog, ReasonNetworkStalled, st.holeAt, 0, relayWant+time.Second)
		stalledAt(t, "the sender", st.slog, ReasonNetworkStalled, st.holeAt, time.Second, relayWant+time.Second)
		var kept ErrKept
		if !errors.As(st.rerr, new(ErrNetworkDead)) || !errors.As(st.rerr, &kept) || kept.Bytes == 0 {
			t.Fatalf("accept with every connection dead: %v, want ErrNetworkDead with what came kept", st.rerr)
		}
		if !errors.As(st.serr, new(ErrNetworkDead)) {
			t.Fatalf("run with every connection dead: %v, want ErrNetworkDead", st.serr)
		}
		if ended := time.Since(st.rlog.t0) - 32*time.Second; ended < at+time.Minute || ended > st.holeAt+150*time.Second {
			t.Fatalf("the share ended about %v in, the stall was said at %v: want it to go on trying until its connection to the relay is given up (90 to 105 s)", ended, at)
		}
		for who, l := range map[string]*netLog{"the receiver": st.rlog, "the sender": st.slog} {
			if said, _ := l.get(); len(said) != 1 {
				t.Fatalf("%s said %q, want %s once", who, l, ReasonNetworkStalled)
			}
		}
	})
}

// TestNetworkStallClears: every connection of the receiver swallows its
// packets for 40 s and then delivers again. The receiver says
// network_stalled, the sender peer_stalled, and each network_resumed once
// packets are acknowledged again, nothing more; the share completes: the
// file arrives as sent.
func TestNetworkStallClears(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const hole = 40 * time.Second
		st := deadReceiver(t, func(l *anonrelaytest.Lossy) { l.Blackout(hole) })
		if st.rerr != nil || st.serr != nil {
			t.Fatalf("a share whose network came back after %v: accept %v, run %v", hole, st.rerr, st.serr)
		}
		stalledAt(t, "the receiver", st.rlog, ReasonNetworkStalled, st.holeAt, 0, relayWant+time.Second)
		stalledAt(t, "the sender", st.slog, ReasonPeerStalled, st.holeAt, time.Second, stallWant+time.Second)
		for who, l := range map[string]*netLog{"the receiver": st.rlog, "the sender": st.slog} {
			said, at := l.get()
			if len(said) != 2 || said[1] != ReasonNetworkResumed {
				t.Fatalf("%s said %q, want its stall, then %s", who, l, ReasonNetworkResumed)
			}
			if d := at[1] - st.holeAt; d < hole || d > hole+20*time.Second {
				t.Fatalf("%s said %s %v after the hole began, want it once packets pass again (%v)", who, ReasonNetworkResumed, d, hole)
			}
		}
		got, err := os.ReadFile(filepath.Join(st.dir, "one.bin"))
		if err != nil || !bytes.Equal(got, st.want) || st.res.Bytes != int64(len(st.want)) {
			t.Fatalf("the received file differs from the source (%+v): %v", st.res, err)
		}
	})
}

// TestNetworkQuietWhileBytesMove: a share that moves, slowly (4 MiB at
// 80 KiB/s a connection: over 30 s, twice the stall's bound), says nothing of its
// network on either side, with a receiver that asks the sender and with one of
// an older release, whose bytes alone tell the sender that it is there.
func TestNetworkQuietWhileBytesMove(t *testing.T) {
	t.Parallel()
	for _, askless := range []bool{false, true} {
		t.Run(fmt.Sprintf("askless=%v", askless), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tenv(t).askless = askless
				st := runStallShareWith(t, func(*anonrelaytest.Lossy) {}, func(legs *anonrelaytest.Lossy) { legs.SetRate(80 << 10) })
				if st.rerr != nil || st.serr != nil {
					t.Fatalf("accept %v, run %v", st.rerr, st.serr)
				}
				if took := time.Since(st.rlog.t0) - 31*time.Second; took < 2*stallWant {
					t.Fatalf("the share took %v, want over %v: it proves nothing of a share that outlasts the stall's bound", took, 2*stallWant)
				}
				if r, s := st.rlog.String(), st.slog.String(); r != "" || s != "" {
					t.Fatalf("a share whose bytes moved said of its network: receiver %q, sender %q; want nothing", r, s)
				}
			})
		})
	}
}

// busyShare is a share whose receiver's work on what it holds takes work
// of the bubble's clock at its nth piece of such work (1: the check of
// what its stage holds, before it asks for a byte; 2: the verify and
// commit, after the last), with no byte on any session meanwhile. It
// returns the share.
func busyShare(t *testing.T, nth int, work time.Duration) *stallShare {
	t.Helper()
	var n atomic.Int32
	var took atomic.Int64
	tenv(t).busyHook = func() {
		if int(n.Add(1)) == nth {
			t0 := time.Now()
			wait, done := context.WithTimeout(context.Background(), work) // the bubble's clock
			<-wait.Done()
			done()
			took.Store(int64(time.Since(t0)))
		}
	}
	st := startStallShare(t, func(*anonrelaytest.Lossy) {}, func(*anonrelaytest.Lossy) {}, nil)
	if st.rerr != nil || st.serr != nil {
		t.Fatalf("accept %v, run %v", st.rerr, st.serr)
	}
	if int(n.Load()) < nth || time.Duration(took.Load()) != work {
		t.Fatalf("the receiver worked on what it holds %d times, %v at the %d.: want %v there, or the share proves nothing", n.Load(), time.Duration(took.Load()), nth, work)
	}
	return st
}

// TestStageCheckIsNoStall: a receiver that checks what its stage holds
// for 40 s before it asks for the first byte (a resumed multi-GB
// transfer) says nothing of its network, and neither does the sender that
// waits for it: the receiver tells it that it is at work. So too where no ask
// is answered meanwhile (one that asks nothing).
func TestStageCheckIsNoStall(t *testing.T) {
	t.Parallel()
	for _, askless := range []bool{false, true} {
		t.Run(fmt.Sprintf("askless=%v", askless), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				tenv(t).askless = askless
				st := busyShare(t, 1, 40*time.Second) // over twice the stall's bound
				if r := st.rlog.String(); r != "" {
					t.Errorf("the receiver, at work on its stage, said %q of its network; want nothing", r)
				}
				if s := st.slog.String(); s != "" {
					t.Errorf("the sender, waiting for a receiver at work on its stage, said %q of its network; want nothing", s)
				}
			})
		})
	}
}

// TestFinalVerifyIsNoStall: a receiver that verifies and commits for
// 40 s after the last byte says nothing of its network, and neither does
// the sender that waits for its answer.
func TestFinalVerifyIsNoStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := busyShare(t, 2, 40*time.Second)
		if r := st.rlog.String(); r != "" {
			t.Errorf("the receiver, verifying what it received, said %q of its network; want nothing", r)
		}
		if s := st.slog.String(); s != "" {
			t.Errorf("the sender, waiting for the receiver's verify, said %q of its network; want nothing", s)
		}
	})
}

// TestFinalVerifyOutlastsTheEndBound: a receiver that verifies and
// commits for 3 minutes after the last byte (a phone, a multi-GB file),
// over twice the sessions' end bound (share.EndBound), does not end the
// sender as "the receiver left": its words that it is at work keep the
// sender's sessions, and the sender ends with the receiver's answer that
// it saved the file. Neither side says anything of its network.
func TestFinalVerifyOutlastsTheEndBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const work = 3 * time.Minute
		if work < 2*share.EndBound {
			t.Fatalf("a verify of %v proves nothing of the end bound (%v)", work, share.EndBound)
		}
		st := busyShare(t, 2, work)
		if st.sres.Files != 1 || st.sres.Bytes != int64(len(st.want)) {
			t.Errorf("the sender's result %+v, want the receiver's answer: 1 file, %d bytes", st.sres, len(st.want))
		}
		if got, err := os.ReadFile(filepath.Join(st.dir, "one.bin")); err != nil || !bytes.Equal(got, st.want) {
			t.Errorf("the received file differs from the source: %v", err)
		}
		if r, s := st.rlog.String(), st.slog.String(); r != "" || s != "" {
			t.Errorf("during the verify the receiver said %q, the sender %q of the network; want nothing", r, s)
		}
	})
}

// TestBusyReceiverThatDiesIsAStall: the receiver's word that it is at
// work is no promise: when its network dies while it works on its stage
// (its words stop coming), the sender says peer_stalled 15 s after the
// last of them.
func TestBusyReceiverThatDiesIsAStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		box := anonrelaytest.NewLossy(2, 0, time.Millisecond)
		t.Cleanup(box.Stop)
		var once sync.Once
		var diedAt time.Duration
		t0 := time.Now()
		tenv(t).busyHook = func() {
			once.Do(func() {
				time.Sleep(12 * time.Second) // two words went (5 s, 10 s)
				diedAt = time.Since(t0)
				box.Blackout(time.Hour)
				time.Sleep(time.Minute)
			})
		}
		st := startStallShare(t, func(*anonrelaytest.Lossy) {}, func(*anonrelaytest.Lossy) {}, lossyTrust(t, box))
		said, at := st.slog.get()
		if len(said) == 0 || said[0] != ReasonPeerStalled {
			t.Fatalf("the sender, whose receiver's words stopped, said %q; want %s", st.slog, ReasonPeerStalled)
		}
		// its last word came 10 s into the work, 2 s before the network died
		if d := at[0] - diedAt; d < stallWant-3*time.Second || d > stallWant {
			t.Fatalf("the sender said %s %v after the receiver's network died, want %v after its last word (2 s before)", ReasonPeerStalled, d, stallWant)
		}
	})
}

// TestVerifyingReceiverThatDiesEndsTheSender: the words of a receiver at
// its verify keep the sender only while they come. A receiver whose
// network dies 12 s into a verify of 10 minutes (its every connection,
// the ones to the share relay too) ends the sender as ErrReceiverGone
// about a minute later (the relay tells it that the receiver is gone),
// long before the verify is over.
func TestVerifyingReceiverThatDiesEndsTheSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		box := anonrelaytest.NewLossy(2, 0, time.Millisecond)
		t.Cleanup(box.Stop)
		var legs *anonrelaytest.Lossy
		var n atomic.Int32
		var diedAt time.Duration
		t0 := time.Now()
		tenv(t).busyHook = func() {
			if n.Add(1) != 2 { // 2: the verify and commit
				return
			}
			time.Sleep(12 * time.Second) // two words went (5 s, 10 s)
			diedAt = time.Since(t0)
			box.Blackout(time.Hour)
			legs.Blackout(time.Hour)
			time.Sleep(10*time.Minute - 12*time.Second)
		}
		st := startStallShare(t, func(*anonrelaytest.Lossy) {}, func(l *anonrelaytest.Lossy) { legs = l }, lossyTrust(t, box))
		if n.Load() < 2 || diedAt == 0 {
			t.Fatalf("the receiver worked on what it holds %d times, want its verify: the share proves nothing", n.Load())
		}
		if !errors.Is(st.serr, ErrReceiverGone) {
			t.Fatalf("run, whose receiver died in its verify: %v, want ErrReceiverGone", st.serr)
		}
		const within = 90 * time.Second
		d := st.sendAt - diedAt
		t.Logf("the sender ended %v after the receiver's network died", d)
		if d <= 0 || d > within {
			t.Fatalf("the sender ended %v after the receiver's network died, want within %v", d, within)
		}
	})
}

// TestNetworkDeadOnlyWhenStalled: only a share that ended on its
// connection while this device's network was told stalled is
// ErrNetworkDead: not one whose packets were answered to the end, not one
// whose other device fell silent while the relay was heard, not a
// cancelled one, not one the other side left.
func TestNetworkDeadOnlyWhenStalled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lost := ErrConnLost{&xfer.OutageError{For: receiveOutage, Err: context.DeadlineExceeded}}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		stalled := share.NewPulse(func(share.Stall) {})
		stalled.Start()
		defer stalled.Stop()
		peer := share.NewPulse(func(share.Stall) {})
		peer.Relay(func() time.Time { return time.Now().Add(-time.Second) }) // the relay heard a second ago, always
		peer.Start()
		defer peer.Stop()
		time.Sleep(share.StallAfter)
		synctest.Wait()
		back := share.NewPulse(func(share.Stall) {}) // its relay silent for 30 s, then heard once more: the share's end
		word := time.Now().Add(-30 * time.Second)
		back.Relay(func() time.Time { return word })
		back.Start()
		defer back.Stop()
		away := share.NewPulse(func(share.Stall) {}) // its relay silent for anonshare.Abandon
		gone := time.Now().Add(-anonshare.Abandon)
		away.Relay(func() time.Time { return gone })
		away.Start()
		defer away.Stop()
		time.Sleep(share.StallAfter)
		synctest.Wait()
		fresh := share.NewPulse(func(share.Stall) {})
		fresh.Start()
		defer fresh.Stop()
		if stalled.State() != share.NetworkStalled || back.State() != share.NetworkStalled || away.State() != share.NetworkStalled || peer.State() != share.PeerStalled || fresh.State() != share.Moving {
			t.Fatalf("after %v with no progress: %v with no relay, %v with the relay heard, %v at once; want network stalled, peer stalled, moving", share.StallAfter, stalled.State(), peer.State(), fresh.State())
		}
		for _, c := range []struct {
			name string
			ctx  context.Context
			p    *share.Pulse
			err  error
			dead bool
		}{
			{"the connection lost while stalled", context.Background(), stalled, lost, true},
			{"a session's end bound while stalled", context.Background(), stalled, share.ErrNoProgress, true},
			{"the connection lost, its packets answered until then", context.Background(), fresh, lost, false},
			{"the connection lost while the other device was the silent one", context.Background(), peer, lost, false},
			{"cancelled while stalled", cancelled, stalled, lost, false},
			{"the sender left while stalled", context.Background(), stalled, ErrSenderGone, false},
			{"the relay answered that it does not know the share", context.Background(), back, ErrConnLost{ErrRelayGone}, false},
			{"the relay did not come back", context.Background(), away, ErrConnLost{ErrRelayGone}, true},
			{"a session lost while stalled, the relay heard since", context.Background(), back, lost, true},
			{"no error", context.Background(), stalled, nil, false},
		} {
			got := networkDead(c.ctx, c.p, c.err)
			if errors.As(got, new(ErrNetworkDead)) != c.dead || !errors.Is(got, c.err) {
				t.Errorf("%s: %v, want ErrNetworkDead %v wrapping the end", c.name, got, c.dead)
			}
		}
	})
}

// deadSender is a share of one 32 MiB file whose sender's every
// connection goes through its own lossy links, the ones to the share
// relay (box) and its nf1 agent's to the nf1 relay (link, at 1 MiB/s as
// the receiver's legs), and hole runs on both at a quarter of the file:
// the sender's network up but dead, the receiver's working throughout.
// The file is larger than what the path buffers, so the sender has a
// write waiting on its session when the hole comes.
func deadSender(t *testing.T, hole func(l *anonrelaytest.Lossy)) *stallShare {
	t.Helper()
	box, link := anonrelaytest.NewLossy(3, 0, time.Millisecond), anonrelaytest.NewLossy(4, 0, time.Millisecond)
	t.Cleanup(box.Stop)
	t.Cleanup(link.Stop)
	link.SetRate(1 << 20)
	recv := &relayTrust{}
	st := startStallShareOf(t, 32<<20, func(*anonrelaytest.Lossy) { hole(box); hole(link) }, func(*anonrelaytest.Lossy) {
		te := tenv(t)
		*recv = *te.trust.Load() // the receiver's: the lab's own
		te.trust.Store(lossyTrust(t, box))
		dial := link.HTTPClient(simNet(t)).Transport.(*http.Transport).DialContext
		te.nf1Agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, dial) }
	}, recv)
	select {
	case <-st.some:
	default:
		t.Fatal("the transfer ended before a quarter was in: no hole was made")
	}
	return st
}

// deadWant is how long after its packets began to vanish a share's
// connection to its relay is given up: 90 to 105 s. The relay's last
// word was up to anonshare.PingEvery (15 s) old then, the connection
// counts as broken once that word is 45 s old, and it has
// anonshare.Abandon (60 s) to come back.
const deadFrom, deadTo = 90 * time.Second, 105 * time.Second

// TestSenderNetworkDeadSaysSoOnce: every connection of the sender
// swallows its packets from a quarter of the file on (its Wi-Fi up but
// dead) while it has a write waiting on its session. It says
// network_stalled 15 to 20 s later, once, and nothing after it: the
// session's reset 15 s in (the link's liveness timeout) fails that write
// with the bytes the session's window had taken, which nobody
// acknowledged and which are no progress (no network_resumed, no later
// stall). Run ends as ErrNetworkDead 90 to 105 s after the packets began
// to vanish.
func TestSenderNetworkDeadSaysSoOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := deadSender(t, func(l *anonrelaytest.Lossy) { l.Blackout(time.Hour) })
		stalledAt(t, "the sender", st.slog, ReasonNetworkStalled, st.holeAt, time.Second, relayWant+time.Second)
		if said, _ := st.slog.get(); len(said) != 1 {
			t.Fatalf("the sender, whose network stayed dead, said %q: want %s once and nothing after it", st.slog, ReasonNetworkStalled)
		}
		if !errors.As(st.serr, new(ErrNetworkDead)) {
			t.Fatalf("run on a dead network: %v, want ErrNetworkDead", st.serr)
		}
		if d := st.sendAt - st.holeAt; d < deadFrom || d > deadTo+time.Second {
			t.Fatalf("run ended %v after every packet began to vanish, want %v to %v", d, deadFrom, deadTo)
		}
	})
}

// TestSenderNetworkStallClears: the sender's every connection swallows
// its packets for 40 s and then delivers again. The sender says
// network_stalled 15 to 20 s in, and network_resumed only once the hole
// is over and bytes are acknowledged again: nothing in between, whatever
// its sessions' resets return to their writers.
func TestSenderNetworkStallClears(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const hole = 40 * time.Second
		st := deadSender(t, func(l *anonrelaytest.Lossy) { l.Blackout(hole) })
		stalledAt(t, "the sender", st.slog, ReasonNetworkStalled, st.holeAt, time.Second, relayWant+time.Second)
		said, at := st.slog.get()
		if len(said) < 2 || said[1] != ReasonNetworkResumed {
			t.Fatalf("the sender said %q, want %s, then %s once its packets pass again", st.slog, ReasonNetworkStalled, ReasonNetworkResumed)
		}
		if d := at[1] - st.holeAt; d < hole {
			t.Fatalf("the sender said %s %v after its packets began to vanish, while they still vanished (%v): nothing was acknowledged then", ReasonNetworkResumed, d, hole)
		}
	})
}

// TestSenderNetworkTakenAway: the system closes the sender's every
// connection at once and lets it open no other (airplane mode), a quarter
// of the file in. The sender says network_stalled 15 to 20 s later,
// once, and Run ends as ErrNetworkDead about a minute after the
// connections went: its connection to the share relay broke at once and
// had anonshare.Abandon (60 s) to come back.
func TestSenderNetworkTakenAway(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		st := deadSender(t, func(l *anonrelaytest.Lossy) { l.Stop() })
		stalledAt(t, "the sender", st.slog, ReasonNetworkStalled, st.holeAt, time.Second, relayWant+time.Second)
		if said, _ := st.slog.get(); len(said) != 1 {
			t.Fatalf("the sender, whose network was taken away, said %q: want %s once and nothing after it", st.slog, ReasonNetworkStalled)
		}
		if !errors.As(st.serr, new(ErrNetworkDead)) {
			t.Fatalf("run with the network taken away: %v, want ErrNetworkDead", st.serr)
		}
		if d := st.sendAt - st.holeAt; d < time.Minute || d > 70*time.Second {
			t.Fatalf("run ended %v after its connections went, want about a minute (60 to 70 s)", d)
		}
	})
}
