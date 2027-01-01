// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/netip"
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
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// endSlack is how long after the receiver holds the last byte either side
// may take to say done: some round trips (the longest here is 40 ms),
// never a bound's length (endWordWait, nfnet's listenDrain: 5 s each).
const endSlack = 200 * time.Millisecond

// endTimes runs a share of tree(t) (big.bin bigBytes long) from l's
// sender at home ("": the listed relay) to a receiver that claims at
// claimAt ("": the code's relay) and returns
// how long after the last byte landed each side said done. exit (nil:
// none) runs as the sender's Run returned: what its process's end does.
func endTimes(t *testing.T, l *nf1Lab, home, claimAt string, bigBytes int, rlog *pathLog, exit func()) (send, recv time.Duration) {
	t.Helper()
	src := tree(t)
	big := make([]byte, bigBytes)
	_, _ = rand.Read(big)
	must(t, os.WriteFile(filepath.Join(src, "2026", "big.bin"), big, 0o644))
	o, err := Share(l.ctx, home, []string{src})
	must(t, err)
	type end struct {
		at  time.Time
		err error
	}
	done := make(chan end, 1)
	go func() {
		_, err := o.Run(l.ctx, nil, nil)
		e := end{time.Now(), err}
		if exit != nil {
			exit()
		}
		done <- e
	}()
	tg, err := ParseTarget(claimAt, o.Code)
	must(t, err)
	in, err := Claim(l.ctx, tg)
	must(t, err)
	in.OnPath = rlog.on
	dir := t.TempDir()
	var last time.Time // when the last byte landed (xfer calls received one at a time, before Accept returns)
	if _, err := in.Accept(l.ctx, dir, func(n int64) {
		if n == o.Offer.Bytes {
			last = time.Now()
		}
	}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	rend := time.Now()
	s := <-done
	if s.err != nil {
		t.Fatalf("run: %v", s.err)
	}
	same(t, src, filepath.Join(dir, "photos"))
	return s.at.Sub(last), rend.Sub(last)
}

// TestShareEndsAtItsLastByte: on every path a share takes, both sides say
// done within some round trips of the last byte. Neither side's end waits
// for a step the other takes only after it: the sender's listener waits
// for the final session, which the receiver ends, and the receiver waits
// for the sender's END.
func TestShareEndsAtItsLastByte(t *testing.T) {
	t.Parallel()
	replicas := func(send, recv netip.Addr) func(t *testing.T) *nf1Lab {
		return func(t *testing.T) *nf1Lab {
			return newPathLab(t, directAt(0, 10*time.Millisecond, 4<<20, 0), legsAt(1<<20), send, recv).nf1Lab
		}
	}
	for _, c := range []struct {
		name string
		lab  func(t *testing.T) *nf1Lab
		big  int
		path string // the receiver's last path ("": relayed, no direct path)
	}{
		{name: "relayed", lab: newNF1Lab, big: 1 << 20},
		{name: "relayed across replicas", big: 1 << 20, lab: func(t *testing.T) *nf1Lab {
			l := replicas(wanSender, wanReceiver)(t)
			l.ctx = WithRelayOnly(l.ctx, true)
			return l
		}},
		// Its listener's Close waits a second for the direct path it had ready.
		{name: "relayed, the direct path gone at the end", big: 1 << 20, lab: func(t *testing.T) *nf1Lab {
			router := directAt(0, 10*time.Millisecond, 4<<20, 0)
			tenv(t).endHook = func(*anonshare.HTTPMailbox) error { router.SetLoss(1); return nil }
			return newPathLab(t, router, legsAt(1<<20), wanSender, wanReceiver).nf1Lab
		}},
		{name: "direct", lab: replicas(wanSender, wanReceiver), big: 4 << 20, path: ReasonDirectInternet},
		{name: "direct on a LAN", lab: replicas(phoneSender, phoneReceiver), big: 4 << 20, path: ReasonDirectLAN},
		{name: "a page on the relay", big: 1 << 20, lab: func(t *testing.T) *nf1Lab {
			l := newPageShare(t, 1<<20, 0)
			l.net.SetUDP(func() bool { return false })
			return l.nf1Lab
		}},
		{name: "a page on its data channel", big: 8 << 20, path: ReasonDirectWebRTC, lab: func(t *testing.T) *nf1Lab {
			return newPageShare(t, 1<<20, 0).nf1Lab
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := c.lab(t)
				var paths pathLog
				send, recv := endTimes(t, l, "", "", c.big, &paths, nil)
				got := paths.list()
				if c.path == "" && slices.ContainsFunc(got, func(p string) bool {
					return p == ReasonDirectInternet || p == ReasonDirectLAN || p == ReasonDirectWebRTC
				}) ||
					c.path != "" && (len(got) == 0 || got[len(got)-1] != c.path) {
					t.Fatalf("the share took %v, want its end on %q", got, c.path)
				}
				if send > endSlack || recv > endSlack {
					t.Errorf("after the last byte the sender ended in %v and the receiver in %v, want %v at most", send, recv, endSlack)
				}
				waitDetached(t)
				if late := paths.list(); len(late) != len(got) {
					t.Errorf("the receiver was told of path changes after its end: %v, then %v", got, late[len(got):])
				}
			})
		})
	}
	t.Run("claimed at another relay", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			home, own, _, op := simChainPair(t)
			var paths pathLog
			send, recv := endTimes(t, &nf1Lab{ctx: tctx(t)}, home.Host, own.Host, 1<<20, &paths, nil)
			if !op.has("/s/v1/chain") {
				t.Fatalf("the claim was not chained: %v", op)
			}
			if send > endSlack || recv > endSlack {
				t.Errorf("after the last byte the sender ended in %v and the receiver in %v, want %v at most", send, recv, endSlack)
			}
		})
	})
}

// TestShareEndsWhenTheSenderExits: a sender whose program exits as soon as
// Run returned (its listener's drain cut, every path from it dead) leaves a
// receiver that has every file and still ends at once, on a direct path
// and relayed.
func TestShareEndsWhenTheSenderExits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		relayOnly bool
	}{{"direct", false}, {"relayed", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				router := directAt(0, 10*time.Millisecond, 4<<20, 0)
				l := newPathLab(t, router, legsAt(1<<20), wanSender, wanReceiver).nf1Lab
				l.ctx = WithRelayOnly(l.ctx, c.relayOnly)
				exit, cuts := senderExit(t, router)
				var paths pathLog
				_, recv := endTimes(t, l, "", "", 4<<20, &paths, exit)
				if got := paths.list(); slices.Contains(got, ReasonDirectInternet) == c.relayOnly {
					t.Fatalf("the share took %v", got)
				}
				if cuts() == 0 {
					t.Fatal("no connection of the sender's agent was cut")
				}
				if recv > endSlack {
					t.Errorf("the receiver ended %v after the last byte, want %v at most", recv, endSlack)
				}
				waitDetached(t)
			})
		})
	}
}

// senderExit is what the end of the sender's program does, for a share
// opened after it: every path from its agent is dead. cuts is how many of
// its connections to the relay that cut.
func senderExit(t *testing.T, router *anonrelaytest.LossRouter) (exit func(), cuts func() int) {
	te, relay := tenv(t), simNet(t)
	var mu sync.Mutex
	var conns []net.Conn // the sender's agent's to the relay
	agentCtx := te.nf1Agent
	te.nf1Agent = func(ctx context.Context) context.Context {
		return agenttest.WithDialRelay(agentCtx(ctx), func(ctx context.Context, network, addr string) (net.Conn, error) {
			nc, err := relay.Dial(ctx, network, addr)
			if err == nil {
				mu.Lock()
				conns = append(conns, nc)
				mu.Unlock()
			}
			return nc, err
		})
	}
	exit = func() {
		router.SetLoss(1)
		mu.Lock()
		defer mu.Unlock()
		for _, nc := range conns {
			_ = nc.Close()
		}
	}
	return exit, func() int { mu.Lock(); defer mu.Unlock(); return len(conns) }
}

// TestShareEndKeepsWhatLanded: both sides say done, the files kept,
// whichever of the sender's words comes first and whichever is lost: the
// final session's clean end, END over the box. The box is faster than the
// session here, and the sender's CLOSE ends both: so the sender reads the
// receiver's answer that it kept before it closes anything, and when its
// END cannot go (the box's chain lost a frame) its CLOSE follows that
// answer at once. With both words over the box lost, both sides still
// end, by the bounds.
func TestShareEndKeepsWhatLanded(t *testing.T) {
	t.Parallel()
	const leg = 300 * time.Millisecond // the receiver's to the relay, one way
	gap := errors.New("the box's chain lost a frame")
	noEnd := func(*anonshare.HTTPMailbox) error { return gap }
	slowLeg := func(t *testing.T) *nf1Lab {
		l, te := newPathLab(t, directAt(0, 10*time.Millisecond, 4<<20, 0), legsAt(4<<20), wanSender, wanReceiver), tenv(t)
		l.ctx = WithRelayOnly(l.ctx, true)
		slow := anonrelaytest.NewLossy(1, 0, leg)
		t.Cleanup(slow.Stop)
		dial, relay := slow.HTTPClient(simNet(t)).Transport.(*http.Transport).DialContext, te.nf1Relay
		te.nf1Relay = func(host string) nfnet.Config {
			cfg := relay(host)
			cfg.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx, "tcp", l.proxy) }
			return cfg
		}
		return l.nf1Lab
	}
	page := func(t *testing.T) *nf1Lab { return newPageShare(t, 1<<20, 20*time.Millisecond).nf1Lab }
	for _, c := range []struct {
		name string
		lab  func(t *testing.T) *nf1Lab
		big  int
		path string                             // the receiver's last path ("": relayed)
		end  func(*anonshare.HTTPMailbox) error // before the END over the box
		most time.Duration
	}{
		{"END first, a slow relay leg", slowLeg, 1 << 20, "", nil, 8 * leg},
		{"END first, a page's data channel", page, 8 << 20, ReasonDirectWebRTC, nil, endSlack},
		{"no END, a slow relay leg", slowLeg, 1 << 20, "", noEnd, 8 * leg},
		{"no END, a page's data channel", page, 8 << 20, ReasonDirectWebRTC, noEnd, endSlack},
		{"no END, a page on the relay", func(t *testing.T) *nf1Lab {
			l := newPageShare(t, 1<<20, 0)
			l.net.SetUDP(func() bool { return false })
			return l.nf1Lab
		}, 1 << 20, "", noEnd, endSlack},
		{"no END and no CLOSE", slowLeg, 1 << 20, "", func(mb *anonshare.HTTPMailbox) error { _ = mb.Close(); return gap }, 2*endWordWait + 8*leg}, // the END's bound, then endMailbox's
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := c.lab(t)
				tenv(t).endHook = c.end
				var paths pathLog
				send, recv := endTimes(t, l, "", "", c.big, &paths, nil) // both say done, the files are there
				t.Logf("after the last byte the sender ended in %v and the receiver in %v", send, recv)
				if got := paths.list(); c.path != "" && (len(got) == 0 || got[len(got)-1] != c.path) {
					t.Fatalf("the share took %v, want its end on %q", got, c.path)
				}
				if send > c.most || recv > c.most {
					t.Errorf("after the last byte the sender ended in %v and the receiver in %v, want %v at most", send, recv, c.most)
				}
				waitDetached(t)
			})
		})
	}
}

// endOf runs a share of tree(t) (big.bin bigBytes long) on l and returns
// each side's end, the directory received into, when the sender's Run
// returned and how long its listener's Close still ran then (0: it had
// returned).
func endOf(t *testing.T, l *nf1Lab, bigBytes int, rlog *pathLog) (serr, rerr error, dir string, ran time.Time, closing time.Duration) {
	t.Helper()
	return endOfAt(t, l, bigBytes, rlog, new(time.Time))
}

// endOfAt is endOf; accepted gets when the receiver's Accept returned.
func endOfAt(t *testing.T, l *nf1Lab, bigBytes int, rlog *pathLog, accepted *time.Time) (serr, rerr error, dir string, ran time.Time, closing time.Duration) {
	t.Helper()
	src := tree(t)
	must(t, os.WriteFile(filepath.Join(src, "2026", "big.bin"), make([]byte, bigBytes), 0o644))
	o, err := Share(l.ctx, "", []string{src})
	must(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := o.Run(l.ctx, nil, nil)
		ran = time.Now()
		_ = o.ln.Close() // a second Close returns with the first
		closing = time.Since(ran)
		done <- err
	}()
	tg, err := ParseTarget("", o.Code)
	must(t, err)
	in, err := Claim(l.ctx, tg)
	must(t, err)
	in.OnPath = rlog.on
	dir = t.TempDir()
	_, rerr = in.Accept(l.ctx, dir, func(int64) {})
	*accepted = time.Now()
	return <-done, rerr, dir, ran, closing
}

// TestShareEndWaitsOutABlip: the sender's END cannot go (the box's chain
// lost a frame) and the page's data channel drops every packet from the
// moment the receiver keeps what it committed: its OK may still be in
// flight, its answer that it kept is. Neither side leaves the session
// while it lives: a blip that passes ends both sides done, however long
// next to endWordWait. A path that never comes back leaves the receiver
// with its files all the same, and the sender never says sent.
func TestShareEndWaitsOutABlip(t *testing.T) {
	t.Parallel()
	gap := errors.New("the box's chain lost a frame")
	for _, c := range []struct {
		name string
		blip time.Duration
		sent bool
	}{
		{"a blip below the END's bound", 3 * time.Second, true},
		{"a blip above the END's bound", endWordWait + time.Second, true},
		{"a blip of twice the bound", 2*endWordWait + 2*time.Second, true},
		{"the path is gone", time.Hour, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPageShare(t, 1<<20, 20*time.Millisecond)
				tenv(t).endHook = func(*anonshare.HTTPMailbox) error { return gap }
				tenv(t).keepHook = func() {
					l.net.SetUDP(func() bool { return false })
					time.AfterFunc(c.blip, func() { l.net.SetUDP(func() bool { return true }) })
				}
				var paths pathLog
				serr, rerr, dir, _, _ := endOf(t, l.nf1Lab, 8<<20, &paths)
				if got := paths.list(); len(got) == 0 || got[len(got)-1] != ReasonDirectWebRTC {
					t.Fatalf("the share took %v, want its end on the data channel", got)
				}
				_, statErr := os.Stat(filepath.Join(dir, "photos", "2026", "big.bin"))
				if rerr != nil || statErr != nil {
					t.Errorf("accept: %v; the file: %v; want the receiver done and the file kept", rerr, statErr)
				}
				if c.sent != (serr == nil) {
					t.Errorf("run: %v; want sent: %v", serr, c.sent)
				}
				waitDetached(t)
			})
		})
	}
}

// TestShareEndUnconfirmedWithoutTheAnswer: the receiver committed every
// file, its OK reached the sender, and its path to the sender is gone from
// then on, before its answer that it kept. It keeps the files: no word of
// the sender's is needed for that, and it ends endWordWait after the
// sender's clean end. The sender never says sent, with its END gone over
// the box or not: it holds the OK and not the answer, so it is
// unconfirmed (relaycore spec/ShareAddr.tla DoneKept, CommittedStays;
// mutants end-says-sent, linger-removes).
func TestShareEndUnconfirmedWithoutTheAnswer(t *testing.T) {
	t.Parallel()
	gap := errors.New("the box's chain lost a frame")
	for _, c := range []struct {
		name string
		end  func(*anonshare.HTTPMailbox) error
	}{
		{"the END goes", nil},
		{"no END", func(*anonshare.HTTPMailbox) error { return gap }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPageShare(t, 1<<20, 20*time.Millisecond)
				var keptAt, acceptedAt time.Time
				verdict := make(chan struct{})
				tenv(t).endHook = func(mb *anonshare.HTTPMailbox) error { // the sender read the OK
					close(verdict)
					if c.end != nil {
						return c.end(mb)
					}
					return nil
				}
				tenv(t).keepHook = func() {
					<-verdict
					keptAt = time.Now()
					l.net.SetUDP(func() bool { return false })
				}
				var paths pathLog
				serr, rerr, dir, _, _ := endOfAt(t, l.nf1Lab, 8<<20, &paths, &acceptedAt)
				if got := paths.list(); len(got) == 0 || got[len(got)-1] != ReasonDirectWebRTC {
					t.Fatalf("the share took %v, want its end on the data channel", got)
				}
				_, statErr := os.Stat(filepath.Join(dir, "photos", "2026", "big.bin"))
				if rerr != nil || statErr != nil {
					t.Errorf("accept: %v; the file: %v; want the receiver done and the file kept", rerr, statErr)
				}
				if !errors.Is(serr, ErrUnconfirmed) {
					t.Errorf("run: %v; want the sender unconfirmed: the receiver's answer never reached it", serr)
				}
				t.Logf("the receiver ended %v after it kept", acceptedAt.Sub(keptAt))
				waitDetached(t)
			})
		})
	}
}

// TestShareEndWaitsForItsListenerWhenACloseGaveUp: Run returns while its
// listener's Close still runs only when every session's own Close settled
// (the usual end). A receiver that goes silent at the verdict leaves the
// final session's Close to give up and reset the session itself: Run then
// returns only once the listener's Close did, which gives that reset its
// grace (relay spec/AgentStop.tla ExitAfterEnd). The silent row's session
// may take a direct path: only this program can bring such a session's
// peer its reset. A relay-only one's is the relay's to bring, and the
// listener's Close then ends at once.
func TestShareEndWaitsForItsListenerWhenACloseGaveUp(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		silent bool
	}{{"the usual end", false}, {"a receiver silent from the verdict on", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				router := directAt(0, 10*time.Millisecond, 4<<20, 0)
				l, te := newPathLab(t, router, legsAt(4<<20), wanSender, wanReceiver), tenv(t)
				l.ctx = WithRelayOnly(l.ctx, !c.silent)
				leg := anonrelaytest.NewLossy(1, 0, time.Millisecond) // the receiver's, to the relay
				t.Cleanup(leg.Stop)
				dial, relay := leg.HTTPClient(simNet(t)).Transport.(*http.Transport).DialContext, te.nf1Relay
				te.nf1Relay = func(host string) nfnet.Config {
					cfg := relay(host)
					cfg.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx, "tcp", l.proxy) }
					return cfg
				}
				var verdict time.Time
				te.endHook = func(*anonshare.HTTPMailbox) error {
					verdict = time.Now()
					if c.silent {
						leg.Blackout(time.Hour)
						router.SetLoss(1)
					}
					return nil
				}
				var paths pathLog
				serr, rerr, _, ran, closing := endOf(t, l.nf1Lab, 1<<20, &paths)
				took := ran.Sub(verdict)
				t.Logf("run: %v, %v after the verdict; accept: %v; the listener's Close ran %v past Run", serr, took, rerr, closing)
				if serr != nil {
					t.Fatalf("run: %v", serr)
				}
				switch {
				case !c.silent && (closing == 0 || rerr != nil || took > endSlack):
					t.Errorf("accept: %v; Run returned %v after the verdict and its listener's Close ran %v past it, want Run not to wait for it", rerr, took, closing)
				case c.silent && took < closeGaveUp:
					t.Fatalf("Run returned %v after the verdict: no Close gave up (closeGaveUp %v)", took, closeGaveUp)
				case c.silent && closing != 0:
					t.Errorf("Run returned %v before its listener's Close did, with a session it reset itself", closing)
				}
				waitDetached(t)
			})
		})
	}
}

// TestShareEndResetReachesADeviceThatIsBack: a device of the share that is
// on a direct path and off the network as the settled share resets its
// session hears that reset once it is back within the grace, though the
// sender's program exits as soon as Run returns. Without the grace nobody
// is left to say it, and the device holds the session for its detach bound
// (30 s; relay spec/AgentStop.tla ExitAfterEnd, mutant exit-inside-close).
func TestShareEndResetReachesADeviceThatIsBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const back = 200 * time.Millisecond // after the reset
		router := directAt(0, 10*time.Millisecond, 4<<20, 0)
		l, te := newPathLab(t, router, legsAt(1<<20), wanSender, wanReceiver), tenv(t)
		exit, _ := senderExit(t, router)
		s := l.send(t, tree(t))
		tg, err := ParseTarget("", s.o.Code)
		must(t, err)
		in, err := Claim(l.ctx, tg)
		must(t, err)
		// The device: one more session of the transfer, which reads nothing.
		n, leg := simNet(t), anonrelaytest.NewLossy(1, 0, 5*time.Millisecond)
		t.Cleanup(leg.Stop)
		dial := leg.HTTPClient(n).Transport.(*http.Transport).DialContext
		var away atomic.Bool
		var dialer sessionDialer
		var device *nfnet.Conn
		te.acceptHook = func() {
			id, err := manifestDigest(in.Offer.Manifest)
			must(t, err)
			cfg := te.nf1Config(in.dialer.relay)
			cfg.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx, "tcp", l.proxy) }
			dialer, err = newSessionDialer(te.env, cfg)
			must(t, err)
			ctx := agenttest.WithDirectNet(l.ctx, func() net.PacketConn { return awayUDP{n.ListenUDPAt(udpAt(wanReceiver.Next())), &away} })
			c, _, err := dialer.dial(ctx, in.target, te.nf1Mode(false), true, id)
			must(t, err)
			device = c.(*nfnet.Conn)
			dialer.firstLanded() // it may move
			sleepIn(3 * time.Second)
		}
		var resets time.Time // when the settled share resets the device's session, some round trips early
		te.keepHook = func() {
			resets = time.Now().Add(settledWait)
			time.AfterFunc(settledWait-time.Second, func() { // the sender's end is with the device by then
				away.Store(true)
				leg.Blackout(time.Second + back)
			})
			time.AfterFunc(settledWait+back, func() { away.Store(false) })
		}
		exited := make(chan error, 1)
		go func() {
			err := <-s.done
			exit()
			exited <- err
		}()
		_, err = in.Accept(l.ctx, t.TempDir(), nil)
		must(t, err)
		if p := device.Info().Path; p != "direct" {
			t.Fatalf("the device's session is %s, want it direct", p)
		}
		<-device.Done()
		if late := time.Since(resets); late < back || late > back+time.Second {
			t.Errorf("the device's session ended %v after its reset, want %v (it is back) and some round trips", late, back)
		}
		must(t, <-exited)
		_ = device.Reset()
		_ = dialer.Close()
		waitDetached(t)
	})
}

// awayUDP is a device's UDP socket that carries nothing while it is away.
type awayUDP struct {
	net.PacketConn
	away *atomic.Bool
}

func (u awayUDP) WriteTo(b []byte, to net.Addr) (int, error) {
	if u.away.Load() {
		return len(b), nil
	}
	return u.PacketConn.WriteTo(b, to)
}

func (u awayUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := u.PacketConn.ReadFrom(b)
		if err != nil || !u.away.Load() {
			return n, from, err
		}
	}
}

// waitDetached waits out what a session's end leaves behind before the
// bubble's clock stops with the test: pathswitch's Detach (30 s), and
// after a page's share the relay's WebSocket idle bound
// (pageShare.settle, slow under -race).
func waitDetached(t *testing.T) {
	if tenv(t).nf1Visitor != nil {
		(&pageShare{}).settle()
		return
	}
	sleepIn(31 * time.Second)
}
