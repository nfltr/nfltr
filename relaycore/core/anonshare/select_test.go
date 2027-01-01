// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// selectRelay is a QUIC relay (newQUICRelayWrap, UDP behind gate) whose
// Client selects (Client.Select), judged quickly: stat says each socket's
// path (relay: the relay's own side). Moved's words are kept per call.
func selectRelay(t *testing.T, gate *gateUDP, stat func(relay bool) pathStat) (*quicRelay, *movedLog) {
	t.Helper()
	qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
		gate.PacketConn = pc
		return gate
	})
	qr.tn.selectWarm, qr.tn.selectEvery = 100*time.Millisecond, 50*time.Millisecond
	qr.tn.stat = func(sc syscall.Conn) (pathStat, bool) {
		ms, ok := sc.(*memSock)
		if !ok {
			return pathStat{}, false
		}
		return stat(ms.relay), true
	}
	ml := &movedLog{}
	qr.cl.Select = true
	qr.cl.Moved = ml.add
	return qr, ml
}

// noQUIC: m's NoQUIC is closed.
func noQUIC(m *HTTPMailbox) bool {
	select {
	case <-m.NoQUIC():
		return true
	default:
		return false
	}
}

type movedLog struct {
	mu  sync.Mutex
	why []string
}

func (l *movedLog) add(why string) { l.mu.Lock(); l.why = append(l.why, why); l.mu.Unlock() }

func (l *movedLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.why...)
}

var (
	cleanPath = pathStat{srtt: time.Millisecond}
	badPath   = pathStat{srtt: 120 * time.Millisecond}
)

// onBoth waits until both mailboxes' carriers are over QUIC (want) or
// TCP, within d.
func onBoth(t *testing.T, ctx context.Context, smb, rmb *HTTPMailbox, quic bool, d time.Duration) bool {
	t.Helper()
	deadline := stalltest.NewDeadline(d)
	for {
		sc, _ := smb.carrier(ctx)
		rc, _ := rmb.carrier(ctx)
		if sc != nil && rc != nil && sc.quic == quic && rc.quic == quic {
			return true
		}
		if deadline.Passed() {
			return false
		}
		sleepIn(20 * time.Millisecond)
	}
}

// TestSelectCleanStaysOnTCP: a clean path (srtt 1 ms, nothing
// retransmitted) keeps both Select carriers on the HTTPS stream; no QUIC
// carrier is ever asked for (spec/AnonCarrier.tla WitnessSelectClean).
func TestSelectCleanStaysOnTCP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := &gateUDP{}
		gate.open.Store(true)
		qr, ml := selectRelay(t, gate, func(bool) pathStat { return cleanPath })
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 64, nil)
		time.Sleep(500 * time.Millisecond) // past the warm-up, several judgements
		transfer(t, ctx, s, r, 64, nil)
		if !onBoth(t, ctx, smb, rmb, false, 0) || qr.quic.Load() != 0 {
			t.Fatalf("a clean path left TCP: %d QUIC carrier requests, moved %q", qr.quic.Load(), ml.all())
		}
		if noQUIC(smb) || noQUIC(rmb) {
			t.Fatal("a clean path closed NoQUIC")
		}
		select {
		case <-smb.QUIC():
			t.Fatal("QUIC() closed on a share that never ran over QUIC")
		default:
		}
		if err := s.Close(ctx, ReasonDone); err != nil {
			t.Fatal(err)
		}
	})
}

// TestMigrateNoticeAsksRoom: the relay sees the path bad but its QUIC
// pool holds no more legs (Rendezvous.QUICRoom false): the receiver is not
// told, its carrier stays on TCP and the share completes
// (spec/QUICBudget.tla NoticeWithRoom; mutant migrate-without-room).
func TestMigrateNoticeAsksRoom(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := &gateUDP{}
		gate.open.Store(true)
		var n atomic.Uint64
		qr, ml := selectRelay(t, gate, func(relay bool) pathStat {
			if relay {
				v := n.Add(1000)
				return pathStat{srtt: time.Millisecond, segs: v, retrans: v}
			}
			return cleanPath
		})
		var asked atomic.Int64
		full := &QUICCarriers{budget: newQUICBudget(0)} // no room for a leg
		qr.rv.QUIC = func() *QUICCarriers { asked.Add(1); return full }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 64, nil)
		select { // TestSelectRelayTellsParty moves within 10 s
		case <-rmb.QUIC():
			t.Fatalf("the receiver moved to QUIC without room (%q)", ml.all())
		case <-time.After(10 * time.Second):
		}
		if asked.Load() == 0 {
			t.Fatal("the relay never asked QUIC's room: the path was not judged bad")
		}
		transfer(t, ctx, s, r, 64, nil)
		if why := ml.all(); len(why) != 0 {
			t.Fatalf("moved %q, want no move without room", why)
		}
	})
}

// TestSelectFailedQUICStaysOnTCP: the path is bad and UDP is blocked: the
// QUIC dials fail, the carriers stay on TCP and the share completes
// (spec/AnonCarrier.tla WitnessSelectFailStays; mutant fail-drops); each
// party's NoQUIC closes (the product's "UDP blocked, slow network").
func TestSelectFailedQUICStaysOnTCP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr, ml := selectRelay(t, &gateUDP{}, func(bool) pathStat { return badPath })
		qr.tn.quicRetry = 10 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 64, nil)
		time.Sleep(quicDialBound + time.Second) // a QUIC dial failed meanwhile
		transfer(t, ctx, s, r, 64, nil)
		if !onBoth(t, ctx, smb, rmb, false, 0) || len(ml.all()) != 0 {
			t.Fatalf("UDP blocked, yet moved %q", ml.all())
		}
		if !noQUIC(smb) || !noQUIC(rmb) {
			t.Fatalf("UDP blocked on a bad path: NoQUIC closed sender %v receiver %v, want both (mutant noquic-silent)", noQUIC(smb), noQUIC(rmb))
		}
		if n, _ := smb.Reconnects(); n != 0 {
			t.Fatalf("%d reconnects: a failed QUIC dial broke the TCP carrier", n)
		}
		if err := s.Close(ctx, ReasonDone); err != nil {
			t.Fatal(err)
		}
	})
}

// TestSelectOffWithoutDrain: a relay that does not drain carriers cannot
// take one over: Select is off there, the race as before.
func TestSelectOffWithoutDrain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := &gateUDP{}
		gate.open.Store(true)
		qr, _ := selectRelay(t, gate, func(bool) pathStat { return cleanPath })
		qr.rv.Drain = false
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		if smb.sel || rmb.sel {
			t.Fatal("Select on with a relay that does not drain")
		}
		transfer(t, ctx, s, r, 16, nil)
		if qr.quic.Load() == 0 {
			t.Fatal("no QUIC race without drain")
		}
	})
}

// TestPathBad: the bounds (srtt 50 ms; 0.1 % of at least 10000 segments
// sent since the warm-up).
func TestPathBad(t *testing.T) {
	t.Parallel()
	base := pathStat{segs: 5000, retrans: 40} // slow start's losses: not judged
	for _, c := range []struct {
		now pathStat
		bad bool
	}{
		{pathStat{srtt: 49 * time.Millisecond, segs: 5000, retrans: 40}, false},
		{pathStat{srtt: 50 * time.Millisecond, segs: 5000, retrans: 40}, true},
		{pathStat{segs: 14999, retrans: 140}, false}, // 9999 sent: too few to judge
		{pathStat{segs: 15000, retrans: 49}, false},
		{pathStat{segs: 15000, retrans: 50}, true}, // 10 in 10000
		{pathStat{segs: 105000, retrans: 139}, false},
		{pathStat{segs: 105000, retrans: 140}, true},
		{pathStat{segs: 10, retrans: 0}, false}, // a counter that went back (another socket): not bad
	} {
		if got := pathBad(base, c.now) != ""; got != c.bad {
			t.Errorf("pathBad(%+v) = %v, want %v", c.now, got, c.bad)
		}
	}
}
