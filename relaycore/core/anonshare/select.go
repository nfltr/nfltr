// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"syscall"
	"time"
)

// Carrier selection (spec/AnonCarrier.tla Select): a Client.Select carrier starts on the
// HTTPS stream alone and migrates once to QUIC when the side sending on
// it measures the path bad from its own TCP_INFO: the party on its leg
// (selectLoop), the relay on the leg it sends on (watchCarrier, which
// tells the party with NoticeMigrate). Real VMs, 2026-12-16: clean, the
// TCP relay 104-114 MB/s against QUIC's 60-82 at 15 against 22 relay CPU
// s/GB; 75 ms a side at 0.5 % loss, QUIC 29.5 MB/s against TCP's 8-12.

// SelectHeader on a carrier request ("1") says the party measures the
// path and migrates (Client.Select): the relay may send it NoticeMigrate,
// which a party without it would read as the share closed.
const SelectHeader = "Carrier-Select"

// selectRTT and selectLoss (retransmitted segments a thousand sent) are
// the bounds past which a path is bad; selectMinSegs the segments sent
// since the warm-up before the loss is judged: at 0.1 % that is 10
// retransmits, not one stray loss on a clean path (14 MB, 0.14 s at
// 100 MB/s; 1.8 s at 8 MB/s, where a far path's srtt moves it first).
const (
	selectRTT     = 50 * time.Millisecond
	selectLoss    = 1 // 0.1 %
	selectMinSegs = 10000
)

// selectWarmup is how long a carrier runs before it is judged (its slow
// start's losses are no path's); selectEvery how often after (a test's own).
const (
	selectWarmup = 2 * time.Second
	selectEvery  = 500 * time.Millisecond
)

// tune is a test's own timings and hooks for one Client or Rendezvous
// (nil, or a zero field: the package's), so tests in parallel each have
// theirs: ping replaces PingEvery, headStart QUICHeadStart (negative:
// none), retryFirst a reopen's first wait, quicRetry quicRetryFirst,
// selectWarm and selectEvery selectWarmup and selectEvery, stat tcpStat;
// fault wraps the frames of every carrier of the end tok
// (faults_test.go); keepFree and tcpKeepFree replace keepFree and
// tcpKeepFree; udp, set, is each QUIC dial's socket (an in-memory one).
type tune struct {
	ping, headStart, retryFirst, quicRetry time.Duration
	selectWarm, selectEvery                time.Duration
	stat                                   func(syscall.Conn) (pathStat, bool)
	fault                                  func(tok string, rwc io.ReadWriteCloser, quic bool) io.ReadWriteCloser
	keepFree, tcpKeepFree                  int64
	udp                                    func() net.PacketConn
}

func (t *tune) pingInterval() time.Duration {
	if t != nil && t.ping > 0 {
		return t.ping
	}
	return PingEvery
}

// carrierSilence is 3 pings.
func (t *tune) carrierSilence() time.Duration { return 3 * t.pingInterval() }

func (t *tune) selectWait() (warm, every time.Duration) {
	if t != nil && t.selectWarm > 0 {
		return t.selectWarm, t.selectEvery
	}
	return selectWarmup, selectEvery
}

// statOf reads a connection's pathStat: tcpStat, or a test's stat.
func (t *tune) statOf(sc syscall.Conn) (pathStat, bool) {
	if t != nil && t.stat != nil {
		return t.stat(sc)
	}
	return tcpStat(sc)
}

// pathStat is a TCP connection's smoothed RTT and its segments sent and
// retransmitted (TCP_INFO; TCP_CONNECTION_INFO on Darwin).
type pathStat struct {
	srtt          time.Duration
	segs, retrans uint64
}

// pathBad is why the path is bad at now, counted from base (the end of
// the warm-up); "": not bad.
func pathBad(base, now pathStat) string {
	if now.srtt >= selectRTT {
		return fmt.Sprintf("srtt %v >= %v", now.srtt.Round(time.Millisecond), selectRTT)
	}
	segs, re := now.segs-base.segs, now.retrans-base.retrans
	if now.segs >= base.segs && now.retrans >= base.retrans && segs >= selectMinSegs && re*1000 >= segs*selectLoss {
		return fmt.Sprintf("%d of %d segments retransmitted (>= %d in 1000)", re, segs, selectLoss)
	}
	return ""
}

// watchPath judges sc's path from selectWarmup on, every selectEvery,
// until ctx ends (""), notice comes (the relay's word; nil: none), or it
// is bad: why.
func watchPath(ctx context.Context, notice <-chan struct{}, sc syscall.Conn, tn *tune) string {
	const relay = "the relay measured the path bad (NoticeMigrate)"
	warm, every := tn.selectWait()
	t := time.NewTimer(warm)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ""
	case <-notice:
		return relay
	case <-t.C:
	}
	base, ok := tn.statOf(sc)
	if !ok {
		return ""
	}
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		if now, ok := tn.statOf(sc); ok {
			if why := pathBad(base, now); why != "" {
				return why
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-notice:
			return relay
		case <-tk.C:
		}
	}
}

// carrierSel is the relay's side of a Select carrier: due once watchPath
// found the path bad; serveDown writes NoticeMigrate then (woken on wake).
type carrierSel struct {
	due  chan struct{}
	wake chan struct{}
}

// watchCarrier measures the relay's carrier conn (spec/AnonCarrier.tla
// Measure) until ctx ends; wake is serveDown's (the hop's, or its own).
// nil: no socket or no TCP_INFO here, nothing measured.
func watchCarrier(ctx context.Context, conn net.Conn, wake chan struct{}, tn *tune) *carrierSel {
	sc := socketOf(conn)
	if _, ok := tn.statOf(sc); !ok {
		return nil
	}
	if wake == nil {
		wake = make(chan struct{}, 1)
	}
	s := &carrierSel{due: make(chan struct{}), wake: wake}
	go func() {
		if watchPath(ctx, nil, sc, tn) == "" {
			return
		}
		close(s.due)
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}()
	return s
}

// socketOf finds the socket under conn's wrappers: TLS (NetConn), and a
// wrapper that embeds its net.Conn (the relay's tlsbatch, connlimit and
// shutdown-tracking conns); nil when there is none.
func socketOf(conn net.Conn) syscall.Conn {
	for range 8 {
		if sc, ok := conn.(syscall.Conn); ok {
			return sc
		}
		if nc, ok := conn.(interface{ NetConn() net.Conn }); ok {
			conn = nc.NetConn()
			continue
		}
		v := reflect.ValueOf(conn)
		if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
			return nil
		}
		f := v.Elem().FieldByName("Conn")
		if !f.IsValid() || !f.CanInterface() {
			return nil
		}
		inner, ok := f.Interface().(net.Conn)
		if !ok || inner == nil {
			return nil
		}
		conn = inner
	}
	return nil
}
