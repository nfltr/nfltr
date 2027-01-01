// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"sync"

	"github.com/nfltr/quic-go"
)

// The relay's box budget (spec/
// QUICBudget.tla): what its carriers may hold of its memory, GOMEMLIMIT
// less the relay's idle RSS and 15 % of the limit kept free (the GC's
// headroom and what the runtime does not count). Admission charges it by
// carrier: a share 1.5 MiB (shareReserve, its TCP carrier's stalled
// worst case: about 430 KiB of the relay's RSS in check-scaling's stalled
// TCP transfer, and the hop resume's keep of what it wrote to a receiver
// that stopped reading, up to tcpKeepFree uncharged; the admission cap
// Sessions is the box over it), a QUIC carrier leg (one connection, its
// stripes together) 3.25 MiB (legCost: check-scaling's stalled QUIC
// transfer held 2.83-3.11 MiB of the relay's RSS with GSO on and the hop's
// resume (Rendezvous.Drain) keeping what it wrote to a receiver that
// stopped reading, rounded up to 256 KiB). The QUIC legs get only
// what the full admission cap leaves (Limits.QUICPool), so a QUIC leg
// never takes room a share would be admitted to. A leg the pool cannot
// hold is refused before its handshake (CONNECTION_REFUSED): the party's
// race, or a migration's spare, stays on TCP; never an error, never a
// refused share. Its receive window grows past its first (relayWindow)
// toward relayMaxWindow only while its reader keeps up, each growth asked
// of the pool first (quic-go's AllowConnectionWindowIncrease, quiclink's
// ConnWindow); a closed connection gives its charge back. A share whose
// receiver stopped reading never gets more: the relay stops reading its
// sender (RelayEnd.Room), so quic-go sends that connection no more credit.
const (
	shareReserve = 3 << 19
	legCost      = 13 << 18
	// stalledCost is what WithinBox counts a stalled connection at: what a
	// QUIC one's window grew past it was asked of the pool.
	stalledCost = 8 << 20
)

// The box: the limit's percent kept free, and the share relay's
// GOMEMLIMIT as a percent of RAM (its install's), the limit on a host
// that sets none.
const (
	boxHeadroomPercent = 15
	shareHostLimitPct  = 35
)

// BoxBudget is this relay's box budget in bytes (0: no limit known):
// GOMEMLIMIT (else 35 % of /proc/meminfo's MemTotal) less 15 % of it and
// the RSS the relay holds now (call it before the carriers serve: idle).
func BoxBudget() int64 {
	return boxBudget(debug.SetMemoryLimit(-1), memTotalOf("/proc/meminfo"), selfRSS("/proc/self/statm"))
}

// boxBudget is the box of a Go memory limit lim (math.MaxInt64: none),
// a host's MemTotal (bytes, 0: unknown) and the idle RSS.
func boxBudget(lim, memTotal, idle int64) int64 {
	if lim <= 0 || lim == math.MaxInt64 {
		lim = memTotal / 100 * shareHostLimitPct
	}
	if lim <= 0 {
		return 0
	}
	return max(lim-lim/100*boxHeadroomPercent-idle, 0)
}

// memTotalOf is meminfo's MemTotal in bytes (0: none).
func memTotalOf(meminfo string) int64 {
	b, err := os.ReadFile(meminfo) // #nosec G304 -- /proc/meminfo, or a test's
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) >= 2 && string(f[0]) == "MemTotal:" {
			kb, err := strconv.ParseInt(string(f[1]), 10, 64)
			if err != nil || kb <= 0 {
				return 0
			}
			return kb * 1024
		}
	}
	return 0
}

// selfRSS is statm's resident pages in bytes (0: none, not Linux).
func selfRSS(statm string) int64 {
	b, err := os.ReadFile(statm) // #nosec G304 -- /proc/self/statm, or a test's
	if err != nil {
		return 0
	}
	f := bytes.Fields(b)
	if len(f) < 2 {
		return 0
	}
	n, err := strconv.ParseInt(string(f[1]), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n * int64(os.Getpagesize())
}

// WithinBox is l with its two caps held inside the box budget box (0: l
// as it is): Sessions at most box over 1.5 MiB, Stalled at most half
// the box at 8 MiB a stalled one (at least 1). Each stays the
// smaller of the two.
func (l Limits) WithinBox(box int64) Limits {
	if box <= 0 {
		return l
	}
	if n := int(box / shareReserve); l.Sessions <= 0 || n < l.Sessions {
		l.Sessions = n
	}
	if n := max(int(box/2/stalledCost), 1); l.Stalled <= 0 || n < l.Stalled {
		l.Stalled = n
	}
	return l
}

// QUICPool is what the box leaves the QUIC legs once l's admission cap
// holds its shares at 1.5 MiB each (QUICConfig.Budget; 0: none, and
// every QUIC leg is refused: the shares run on TCP).
func (l Limits) QUICPool(box int64) int64 {
	if box <= 0 {
		return 0
	}
	return max(box-int64(max(l.Sessions, 0))*shareReserve, 0)
}

// quicBudget is the count: the legs' charges and their windows' growth.
type quicBudget struct {
	mu      sync.Mutex
	max     int64
	granted int64
	peak    int64
	grants  map[*grant]bool
}

// grant is one connection's window, in its context (grantKey).
type grant struct{ w int64 }

type grantKey struct{}

func newQUICBudget(max int64) *quicBudget {
	return &quicBudget{max: max, grants: map[*grant]bool{}}
}

// connContext is the Transport's ConnContext: a new connection (a leg) is
// charged legCost, its first window in it, before its handshake, or
// refused there
// (CONNECTION_REFUSED: the party's dial fails and its race takes the
// HTTPS stream); the window comes back when the connection ends, its
// handshake's failure included (spec Accept, Close).
func (b *quicBudget) connContext(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.granted+legCost > b.max {
		return nil, errOverBudget
	}
	g := &grant{w: legCost}
	b.grants[g] = true
	b.add(legCost)
	context.AfterFunc(ctx, func() { b.release(g) })
	return context.WithValue(ctx, grantKey{}, g), nil
}

// grow is quiclink's ConnWindow: c's window grows by delta only within
// the budget (spec Grow). A connection with no grant gets nothing.
func (b *quicBudget) grow(c *quic.Conn, delta uint64) bool {
	g, _ := c.Context().Value(grantKey{}).(*grant)
	b.mu.Lock()
	defer b.mu.Unlock()
	d := int64(min(delta, uint64(b.max))) // #nosec G115 -- at most max
	if g == nil || !b.grants[g] || b.granted+d > b.max {
		return false
	}
	g.w += d
	b.add(d)
	return true
}

// release gives g back once its connection ended (spec Close).
func (b *quicBudget) release(g *grant) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.grants[g] {
		b.granted -= g.w
		delete(b.grants, g)
	}
}

func (b *quicBudget) add(d int64) {
	b.granted += d
	b.peak = max(b.peak, b.granted)
}

// counts is the granted total and its peak.
func (b *quicBudget) counts() (granted, peak int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.granted, b.peak
}

// keepFree is what a QUIC leg's keep (the hop resume's frames written and
// not yet acked, resume.go) holds within legCost: the receiver's first
// window (the client's quicWindow), what a receiver that never read lets
// the relay write. Past it the keep is charged to the leg's grant, twice
// its bytes (the keep and quic-go's copy of what is in flight), asked of
// the pool before the frame is written (spec Keep): refused, the relay
// writes no more on that leg until the party's ACK frees some
// (backpressure, never a drop), so a flowing or late-stalled leg's keep
// grows with its window only while the pool holds it.
const keepFree = 1 << 20

// tcpKeepFree is what a TCP carrier's keep holds uncharged: the reader's
// ACK interval (hopAckEvery frames, one more in flight), so a carrier
// whose pool is spent still flows on the party's ACKs; below it the relay
// would wait for the party's ping, seconds, and evict the flowing share
// as stalled (gate 7 at 256 KiB; TestKeepFloorCoversAckInterval). It is
// inside the share's charge (shareReserve; TestShareReserveCoversTCPKeep).
// Past it the keep is charged to the pool once (the kernel's copy is in tcp_mem,
// not the heap), asked before the frame is written (spec TKeep): what a
// stalled receiver's socket takes beyond the interval.
const tcpKeepFree = (hopAckEvery + 1) * sendFrame

func (t *tune) keepFreeBytes() int64 {
	if t != nil && t.keepFree > 0 {
		return t.keepFree
	}
	return keepFree
}

func (t *tune) tcpKeepFreeBytes() int64 {
	if t != nil && t.tcpKeepFree > 0 {
		return t.tcpKeepFree
	}
	return tcpKeepFree
}

// keepCharge is one carrier's keep charged to the pool: a QUIC carrier's
// to its connection's grant past keepFree, a TCP carrier's (resumed:
// every party since the relay drains carriers) to a grant of its own
// past tcpKeepFree, twice the bytes on QUIC, once on TCP (the kernel
// holds its copy, in tcp_mem). b nil: this relay has no pool to ask (no
// QUIC carriers, or no box known), so the keep stays at free, as when a
// pool is spent.
type keepCharge struct {
	b    *quicBudget
	g    *grant
	free int64 // the keep's bytes inside the leg's charge
	per  int64 // bytes charged a byte kept
	own  bool  // g is the carrier's own (TCP): done deletes it
	held int64 // charged now
}

// fit charges the keep's n bytes: true when they fit what is held or the
// pool grants the rest (spec Keep); a smaller keep gives the surplus back
// (spec KeepAck).
func (k *keepCharge) fit(n int) bool {
	if k == nil {
		return true
	}
	if k.b == nil {
		return int64(n) <= k.free
	}
	want := k.per * max(int64(n)-k.free, 0)
	k.b.mu.Lock()
	defer k.b.mu.Unlock()
	if !k.b.grants[k.g] { // the connection ended: its grant was given back
		k.held = 0
		return want == 0
	}
	switch d := want - k.held; {
	case d > 0 && k.b.granted+d > k.b.max:
		return false
	case d != 0:
		k.g.w += d
		k.b.add(d)
		k.held = want
	}
	return true
}

// done gives back what the carrier's keep held (its end; the frames it
// kept are the next carrier's to resend and charge).
func (k *keepCharge) done() {
	if k == nil {
		return
	}
	k.fit(0) // nothing to give back without a pool
	if k.own {
		k.b.release(k.g)
	}
}

// chargeKey carries a QUIC carrier session's budget and grant to its
// request (QUICCarriers.Serve's ConnContext).
type chargeKey struct{}

type chargeOf struct {
	b *quicBudget
	g *grant
}

// keepChargeOf is a new keepCharge for the carrier request's context: a
// QUIC carrier's to its connection's grant; else a TCP carrier's own
// grant from q's pool (none: held at its free floor).
func keepChargeOf(ctx context.Context, q *QUICCarriers, tn *tune) *keepCharge {
	if c, ok := ctx.Value(chargeKey{}).(chargeOf); ok && c.b != nil && c.g != nil {
		return &keepCharge{b: c.b, g: c.g, free: tn.keepFreeBytes(), per: 2}
	}
	if q == nil || q.budget == nil {
		return &keepCharge{free: tn.tcpKeepFreeBytes()}
	}
	g := &grant{}
	q.budget.mu.Lock()
	q.budget.grants[g] = true
	q.budget.mu.Unlock()
	return &keepCharge{b: q.budget, g: g, free: tn.tcpKeepFreeBytes(), per: 1, own: true}
}

// errOverBudget refuses a connection the budget cannot hold.
var errOverBudget = errors.New("anonshare: the relay's QUIC pool is spent (the carrier stays on TCP)")

// room: the pool holds one more leg now (a migration's check before it
// asks a leg to move to QUIC; connContext stays the one that decides).
func (b *quicBudget) room() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.granted+legCost <= b.max
}
