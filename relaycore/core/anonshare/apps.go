// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"net/netip"
	"time"
)

// The part of a relay that apps have without an account (spec/AppPool.tla).
// An app's box (send/peer) says so at its open: "app". All such boxes
// together hold at most a part of the relay's sessions
// (Limits.AppSessions) and relay at most so many bytes a day
// (Limits.AppDayBytes); every other share is counted, refused and carried as
// if they were not there. Each app's box is under every limit of a share
// without an account too: its cap, its network's day and opens an hour.
//
// The label is honest by courtesy only. A program that leaves it out opens a
// plain share, under a plain share's limits, and nothing here can tell: the
// pool keeps well-behaved apps from crowding out people who send files. It
// is no defence against an app that lies; the limits of a source are.

// appShareOf: without a setting, the apps' boxes hold at most this part of
// the relay's sessions, at least one.
const appShareOf = 4

// ErrAppsFull is an app's open refused, or its box ended, because the apps'
// part of the relay is used up: its sessions now, or its bytes until the next
// UTC day. It is an ErrBusy (errors.Is) on the wire and to a caller that
// knows no more. Its text is what a client knows it by.
var ErrAppsFull error = appsFull{}

type appsFull struct{}

func (appsFull) Error() string {
	return "the public relay is full for apps; run your own relay, or try again later"
}
func (appsFull) Is(target error) bool { return target == ErrBusy }

// appSessions is the sessions apps' boxes hold at once.
func (l Limits) appSessions() int {
	if l.AppSessions > 0 {
		return min(l.AppSessions, l.Sessions)
	}
	return max(l.Sessions/appShareOf, 1)
}

// noEnd is the life of a box that has no end of its own.
const noEnd = 100 * 365 * 24 * time.Hour

// appLife is how long an app's box lives from its claim
// (send/spec/PeerLife.tla Life), whether it moves or not: the relay ends it
// then, and its relayed legs with it, whatever the app's program does.
func (l Limits) appLife() time.Duration {
	if l.AppLife > 0 {
		return l.AppLife
	}
	return noEnd
}

// lifeOf is b's life as its open's and its claim's answer say it, in seconds:
// an app's, and 0 for one with no end of its own and for any other share.
func (r *Rendezvous) lifeOf(b *box) int64 {
	if !b.app {
		return 0
	}
	return int64(r.lim.AppLife / time.Second)
}

// appPool is what the apps' boxes hold and relayed (Rendezvous.mu). The day
// is in memory, as each source's is: a restart begins it again.
type appPool struct {
	open    int   // boxes, claimed or not, until each is freed
	day     int64 // the UTC day counted, in days since 1970
	used    int64 // bytes relayed that day; the total once one more did not fit
	relayed uint64
	refused AppRefusals
}

// AppRefusals counts what the apps' part refused since the relay started.
type AppRefusals struct {
	Sessions uint64 // opens: all its sessions were held
	Bytes    uint64 // opens and boxes ended: the day's bytes were used up
}

// AppUse is what apps' boxes use of the relay now.
type AppUse struct {
	Sessions int    // boxes held
	Relayed  uint64 // bytes relayed since the relay started
	Refused  AppRefusals
}

// Apps is what apps' boxes use of the relay now.
func (r *Rendezvous) Apps() AppUse {
	r.mu.Lock()
	defer r.mu.Unlock()
	return AppUse{Sessions: r.apps.open, Relayed: r.apps.relayed, Refused: r.apps.refused}
}

// roll starts a count of 0 on a later day (AppPool.tla Roll); a clock stepped
// back keeps the day it counted.
func (p *appPool) roll(now time.Time) {
	if d := now.Unix() / (24 * 60 * 60); d > p.day {
		p.day, p.used = d, 0
	}
}

// admit refuses one more app's box (AppPool.tla OpenApp), counting it.
func (p *appPool) admit(l Limits, now time.Time) error {
	p.roll(now)
	switch {
	case p.open >= l.appSessions():
		p.refused.Sessions++
	case l.AppDayBytes > 0 && p.used >= l.AppDayBytes:
		p.refused.Bytes++
	default:
		return nil
	}
	return ErrAppsFull
}

// take counts n bytes an app's box is about to relay, or reports that they do
// not fit in the day's total (0: none): the day is closed then, so that no
// box is let in to be cut at its first bytes (AppPool.tla Carry, Cut).
func (p *appPool) take(total int64, now time.Time, n int64) bool {
	p.roll(now)
	if total > 0 && p.used+n > total {
		p.used = total
		p.refused.Bytes++
		return false
	}
	p.used += n
	p.relayed += uint64(n) // #nosec G115 -- a frame's or a write's length
	return true
}

// OpenApp is OpenWire for an app's share, without a pass: refused with
// ErrAppsFull past the apps' part before anything is opened or spent.
func (r *Rendezvous) OpenApp(ip netip.Addr, want int64, at At, w Wire) (Opened, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.admit(KindShare, w)
	if err == nil {
		err = r.apps.admit(r.lim, now)
	}
	if err != nil {
		return Opened{}, err
	}
	o, err := r.openFree(KindShare, ip, want, now, at, w)
	if err == nil {
		b := r.bySID[o.SID]
		b.app = true
		o.Life = r.lifeOf(b)
		r.apps.open++
	}
	return o, err
}
