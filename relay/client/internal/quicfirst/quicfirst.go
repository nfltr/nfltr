// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package quicfirst holds what every leg to a relay that races QUIC
// against TCP shares (the agent link, an nf1 dial's data connection): how
// long QUIC dials alone, and the memory of the networks where it failed,
// so that one leg's failed dial spares the others the wait.
package quicfirst

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// HeadStart is how long QUIC dials alone before TCP starts beside it;
// FailureTTL how long a network where QUIC failed skips it.
const (
	HeadStart  = 300 * time.Millisecond
	FailureTTL = 30 * time.Minute
)

// Grace is how long TCP's connection, up first, waits for a QUIC dial still
// under way: twice as long as its own dial took. One lost datagram of
// QUIC's handshake is sent again only after about three round trips (RFC
// 9002, section 6.2), just after a TCP dial of two round trips that
// started at the head start is up, and a leg that TCP won stays on it, at
// a fraction of QUIC's rate on a path that loses packets.
func Grace(tcpDial time.Duration) time.Duration { return 2 * tcpDial }

// Failures holds, per network (NetworkKey), when QUIC last failed there:
// the process's.
var Failures sync.Map

// NetworkKey names the network this host reaches host from: the local
// address its route there takes (a UDP "connection" sends nothing); ""
// when there is none.
func NetworkKey(host string, port int) string {
	c, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer c.Close() //nolint:errcheck
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

// Failed notes in failures that QUIC failed now on the network key names:
// a dial or a connection begun at began. One begun before the last Changed
// says nothing of the network since.
func Failed(failures *sync.Map, key string, began time.Time) {
	if at, ok := failures.Load(changedKey{}); ok && began.Before(at.(time.Time)) {
		return
	}
	failures.Store(key, time.Now())
}

// answeredKey is the key, in a failures map, of a relay that answered over
// QUIC on a network.
type answeredKey struct{ network, relay string }

// Answered notes in failures that relay answered a session over QUIC on the
// network key names.
func Answered(failures *sync.Map, key, relay string) {
	failures.Store(answeredKey{key, relay}, struct{}{})
}

// HasAnswered reports whether it did, since the last Changed.
func HasAnswered(failures *sync.Map, key, relay string) bool {
	_, ok := failures.Load(answeredKey{key, relay})
	return ok
}

// changedKey is the key, in a failures map, of its last Changed.
type changedKey struct{}

// Changed forgets the failures in failures: the device's network changed, or
// was away (a phone suspended the app), and the connections that died with
// it would keep the device on TCP for FailureTTL, on a network where QUIC
// passes. Where it does not, the next dial finds out within HeadStart.
func Changed(failures *sync.Map) {
	failures.Store(changedKey{}, time.Now())
	failures.Range(func(k, _ any) bool {
		switch k.(type) {
		case string, answeredKey:
			failures.Delete(k)
		}
		return true
	})
}

// FailedRecently reports whether QUIC failed on the network key names
// within FailureTTL.
func FailedRecently(failures *sync.Map, key string) bool {
	t, ok := failures.Load(key)
	return ok && time.Since(t.(time.Time)) < FailureTTL
}

// Passed notes in failures that QUIC passed now on the network key names: a
// failure noted there is over.
func Passed(failures *sync.Map, key string) { failures.Delete(key) }

// Again paces QUIC's dials beside a share's leg that settled on TCP: they
// find out when the network lets QUIC through, and one that never does sees
// AgainMost of them at most, however long the share (relay spec/RelayLeg.tla
// BDial, TriesBounded). A dial is short (AgainBound): QUIC doubles its wait
// at each resend, so one long dial is silent for most of its time.
type Again struct{ failed atomic.Int32 }

// AgainWait is the wait before each of the first AgainOften dials,
// AgainRarely before each later one: a network that lets QUIC through within
// two minutes is found within 10 s, a later one within about a minute.
const (
	AgainWait   = 5 * time.Second
	AgainBound  = 5 * time.Second
	AgainRarely = time.Minute
	AgainOften  = 12
	AgainMost   = 40
)

// Wait is how long until the next dial; ok is false once AgainMost failed.
func (a *Again) Wait() (d time.Duration, ok bool) {
	switch n := a.failed.Load(); {
	case n >= AgainMost:
		return 0, false
	case n >= AgainOften:
		return AgainRarely, true
	}
	return AgainWait, true
}

// Failed counts a dial that did not come up.
func (a *Again) Failed() { a.failed.Add(1) }

// outrunKey is the key, in a failures map, of a network's count of QUIC
// dials that TCP outran and that have not ended yet.
type outrunKey string

// Outrun notes in failures, until the func it returns is called (the
// dial ended), that TCP outran a QUIC dial on the network key names and
// that dial is still unanswered. Key "": nothing is noted.
func Outrun(failures *sync.Map, key string) (ended func()) {
	if key == "" {
		return func() {}
	}
	v, _ := failures.LoadOrStore(outrunKey(key), new(atomic.Int32))
	n := v.(*atomic.Int32)
	n.Add(1)
	return func() { n.Add(-1) }
}

// Unanswered reports whether a QUIC dial on the network key names that
// TCP outran is still unanswered (Outrun): a further dial there has
// nothing to wait for, and starts TCP beside QUIC at once.
func Unanswered(failures *sync.Map, key string) bool {
	v, ok := failures.Load(outrunKey(key))
	return ok && v.(*atomic.Int32).Load() > 0
}
