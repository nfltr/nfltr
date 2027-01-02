// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dataplane

import (
	"crypto/rand"
	"encoding/hex"
	"math"
	"strconv"
	"time"
)

// InstanceHeader, in a ConnectTCP stream's request metadata, is the
// Instance of the agent process that opened it (Header): the relay routes
// an open that names the instance (pb.TCPData.Instance) to it.
const InstanceHeader = "x-nfltr-tcp-instance"

// DrainHeader, "1" in a ConnectTCP stream's request metadata beside
// InstanceHeader, says that the process only finishes the sessions it
// holds: another process has the agent's name, or this one is stopping.
// The relay registers the stream for its instance alone: no new session
// goes to it, and the agent's record and presence stay as they are.
const DrainHeader = "x-nfltr-tcp-drain"

// DrainForHeader, in a ConnectTCP stream's request metadata, is how long
// in milliseconds the agent lets its open sessions run once it stops (its
// drain). A relay that reads it answers under the same name with how long
// it keeps this connection's open sessions once another process took the
// agent over at another of its replicas: ReplacedWait and the drain, up to a bound of its own. One
// that does not answer keeps them for ReplacedWait (relay-core
// spec/ReplacedDrain.tla).
const DrainForHeader = "x-nfltr-tcp-drain-for"

// ReplacedWait is how long a relay keeps the open sessions of an agent's
// connection that another process, at another of its replicas, replaced,
// when the agent states no drain.
const ReplacedWait = 30 * time.Second

// DrainForPairs is d under DrainForHeader, as metadata key/value pairs;
// none for no drain.
func DrainForPairs(d time.Duration) []string {
	if d <= 0 {
		return nil
	}
	return []string{DrainForHeader, strconv.FormatInt(max(d.Milliseconds(), 1), 10)}
}

// DrainFor reads DrainForHeader's values: 0 for none, or for one that is
// no positive number of milliseconds.
func DrainFor(vals []string) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	ms, err := strconv.ParseInt(vals[0], 10, 64)
	if err != nil || ms <= 0 {
		return 0
	}
	return time.Duration(min(ms, math.MaxInt64/int64(time.Millisecond))) * time.Millisecond
}

// InstanceSize is an Instance's length.
const InstanceSize = 16

// Instance names one agent process for as long as it runs: random bytes it
// makes at its start, tells its relays (InstanceHeader) and tells the
// client of each session that may re-attach, inside the session's own
// encryption. A client's re-attach names it, so that the relay finds the
// process that holds the session. It is a route, never an authority: the
// session's token inside the re-attach's TLS is what the process takes. It
// is written to no disk and no log. The zero Instance names none.
type Instance [InstanceSize]byte

// NewInstance is a fresh random Instance.
func NewInstance() Instance {
	var i Instance
	_, _ = rand.Read(i[:]) // crypto/rand.Read never fails
	return i
}

// InstanceOf is the Instance of an open's bytes (pb.TCPData.Instance): ok
// is false unless there are none (the zero Instance) or InstanceSize that
// are not all zero.
func InstanceOf(b []byte) (i Instance, ok bool) {
	if len(b) == 0 {
		return i, true
	}
	copy(i[:], b)
	return i, len(b) == InstanceSize && !i.IsZero()
}

// ParseInstance is the Instance of InstanceHeader's values, the zero one
// when they are not one well-formed value.
func ParseInstance(values []string) Instance {
	if len(values) != 1 {
		return Instance{}
	}
	b, err := hex.DecodeString(values[0])
	if err != nil {
		return Instance{}
	}
	if i, ok := InstanceOf(b); ok {
		return i
	}
	return Instance{}
}

// IsZero reports whether i names no process.
func (i Instance) IsZero() bool { return i == Instance{} }

// Header is i as InstanceHeader's value.
func (i Instance) Header() string { return hex.EncodeToString(i[:]) }

// Bytes is i as an open carries it (pb.TCPData.Instance): nil for none.
func (i Instance) Bytes() []byte {
	if i.IsZero() {
		return nil
	}
	return i[:]
}

// String hides i: a log line or an error that prints one says only whether
// there is one.
func (i Instance) String() string {
	if i.IsZero() {
		return "no instance"
	}
	return "an instance"
}
