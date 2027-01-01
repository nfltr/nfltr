// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// DoorLink keeps the word of a door as its listener's connection to the relay
// comes and goes.
type DoorLink struct {
	Say func(DoorWord) error

	mu   sync.Mutex
	W    DoorWord
	live int // its connections: a move to another replica holds two for a moment
	over bool
}

// ErrLinkLost is a connection that ended, until an attempt says more.
const ErrLinkLost = "the connection to the relay ended"

// Event is the listener's (nfnet.Config.Events).
func (l *DoorLink) Event(ev nfnet.Event) {
	if ev.Kind != "agent" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lost := ""
	switch ev.Reason {
	case "connected":
		l.live++
	case "reconnecting":
		l.live--
		lost = ErrLinkLost
	case "redial":
		lost = ev.Err.Error()
	}
	if l.live > 0 {
		lost = ""
	}
	if lost != l.W.Lost && !l.over {
		l.W.Lost = lost
		_ = l.Say(l.W) // the next change says it again
	}
}

// Serves is the relay's yes.
func (l *DoorLink) Serves() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.W.Serves = true
	return l.Say(l.W)
}

// End: what the listener says from now on is of no door.
func (l *DoorLink) End() { l.mu.Lock(); l.over = true; l.mu.Unlock() }

type eventsKey struct{}

// withEvents is ctx for a listen that tells events of its connection.
func withEvents(ctx context.Context, events func(nfnet.Event)) context.Context {
	return context.WithValue(ctx, eventsKey{}, events)
}

func EventsOf(ctx context.Context) func(nfnet.Event) {
	f, _ := ctx.Value(eventsKey{}).(func(nfnet.Event))
	return f
}

// phoneDoors are the doors of paired phones.
var phoneDoors = []string{ParkedDoor, DevicesDoor}

// Unsaid takes back what a server said of the phones' doors: it serves none yet,
// or no more.
func (s Grants) Unsaid() {
	for _, name := range phoneDoors {
		_ = os.Remove(s.Path(name, ".served"))
	}
}

// The day's free limit of this machine's network at its relay: until when it is
// used up at most, in one file.

func (s Grants) spentPath() string { return s.Path(ParkedDoor, ".spent") }

// SpentNow notes a share or a pairing that the limit refused. n: the bytes it
// was for. The limit fills up steadily, a day's worth in a day, so there is
// room for as many again after that part of a day.
func (s Grants) SpentNow(n int64, now time.Time) {
	day := float64(anonshare.DefaultLimits.DayBytes)
	wait := min(max(time.Duration(float64(n)/day*float64(24*time.Hour)), time.Minute), 24*time.Hour)
	_ = s.Write(s.spentPath(), now.Add(wait).Unix())
}

// NotSpent: the relay took one again.
func (s Grants) NotSpent() { _ = os.Remove(s.spentPath()) }

func (s Grants) IsSpent(now time.Time) bool {
	var until int64
	return ReadJSON(s.spentPath(), &until) == nil && now.Unix() < until
}
