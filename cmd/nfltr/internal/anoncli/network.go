// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// A share names what its network does (the
// words of a stall). Once the offer is accepted the transfer waits
// only for the network. When no session of it, on any path, relayed or
// direct, made progress for share.StallAfter (15 s: no byte came and none
// was acknowledged), the share says whose stall it is and goes on
// exactly as before: its sessions' bounds end them, and it opens others
// until its own limit (receiveOutage; the sender's is the box's). The
// share's relay tells the two apart: it writes to the share's box
// connection at least every 15 s (anonshare.PingEvery), so a side that
// heard it within share.RelayHeard (20 s) has a network that works, and
// the stall is the other device's, ReasonPeerStalled; a side that hears
// neither says ReasonNetworkStalled, 15 to 20 s after the last progress.
// What the other device sent before it stopped still comes in after it, for
// a minute on a slow line where UDP is blocked (32 MiB over 8 connections),
// so the receiver of a relayed transfer also asks (share.Pulse.Ask): every
// 5 s it opens one more session to the sender, which any release answers,
// and resets it. A sender that answers none for 17 s says ReasonPeerStalled
// while those bytes still come: 24 s after the stop at most, but where an
// answer takes longer than that. An answer is progress as a byte is: a
// receive that opens its last sessions again behind a full line gets no byte
// for 15 to 18 s from a sender that is there. A sender that such a session reaches counts
// it as progress: the receiver is there, though it still takes what the
// relay holds. A browser's receive has one session and asks nothing.
// Each replaces the other while the stall stands. The next progress says
// ReasonNetworkResumed. A share that ends on its connection while
// ReasonNetworkStalled stands ends as ErrNetworkDead: when its box
// connection broke and did not come back for anonshare.Abandon (60 s).
// That is 90 to 105 s after the device's packets began to vanish (the
// connection counts as broken once the relay's last word, up to 15 s old
// then, is 45 s old), and about a minute when the system closes the
// connections itself (airplane mode).
//
// Progress is what the other end took. A write that failed is none,
// whatever count it returns (share.Watch): a session reset by the link's
// liveness timeout, 15 s after the network died, fails the write that
// waited on it with the bytes its window had taken before, and a sender
// that counted them said ReasonNetworkResumed on a dead network
// (TestSenderNetworkDeadSaysSoOnce).
//
// Work on what a side holds says nothing on either side. The receiver's
// check of a resumed stage (before its first byte) and its verify and
// commit (after the last) move no byte however long they take: its own
// pulse stands still meanwhile, and it sends BUSY over the box every
// busyEvery, which the sender counts as progress. Each BUSY also restarts
// the end bounds of the transfer's sessions on both sides (share.EndBound,
// share.Pulse.Work): the work may take any time (a phone's verify of
// many GB) and the sender still gets the receiver's answer. A receiver
// whose words stop is a stall 15 s after the last (ReasonPeerStalled) and
// ends the sender's sessions share.EndBound after it, when the relay did
// not tell the sender earlier that the receiver is gone. From the last
// byte's arrival on, the receiver says nothing: what is left is its
// commit and the end's words.

// NetFunc gets what a share says of its network while its transfer runs:
// ReasonNetworkStalled or ReasonPeerStalled (each may replace the other),
// then ReasonNetworkResumed, any number of times; and ReasonPeerPaused, then
// ReasonPeerBack, which take a stall's place. It returns soon: a
// session's read or write waits for it.
type NetFunc func(reason string)

// What a share says of its network (NetFunc's reason; mobile/share has
// the same words).
const (
	// ReasonNetworkStalled: this device's network answers nothing:
	// nothing was acknowledged on any path for share.StallAfter and the
	// share's relay was not heard for share.RelayHeard; the share goes on
	// trying.
	ReasonNetworkStalled = "network_stalled"
	// ReasonPeerStalled: the other device answers nothing: nothing was
	// acknowledged on any path for share.StallAfter while this device
	// still hears the share's relay; the share goes on waiting.
	ReasonPeerStalled = "peer_stalled"
	// ReasonLocalStalled: a local share (Outgoing.Local) stands still:
	// nothing was acknowledged for share.StallAfter. No relay is there to
	// tell whose network it is; the share goes on trying.
	ReasonLocalStalled = "local_stalled"
	// ReasonNetworkResumed: something was acknowledged again (after
	// either stall).
	ReasonNetworkResumed = "network_resumed"
	// ReasonPeerPaused: the other device's phone suspended its app; the
	// share waits for it, for PauseLeft at most.
	ReasonPeerPaused = "peer_paused"
	// ReasonSenderPaused, at a receiver whose code was taken: the sender's
	// phone suspended its app before the two paired; they pair by themselves
	// once it is back (ReasonPeerBack).
	ReasonSenderPaused = "sender_paused"
	// ReasonPeerBack: the other device's app runs again.
	ReasonPeerBack = "peer_back"
	// ReasonNetworkDead: the share ended with ReasonNetworkStalled
	// standing (ErrNetworkDead).
	ReasonNetworkDead = "network_dead"
)

// TextPeerStalled is ReasonPeerStalled's words for the person, the apps'
// peer_stalled.
const TextPeerStalled = "The other device stopped responding."

// busyEvery is how often a receiver at work on what it holds says so
// (BUSY): under share.StallAfter by enough that a word or two may be
// late.
const busyEvery = 5 * time.Second

// TextNetworkStalled is ReasonNetworkStalled's words for the person, the
// apps' network_stalled.
const TextNetworkStalled = "No connection. Check Wi-Fi or switch to mobile data; the transfer resumes by itself."

// ErrNetworkDead is a share that ended on its connection (Err: an
// ErrConnLost, an ErrRelayLost, a session's share.ErrNoProgress) while
// this device's network was stalled (ReasonNetworkStalled): nothing was
// acknowledged on any path and the relay was not heard from the stall to
// the end (one that answered at last that it does not know the share is
// ErrRelayGone), 90 to 105 s after the packets began to vanish (about a minute
// when the system closed the connections itself). A share that ended while the other device
// was the silent one (ReasonPeerStalled) is not one. A receive keeps what
// it verified (ErrKept wraps it).
type ErrNetworkDead struct{ Err error }

func (e ErrNetworkDead) Error() string {
	return "no connection: nothing was acknowledged on any path until the share gave up (" + e.Err.Error() + ")"
}
func (e ErrNetworkDead) Unwrap() error { return e.Err }

// newPulse is a share's pulse that tells f (nil: nobody); mb is the
// share's box, whose relay's words say whether this device's network
// works (nil: no relay to hear, every stall is ReasonNetworkStalled); local:
// it is a local share's, whose every stall is ReasonLocalStalled.
func newPulse(f NetFunc, mb box, local bool) *share.Pulse {
	p := share.NewPulse(func(s share.Stall) {
		reason := ReasonNetworkResumed
		switch s {
		case share.NetworkStalled:
			reason = ReasonNetworkStalled
			if local {
				reason = ReasonLocalStalled
			}
		case share.PeerStalled:
			reason = ReasonPeerStalled
		}
		debugf("network: %s", reason)
		if f != nil {
			f(reason)
		}
	})
	if mb != nil {
		p.Relay(mb.Heard)
	}
	return p
}

// busy is a receiver's xfer Busy: while its work on what it holds lasts,
// p stands still (nothing is to move) and BUSY goes to the sender over
// the box every busyEvery, so that neither side reads the silence as a
// stall, and the sessions of both sides outlast the work (share.Pulse.Work
// with each BUSY). p runs again after it unless every byte is in (all).
type busy struct {
	p    *share.Pulse
	run  func(on bool) // starts and stops p (pausing.moving)
	say  func()        // sends BUSY
	all  *atomic.Bool
	hook func()
	stop chan struct{}
	done chan struct{}
}

func (b *busy) set(on bool) {
	if !on {
		close(b.stop)
		<-b.done // no BUSY follows what the receive says next
		if !b.all.Load() {
			b.run(true)
		}
		return
	}
	b.run(false)
	b.stop, b.done = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		t := time.NewTicker(busyEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				b.p.Work() // this side's sessions wait for the work as the sender's do (its BUSY)
				b.say()
			case <-stop:
				return
			}
		}
	}(b.stop, b.done)
	if b.hook != nil {
		b.hook()
	}
}

// networkDead is err as ErrNetworkDead when the share ended on its
// connection with this device's network stalled (p), and nobody
// cancelled; else err. A relay gone (ErrRelayGone) less than
// anonshare.Abandon after its last word is the relay's own answer, that it
// came back without the share: its silence was a restart, not this
// device's network, and the person's next step is to send again.
func networkDead(ctx context.Context, p *share.Pulse, err error) error {
	if err == nil || ctx.Err() != nil || p.State() != share.NetworkStalled || errors.As(err, new(ErrNetworkDead)) {
		return err
	}
	if errors.Is(err, ErrRelayGone) && time.Since(p.Heard()) < anonshare.Abandon {
		return err
	}
	if errors.As(err, new(ErrConnLost)) || errors.As(err, new(ErrRelayLost)) || errors.As(err, new(*xfer.OutageError)) || errors.Is(err, share.ErrNoProgress) {
		return ErrNetworkDead{err}
	}
	return err
}
