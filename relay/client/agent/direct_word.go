// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/nfltr/quic-go"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
)

// The sender's word that its network changed (spec/PunchAgain.tla watched,
// Told). The receiver of a share, once its sessions had a round toward the
// sender, keeps one control session to it open over the relay
// (directRequest.Watch), and the sender says there when its network changed. On a direct path nothing else
// tells the client but the path's silence, seconds later; on the relay, only
// a probe that the client's NAT may drop (direct_netagain.go). The session
// runs inside its own TLS, so no relay can say the word, and it is an
// ordinary one of the agent's link, not on its control connection: over QUIC
// it outlives the agent's old address, which that TCP connection does not.
//
// The word moves nothing by itself. A client on a direct path tests that path
// (carries) and gives it up only when nothing answers; one with none begins
// its next round. The session's own end is a sign too, as an agent that lost
// its address lost its TCP connections with it, but only for the test: a
// relay that ends idle sessions starts no rounds. An agent without the word
// takes the request for an exchange's and answers with an offer: the client
// asks it no more.
//
// Only a share is watched. A watch is one more session at the relay for as
// long as the pair has sessions, where a session on its direct path has none:
// it takes a place of the address's and its source's limits (nf1.address_max,
// nf1.source_max), and the relay's restart waits for it. A share ends, and its
// watch with it; a service's session may stay for days, and its client has the
// path's silence.

const (
	// watchMax is how many clients an agent tells; one more is refused.
	watchMax = askedMax
	// watchAgain is how long after its start a session that ended is opened
	// again at the soonest.
	watchAgain = time.Minute
	// carriesTries datagrams go out to test a path, over 4 of its round
	// trips and carriesMin at least.
	carriesTries = 3
	carriesLooks = 10 // for the answer to each
	carriesMin   = 300 * time.Millisecond
	carriesMax   = 2 * time.Second
)

// agentWord is one line of the agent's on a watch.
type agentWord struct {
	Changed    bool     `json:"changed,omitempty"`    // its network changed
	Watching   bool     `json:"watching,omitempty"`   // the first line: it will say so
	Candidates []string `json:"candidates,omitempty"` // an offer's: an agent that does not know the word
}

// watchAgent keeps p's watch while its sessions last (left) and its client is
// open; at most one a pair, and only a share's: its sessions alone go to an
// address and tell no process (StartUntold), those of an address with no
// account aside, which are direct or over, with nothing to come back from.
func (s *DirectSession) watchAgent(p *directPair) {
	if p.nf1 == nil || s.first.told != nil || s.anon || !p.watching.CompareAndSwap(false, true) {
		return
	}
	d := s.d
	ctx, cancel := context.WithCancel(d.punching)
	d.mu.Lock()
	p.unwatch = cancel
	d.mu.Unlock()
	service := s.service
	go func() {
		defer cancel()
		for {
			start := time.Now()
			known, opened := d.watchOnce(ctx, p, service)
			if ctx.Err() != nil || !known {
				return // left with p.watching set: an agent that does not know the word is asked once
			}
			if opened {
				d.suspect(p) // one that was refused says nothing of the agent's network
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(start.Add(watchAgain))):
			}
		}
	}()
}

// watchOnce runs one watch until it ends. known false: the agent does not
// know the word; one that did not open says nothing of that. opened: the
// agent took it.
func (d *DirectClient) watchOnce(ctx context.Context, p *directPair, service string) (known, opened bool) {
	open, cancel := context.WithTimeout(ctx, directControlBound)
	defer cancel()
	tc, err := nf1ControlOn(relaydial.WithNF1Watch(open), p.nf1)
	if err != nil {
		return true, false
	}
	defer func() { go tc.Close() }() //nolint:errcheck // waits for the relay (exchange.end)
	stop := context.AfterFunc(ctx, func() { _ = tc.NetConn().Close() })
	defer stop()
	return watchOn(tc, service, func() { d.told(p) })
}

// watchOn is watchOnce on c, its control session: told runs at each word.
func watchOn(c net.Conn, service string, told func()) (known, opened bool) {
	_ = c.SetReadDeadline(time.Now().Add(directControlBound))
	if json.NewEncoder(c).Encode(directRequest{Service: service, Watch: true}) != nil {
		return true, false
	}
	for first := true; ; first = false {
		var w agentWord
		if readJSONLine(bufio.NewReader(io.LimitReader(oneByte{c}, 8<<10)), &w) != nil {
			return true, !first
		}
		if first {
			if !w.Watching {
				return false, false
			}
			_ = c.SetReadDeadline(time.Time{})
		}
		if w.Changed {
			told()
		}
	}
}

// oneByte reads a line's bytes one at a time, so that a reader of one line
// takes nothing of the next.
type oneByte struct{ net.Conn }

func (o oneByte) Read(b []byte) (int, error) { return o.Conn.Read(b[:min(len(b), 1)]) }

// told is the agent's word that its network changed.
func (d *DirectClient) told(p *directPair) {
	p.pk.changed.Store(true)
	if lp := p.live.Load(); lp != nil && !d.ended(lp.q) {
		d.suspect(p)
		return
	}
	d.again(p)
}

// suspect tests p's direct path, if it has one, and gives it up when it
// carries nothing: its sessions go on over the relay, and the next round is
// due (netChanged's way, for the other end's change).
func (d *DirectClient) suspect(p *directPair) {
	lp := p.live.Load()
	if lp == nil || d.ended(lp.q) || carries(lp.q) || d.ended(lp.q) {
		return
	}
	p.changes.Add(1)
	_ = lp.q.CloseWithError(quiclink.CodeDone, "the other end's network changed")
}

// carries reports whether q's peer answers now, after a change of its
// network. What was on its way as the path stopped is no answer: only what
// comes after a round trip counts.
func carries(q *quic.Conn) bool {
	<-time.After(carriesWait(q) / 4)
	return answers(q)
}

// carriesWait is how long q's peer has to answer: carriesMax, but two round
// trips on a path as slow as that.
func carriesWait(q *quic.Conn) time.Duration {
	rtt := q.ConnectionStats().SmoothedRTT
	return min(max(4*rtt, carriesMin), max(carriesMax, 2*rtt))
}

// answers reports whether q's peer acknowledges now, as soon as it does. An
// empty datagram asks: it takes no stream and no window. A session's
// datagram starts with its stream's id, and any id may be a session's (0 is the
// connection's first), so one that names none is empty: the peer's quiclink
// drops it before any session, and no service sees or counts it. Only an acknowledgement counts, as for link's
// watch: after the agent's address changed its packets may still arrive
// while none of ours reach it.
func answers(q *quic.Conn) bool {
	// an acknowledgement sooner than a round trip from now was on its way
	from := time.Now().Add(q.ConnectionStats().MinRTT)
	each := carriesWait(q) / carriesTries
	for range carriesTries {
		sent := q.ConnectionStats().PacketsSent
		if q.SendDatagram(nil) != nil {
			return true // no room, or no datagrams there: its silence will tell
		}
		for range carriesLooks {
			select {
			case <-q.Context().Done():
				return false
			case <-time.After(each / carriesLooks):
			}
			// zero: all acknowledged, the datagram too once it went; else when something last was
			now := q.ConnectionStats()
			if at := now.UnackedSince; at.IsZero() && now.PacketsSent > sent || at.After(from) {
				return true
			}
		}
	}
	return false
}

// left ends p's watch and its direct connection, and forgets p, once p has had
// no session for the detach bound: a transfer's sessions follow one another on one path, and
// after them both ends would ping each other every 1.5 s for as long as they
// run.
func (d *DirectClient) left(p *directPair) {
	if d.used(p) {
		return
	}
	idle := time.AfterFunc(d.detach, func() {
		p.mu.Lock() // a session that begins now is in d.sessions before it asks for p's connection
		defer p.mu.Unlock()
		if d.used(p) {
			return
		}
		d.mu.Lock()
		if p.unwatch != nil {
			p.unwatch()
			p.unwatch = nil
			p.watching.Store(false)
		}
		d.mu.Unlock()
		if p.q != nil {
			_ = p.q.CloseWithError(quiclink.CodeDone, "no session")
			p.q, p.next = nil, time.Time{}
			p.live.Store(nil)
		}
		if wait := time.Until(d.due(p)); wait > 0 {
			p.idle.Load().Reset(wait) // its backoff outlasts its sessions
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.usedLocked(p) && d.pairs[p.key] == p {
			delete(d.pairs, p.key)
		}
	})
	if last := p.idle.Swap(idle); last != nil {
		last.Stop() // the bound is from the last session's end
	}
}

// used: a session of p is running.
func (d *DirectClient) used(p *directPair) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.usedLocked(p)
}

// usedLocked: a session of p is running; d.mu held.
func (d *DirectClient) usedLocked(p *directPair) bool {
	for s := range d.sessions {
		if s.pairNow() == p {
			return true
		}
	}
	return false
}

// watches are the clients an agent tells of its network's changes.
type watches struct {
	mu sync.Mutex
	by map[chan struct{}]struct{}
}

// add is one more, with what ends it; nil: there are watchMax. word closes
// when the agent ends it (cut).
func (w *watches) add() (word chan struct{}, end func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.by) >= watchMax {
		return nil, nil
	}
	if w.by == nil {
		w.by = map[chan struct{}]struct{}{}
	}
	word = make(chan struct{}, 1)
	w.by[word] = struct{}{}
	return word, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.by, word)
	}
}

// changed has each told; one that was not yet told of the change before is
// told once.
func (w *watches) changed() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for word := range w.by {
		select {
		case word <- struct{}{}:
		default:
		}
	}
}

// cut ends every watch: the agent's connection to the relay waits for its
// sessions to end, and a watch ends only with its client's. The client opens
// it again, a minute after its start at the soonest.
func (w *watches) cut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for word := range w.by {
		delete(w.by, word)
		close(word)
	}
}

// cutWatches is watches.cut; d nil: no direct paths.
func (d *directServer) cutWatches() {
	if d != nil {
		d.watches.cut()
	}
}

// watch serves a client's watch on c, r its reader, until the client ends it
// or cut does.
func (d *directServer) watch(c net.Conn, r io.Reader) error {
	word, end := d.watches.add()
	if word == nil {
		return nil // closed: its client asks again later
	}
	defer end()
	_ = c.SetDeadline(time.Time{})
	enc := json.NewEncoder(c)
	if err := enc.Encode(agentWord{Watching: true}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, r)
	}()
	for {
		select {
		case <-done:
			return nil
		case _, on := <-word:
			if !on {
				return nil
			}
			if err := enc.Encode(agentWord{Changed: true}); err != nil {
				return err
			}
		}
	}
}
