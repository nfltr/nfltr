// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Two programs that paired meet again (send/spec/PeerMeet.tla). The one that
// offered the first code is the host: it keeps the key of an address that
// stays, registered at the relay only while it waits in Meet
// (nfnet.ListenOptions.Parked), and the other side's public key. The other, the
// guest, keeps that address and its own key. In Meet the guest sends the host a
// small message and proves its key; the host answers with the code of a new
// Offer, which the guest joins with. So a meeting is an ordinary session.

// Pairing is what one side keeps of a session to meet the other side again
// with no code (Session.Pairing, Meet). It is a secret, as a password is:
// whoever has these bytes can meet the other side in this one's place. Store
// them where only the app reads them, and never send them anywhere. They are
// this side's own: the other side has others.
//
// To end a pairing, delete the bytes, and end a Meet that waits with them. That
// is enough on either side: the other's Meet then finds nobody. A session that
// is up goes on until it is closed.
type Pairing []byte

// String keeps the secret out of logs.
func (Pairing) String() string { return "peer.Pairing(secret)" }

// pairing is what a Pairing holds.
type pairing struct {
	V       int    `json:"v"`
	Address string `json:"address"`         // the host's
	Key     []byte `json:"key"`             // this side's, an Ed25519 seed: the address's own on the host
	Guest   []byte `json:"guest,omitempty"` // on the host: the guest's public key

	addr capaddr.Address
}

// open reads p.
func (p Pairing) open() (k pairing, err error) {
	if err = json.Unmarshal(p, &k); err == nil {
		k.addr, err = capaddr.Parse(k.Address)
	}
	if err != nil || k.V != 1 || len(k.Key) != ed25519.SeedSize || k.Guest != nil && len(k.Guest) != ed25519.PublicKeySize {
		return k, errors.New("peer: malformed pairing") // never its text
	}
	return k, nil
}

// wordPair begins the sealed word that gives the other side what it keeps of
// this one: the host's address, or the guest's public key.
const wordPair = "pair "

// pairs is a session's exchange of the two words.
type pairs struct {
	once  sync.Once
	mu    sync.Mutex // takePair's
	mine  pairing
	err   error
	gave  chan struct{} // closed: this side's word went
	got   chan struct{} // closed: the other side's came (kept)
	heard bool          // it came
	kept  Pairing
}

// Pairing is what this side keeps to meet the other again with Meet: store it
// before the session ends. Both sides call it, in any order, and each stores
// its own. It waits for the two to be connected and costs a round trip. A
// session of Meet returns the pairing it was given.
//
// When only one side stored its own (the other ended first, or never asked), a
// Meet with it finds nobody: pair again with a code.
func (s *Session) Pairing(ctx context.Context) (Pairing, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	s.givePair()
	if s.pairs.err != nil {
		return nil, s.pairs.err
	}
	for _, c := range []chan struct{}{s.pairs.gave, s.pairs.got} {
		select {
		case <-c:
			continue
		default:
		}
		select {
		case <-c:
		case <-s.done:
			select { // it came before the end
			case <-c:
			default:
				return nil, s.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return slices.Clone(s.pairs.kept), nil
}

// givePair makes this side's key, once, and sends the other side its word.
func (s *Session) givePair() {
	s.pairs.once.Do(func() {
		m := &s.pairs.mine
		m.V = 1
		var word string
		if s.host {
			l, key, err := nf1.Mint(s.o.relay())
			if err != nil {
				s.pairs.err = err
				return
			}
			m.Key, m.Address = key.Seed(), l.Address().String()
			word = m.Address
		} else {
			m.Key = make([]byte, ed25519.SeedSize)
			_, _ = rand.Read(m.Key)
			word = string(ed25519.NewKeyFromSeed(m.Key).Public().(ed25519.PublicKey))
		}
		go func() {
			if s.ready(s.ctx) == nil && s.say(wordPair+word, false) {
				close(s.pairs.gave)
			}
		}()
	})
}

// takePair takes the other side's word w, and gives this side's for it: the
// other asked. false: w is no such word.
func (s *Session) takePair(w []byte) bool {
	s.pairs.mu.Lock()
	defer s.pairs.mu.Unlock()
	said, ok := strings.CutPrefix(string(w), wordPair)
	if !ok || s.pairs.heard {
		return false
	}
	s.pairs.heard = true // the first decides
	s.givePair()
	if s.pairs.err != nil {
		return false
	}
	k := s.pairs.mine
	if s.host {
		if len(said) != ed25519.PublicKeySize {
			return false
		}
		k.Guest = []byte(said)
	} else {
		k.Address = said
	}
	b, err := json.Marshal(k)
	if err != nil {
		return false
	}
	if got, err := Pairing(b).open(); err != nil || got.addr.Relay != s.o.relay() { // this side will go there
		return false
	}
	s.pairs.kept = b
	close(s.pairs.got)
	return true
}

// Meet connects this side with the one it paired with, with no code: p is what
// Session.Pairing gave it. Both sides call Meet, at any time and in any order,
// after a restart or once a session ended, and each gets a new Session like
// that of Offer and Join: it has a time of its own at the relay and the same
// limits.
//
// It waits for the other side until ctx ends: then the error is ErrAbsent, or
// ErrRelay when the relay could not be reached. Give ctx a deadline, or cancel
// it when the person stops waiting. The side that comes second connects within
// about 15 seconds.
//
// The relay of o is not used: p names the one the two paired at. At nfltr.xyz
// one network has at most 8 pairings waiting at once on the side that offered,
// and after 8 that the relay has not seen brings one more an hour: past that,
// Meet returns ErrBusy. Call Meet once at a time with one pairing, for only one
// of two calls gets the session.
//
// The relay sees the same address at each meeting, so it learns that it is the
// same two apps; not who they are, and nothing they say.
func Meet(ctx context.Context, p Pairing, o Options) (*Session, error) {
	k, err := p.open()
	if err != nil {
		return nil, failure{ErrPairing, err}
	}
	o.Relay, o.met = k.addr.Relay, slices.Clone(p)
	if k.Guest != nil {
		return o.host(ctx, k)
	}
	return o.guest(ctx, k)
}

// absent is a Meet whose ctx ended. reached: the relay answered.
func absent(ctx context.Context, reached bool, last error) error {
	err := ctx.Err()
	switch {
	case !errors.Is(err, context.DeadlineExceeded):
		return err
	case reached:
		return failure{ErrAbsent, errors.Join(err, last)}
	}
	return failure{ErrRelay, errors.Join(err, last)}
}

// The host's answers to a guest: a code, or why there is none, which ends both
// Meets.
const (
	sayCode = "code "
	sayNo   = "no "
)

var refusals = map[string]error{"full": ErrFull, "busy": ErrBusy, "budget": ErrBudget, "direct": ErrDirectOnly, "update": ErrUpdate}

// refusal is the word for err; "": the next try may pass.
func refusal(err error) string {
	for w, e := range refusals {
		if errors.Is(err, e) {
			return w
		}
	}
	return ""
}

// offer and join are Offer and Join, or for a session that is up its next box
// alone.
func (o Options) offer(ctx context.Context) (string, *Session, error) {
	if o.boxFor != nil {
		return o.offerBox(ctx)
	}
	return Offer(ctx, o)
}

func (o Options) join(ctx context.Context, code string) (*Session, error) {
	if o.boxFor != nil {
		return o.joinBox(ctx, code)
	}
	return Join(ctx, code, o)
}

// host waits at k's address for the guest, and opens the session it joins.
func (o Options) host(ctx context.Context, k pairing) (*Session, error) {
	l, err := nf1.NewListener(k.addr, ed25519.NewKeyFromSeed(k.Key))
	if err != nil {
		return nil, failure{ErrPairing, err}
	}
	cfg := o.config()
	cfg.Agent = agentName()
	lctx := ctx
	if o.lab != nil && o.lab.agent != nil {
		lctx = o.lab.agent(ctx)
	}
	// Messages alone: whoever asks here learns no address of this machine.
	ln, err := nfnet.Listen(lctx, cfg, "peer", nfnet.ListenOptions{Address: l, Direct: nfnet.DirectRelayed, Parked: true})
	if err != nil {
		if ctx.Err() != nil {
			return nil, absent(ctx, false, err)
		}
		return nil, o.fail(ctx, err)
	}
	wctx, stop := context.WithCancel(ctx)
	var open sync.WaitGroup
	defer open.Wait()
	defer ln.Close() //nolint:errcheck // it resets what is left of the messages
	defer stop()
	asks, gone := make(chan *nfnet.Conn), make(chan error, 1)
	open.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				gone <- err
				return
			}
			open.Go(func() {
				c := c.(*nfnet.Conn)
				if !proved(c, k) {
					_ = c.Reset()
					return
				}
				select {
				case asks <- c:
				case <-wctx.Done():
					_ = c.Reset()
				}
			})
		}
	})
	var s *Session // the one offered now: an app's session at the relay only once the guest is there
	var code string
	var up, done chan struct{}
	for {
		select {
		case c := <-asks:
			if s == nil { // else the same code again: its answer was lost, or another call of the guest's has it
				if code, s, err = o.offer(ctx); err != nil {
					if w := refusal(err); w != "" {
						answer(c, sayNo+w)
						return nil, err
					}
					_ = c.Reset() // the guest asks again
					s = nil
					continue
				}
				up, done = s.up, s.done
			}
			say := sayCode + code
			open.Go(func() { answer(c, say) })
		case <-up:
			return s, nil
		case <-done: // it never came up
			s, up, done = nil, nil, nil
		case err := <-gone:
			if s != nil {
				_ = s.Close()
			}
			return nil, o.fail(ctx, err)
		case <-ctx.Done():
			if s != nil {
				_ = s.Close()
			}
			return nil, absent(ctx, true, nil)
		}
	}
}

// proved is whether c is a message of k's guest (PeerMeet.tla Ask).
func proved(c *nfnet.Conn, k pairing) bool {
	if !c.Message() {
		return false
	}
	defer time.AfterFunc(stepWait, func() { _ = c.Reset() }).Stop()
	key, err := inboxgrant.Admit(c, k.addr)
	return err == nil && bytes.Equal(key, k.Guest)
}

// answer says w on c, and ends it.
func answer(c *nfnet.Conn, w string) {
	defer time.AfterFunc(stepWait, func() { _ = c.Reset() }).Stop()
	_, _ = io.WriteString(c, w)
	_ = c.Close()
}

// askAgain is the longest wait between two asks of a guest whose host is not
// there.
const askAgain = 15 * time.Second

// guest asks at k's address until the host answers, and joins its session.
func (o Options) guest(ctx context.Context, k pairing) (*Session, error) {
	d, err := nfnet.NewDialer(o.config())
	if err != nil {
		return nil, o.fail(ctx, err)
	}
	defer d.Close() //nolint:errcheck
	reached := false
	for wait := time.Second; ; wait = min(2*wait, askAgain) {
		code, err := o.ask(ctx, d, k)
		if err == nil {
			wait = time.Second // it is there
			var s *Session
			if s, err = o.join(ctx, code); err == nil {
				return s, nil
			}
		}
		if refusal(err) != "" {
			return nil, err
		}
		// An ask that ctx's deadline cut says nothing of the relay, and its
		// timeout can come a moment before ctx's own end.
		if end, ok := ctx.Deadline(); ctx.Err() == nil && (!ok || time.Now().Before(end)) {
			reached = nfnet.CodeOf(err) != nfnet.CodeUnreachable && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, ErrRelay)
			if o.Logger != nil {
				o.Logger.Debug("peer: not met yet", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil, absent(ctx, reached, err)
		case <-time.After(wait):
		}
	}
}

// ask is one message to the host: the code it answers with.
func (o Options) ask(ctx context.Context, d *nfnet.Dialer, k pairing) (code string, err error) {
	ctx, cancel := context.WithTimeout(ctx, stepWait)
	defer cancel()
	if o.lab != nil && o.lab.agent != nil {
		ctx = o.lab.agent(ctx)
	}
	c, err := d.DialTarget(ctx, nfnet.Target{Kind: nfnet.AddressTarget, Address: k.addr}, nfnet.DialOptions{Message: true})
	if err != nil {
		return "", err
	}
	defer c.Close() //nolint:errcheck
	defer context.AfterFunc(ctx, func() { _ = c.Reset() })()
	if err := inboxgrant.Prove(c, k.addr, ed25519.NewKeyFromSeed(k.Key)); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(c, nf1.MaxMessage))
	if err != nil {
		return "", err
	}
	if code, ok := strings.CutPrefix(string(b), sayCode); ok {
		return code, nil
	}
	w, _ := strings.CutPrefix(string(b), sayNo)
	if e := refusals[w]; e != nil {
		return "", failure{e, errors.New("peer: the other side could open no session")}
	}
	return "", fmt.Errorf("peer: an answer of %d bytes that is none: %w", len(b), anonshare.ErrRecord)
}
