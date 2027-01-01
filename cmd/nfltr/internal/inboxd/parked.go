// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// The inbox of a machine with no account
// (send/spec/OwnInbox.tla): its devices' address stays registered at a share
// relay, which carries small messages for it and no file. A device that finds
// no direct path asks for a share by such a message; this machine opens it, the
// device claims it, and its sessions are served as those at the address.

const (
	// ParkedDoor is the devices' address of a machine with no account. It goes
	// on beside devicesDoor once the machine has one.
	ParkedDoor = "parked"
	// parkedIdle is how long it is served with no device there.
	parkedIdle = 30 * 24 * time.Hour
	// parkedNote is how fresh the note of a visit is kept.
	parkedNote = time.Hour
	// SpentFor is how long a transfer that a share carried its most of gets no
	// other: the free limits are a day's.
	SpentFor = 24 * time.Hour
)

// ParkedNet is a machine's side of the relay for such an address (nil listen:
// it serves none).
type ParkedNet struct {
	Listen func(ctx context.Context, l *nf1.Listener) (LinkListener, error)
	// Share opens a share at relay for left bytes (anoncli.OpenInboxShare).
	Share func(ctx context.Context, relay string, left int64, pass anoncli.InboxPass) (code string, run ShareRun, err error)
	// Door is the address while it is to be served (nil: Grants.Parked).
	Door func(now time.Time) (Door, bool)
}

// ShareRun serves a share until it ends (anoncli.InboxShare.Run).
type ShareRun func(ctx context.Context, claimed func(), serve func(net.Conn, capaddr.Address)) error

// ParkedAnon is parkedNet with no credential. pin runs before a listen.
func ParkedAnon(pin func() error) ParkedNet {
	return ParkedNet{
		Listen: func(ctx context.Context, l *nf1.Listener) (LinkListener, error) {
			if err := pin(); err != nil {
				return nil, err
			}
			ln, err := anoncli.ListenInbox(ctx, l, EventsOf(ctx))
			if err != nil {
				return nil, err // never a typed nil
			}
			return ln, nil
		},
		Share: func(ctx context.Context, relay string, left int64, pass anoncli.InboxPass) (string, ShareRun, error) {
			s, err := anoncli.OpenInboxShare(ctx, relay, left, pass)
			if err != nil {
				return "", nil, err
			}
			return s.Code, s.Run, nil
		},
	}
}

// Parked is the address of a machine with no account, while it is to be served:
// as long as a good device has it, and parkedIdle after the last use.
func (s Grants) Parked(now time.Time) (d Door, ok bool) {
	path := s.Path(ParkedDoor, ".door")
	fi, err := os.Stat(path)
	if err != nil || ReadJSON(path, &d) != nil || d.Address == "" {
		return Door{}, false
	}
	good, _ := s.DevicesAt(d, now)
	return d, good || now.Sub(fi.ModTime()) <= parkedIdle
}

// DevicesAt is whether a good device may have d, made for a machine with no
// account, and whether one whose permission ended knows it.
func (s Grants) DevicesAt(d Door, now time.Time) (good, ended bool) {
	for _, g := range s.All() {
		if g.Holder == HolderDevice && g.Made >= d.Made {
			good = good || g.Over(now) == nil
			ended = ended || g.Over(now) != nil
		}
	}
	return good, ended
}

// Visited notes that a device used the address.
func (s Grants) Visited(now time.Time) {
	path := s.Path(ParkedDoor, ".door")
	if fi, err := os.Stat(path); err == nil && now.Sub(fi.ModTime()) > parkedNote {
		_ = os.Chtimes(path, now, now)
	}
}

// Park is the address to pair a device with: the one there is, or a new one at
// relay. It is a new one when no good device has it and an ended one knows it,
// which could use its bytes up, or when no device has it and it is not at relay.
// fixed: a good device has it, so it stays whatever its relay says.
func (s Grants) Park(relay string, now time.Time) (d Door, fixed bool, err error) {
	unlock, err := s.Lock("grants")
	if err != nil {
		return Door{}, false, err
	}
	defer unlock()
	path := s.Path(ParkedDoor, ".door")
	if ReadJSON(path, &d) == nil {
		good, ended := s.DevicesAt(d, now)
		if a, err := capaddr.Parse(d.Address); err == nil && (good || !ended && a.Relay == relay) {
			s.Visited(now)
			return d, good, nil
		}
	}
	if d, err = NewDoor(relay); err != nil {
		return Door{}, false, err
	}
	d.Made = now.Unix()
	return d, false, s.Write(path, d)
}

// ServedWait is how long a door that is new has to be served.
const ServedWait = 15 * time.Second

// ParkServed is the address for the next device, once its relay serves it: at
// first, the relay it is at ("": none), or the next of pick that takes it, where
// park makes it. An address that is fixed stays where it is.
func (s Grants) ParkServed(ctx context.Context, first string, pick func(ctx context.Context, tried map[string]bool) (string, bool), park func(relay string) (d Door, fixed bool, err error)) (Door, error) {
	tried := map[string]bool{}
	err := ErrNotServed
	for {
		relay, ok := first, first != ""
		if first = ""; !ok {
			if relay, ok = pick(ctx, tried); !ok {
				return Door{}, err
			}
		}
		d, fixed, perr := park(relay)
		if perr != nil {
			return Door{}, perr
		}
		wait := ServedWait
		if s.Word(ParkedDoor, d).Error != "" { // of an earlier try, which its server makes again
			_ = s.Say(ParkedDoor, DoorWord{Address: d.Address})
			wait += LinkRetry
		}
		if err = s.Served(ParkedDoor, d, wait); err == nil || fixed || ctx.Err() != nil {
			return d, cmp.Or(ctx.Err(), err)
		}
		tried[relay] = true
	}
}

// message answers a small message of g's device: a look, or the ask for a
// share, or its own address. It offers no file (OwnInbox.tla ParkedCarriesNoFile).
func (v *GrantServer) message(c net.Conn, at *Serving, g Grant, key ed25519.PublicKey, gate *GrantGate) {
	_ = c.SetDeadline(time.Now().Add(RecvTransferWait))
	if _, err := io.WriteString(c, push.RecvHello); err != nil {
		return
	}
	t, err := push.ReadTransfer(c)
	if errors.Is(err, push.ErrBuffer) {
		v.buffer(&meteredConn{Conn: c, gate: gate, free: true}, at, key, t, false, true, func() {})
		finish(c)
		return
	}
	if err != nil || !t.Look && !t.Share && !t.Back {
		return
	}
	var lent []byte
	if t.Pass {
		if lent, err = push.ReadPass(c); err != nil {
			return
		}
	}
	a := v.about(c, at, key, t, gate)
	if t.Share && a.Refused == "" && a.Message == "" {
		_ = c.SetDeadline(time.Now().Add(time.Minute)) // the relay's answers are in it
		a = v.shareFor(at, g, g, t, lent, a)
	}
	if push.WriteAbout(c, a) == nil {
		finish(c)
	}
}

// finish ends what this side says on c, and waits for the device's end of it.
func finish(c net.Conn) {
	if h, ok := c.(interface{ CloseWrite() error }); ok {
		_ = h.CloseWrite()
		_, _ = io.Copy(io.Discard, io.LimitReader(c, 1)) // the device ends it once it read that
	}
}

// FallShare is a share open for one transfer.
type FallShare struct {
	ready chan struct{} // closed once code or err is set
	code  string
	err   error
	stop  context.CancelFunc
	used  bool          // under grantServer.mu: its code was claimed
	ended chan struct{} // closed once it serves nothing more
}

// sharesKey names transfer id of a grant.
func sharesKey(grant string, id [16]byte) string { return grant + "/" + transferKey(id) }

// shareFor is a with the share that t is to go through: the one that is open
// for it, or a new one. A code works once: a device that asks after it claimed
// one has lost that share, which ends (OwnInbox.tla Asked). Where the free
// limits refuse it, the device is told that it may ask again with a pass
// (relaycore/spec/PlusLend.tla): lent is that one. With none lent this
// machine's own pays, for a device paired with it: a pairing is one person's
// (My devices), and a link, which anyone may hold, has no such grant. It never pays
// for a phone's fetch. from is the
// grant of who asks: g, but for files that somebody leaves for g's phone.
func (v *GrantServer) shareFor(at *Serving, g, from Grant, t push.Transfer, lent []byte, a push.About) push.About {
	refuse := func(why *xfer.Refusal) push.About { return push.About{Refused: why.Word, Message: why.Message} }
	if at.Name != ParkedDoor || v.Parked.Share == nil {
		return a
	}
	fetch := t.ID == push.FetchID // the phone alone pays for it, whoever sent the files
	spent := func() push.About {
		a := refuse(errSharesSpent)
		a.Lend, a.Fetch = !t.Pass && !fetch, !t.Pass && fetch
		return a
	}
	if fetch && t.Pass && len(lent) == 0 {
		return spent()
	}
	pass := anoncli.InboxPass{}
	if t.Pass {
		pass = anoncli.InboxPass{Lent: lent, Own: from.Holder == HolderDevice, For: "inbox/" + transferKey(t.ID)}
	}
	key, now := sharesKey(g.ID, t.ID), time.Now()
	v.Mu.Lock()
	for k, since := range v.Spent {
		if now.Sub(since) > SpentFor {
			delete(v.Spent, k)
		}
	}
	_, over := v.Spent[key]
	s, live := v.Shares[key]
	var lost *FallShare
	if live && s.used {
		lost, live = s, false
		lost.stop()
		delete(v.Shares, key)
	}
	n := 0
	for k := range v.Shares {
		if strings.HasPrefix(k, g.ID+"/") {
			n++
		}
	}
	switch {
	case live:
	case over && !t.Pass:
		v.Mu.Unlock()
		return spent()
	case n >= g.Senders:
		v.Mu.Unlock()
		return refuse(errBusy(g))
	default:
		ctx, stop := context.WithCancel(at.Ctx)
		s = &FallShare{ready: make(chan struct{}), ended: make(chan struct{}), stop: stop}
		v.Shares[key] = s
		at.Open.Go(func() {
			if lost != nil { // its sessions hold what arrived until they have ended
				<-lost.ended
			}
			v.runShare(ctx, at, key, s, t.AskSize(), pass)
		})
	}
	v.Mu.Unlock()
	select {
	case <-s.ready:
	case <-at.Ctx.Done():
		return a
	}
	switch {
	case errors.As(s.err, new(anoncli.ErrSharesSpent)), t.Pass && errors.Is(s.err, anonshare.ErrNotHere): // no relay but the address's may take it
		return spent()
	case errors.Is(s.err, anonshare.ErrPass):
		return refuse(errPassRefused)
	case errors.Is(s.err, anonshare.ErrHeld):
		return refuse(errPassHeld)
	case errors.Is(s.err, anonshare.ErrIssuerDown):
		return refuse(errPassDown)
	case errors.As(s.err, new(anoncli.ErrSharesBusy)):
		return refuse(errSharesBusy)
	case s.err == nil:
		a.Share = s.code
	}
	return a // no code: the relay is away, say, and the device asks again
}

// runShare opens a share for transfer key and serves its sessions as those at
// the door, until it ends.
func (v *GrantServer) runShare(ctx context.Context, at *Serving, key string, s *FallShare, left int64, pass anoncli.InboxPass) {
	defer close(s.ended)
	defer s.stop()
	code, run, err := v.Parked.Share(ctx, at.Address.Relay, left, pass)
	s.code, s.err = code, err
	if err == nil && !pass.Own { // a pass says nothing of the free limits
		v.S.NotSpent()
	}
	v.day(err, left)
	if err != nil { // asked again at once, as with a pass, it is another
		v.Mu.Lock()
		if v.Shares[key] == s {
			delete(v.Shares, key)
		}
		v.Mu.Unlock()
	}
	close(s.ready)
	if err == nil {
		slots := make(chan struct{}, GrantSessions)
		err = run(ctx, func() {
			v.Mu.Lock()
			defer v.Mu.Unlock()
			s.used = true
		}, func(c net.Conn, _ capaddr.Address) {
			defer c.Close() //nolint:errcheck
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return
			}
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
			v.Session(c, at, true, func() {})
		})
	}
	v.day(err, left)
	if err != nil && ctx.Err() == nil {
		slog.Default().Info("inbox: a share for a device ended", "err", err)
	}
	v.Mu.Lock()
	defer v.Mu.Unlock()
	if v.Shares[key] == s {
		delete(v.Shares, key)
	}
	if errors.As(err, new(anoncli.ErrSharesSpent)) && code != "" { // it carried its most: the next one would carry as much again
		v.Spent[key] = time.Now()
	}
}

// day notes a share of n bytes that the day's free limit refused, or ended.
func (v *GrantServer) day(err error, n int64) {
	if no, ok := errors.AsType[anoncli.ErrSharesSpent](err); ok && no.Day {
		v.S.SpentNow(n, time.Now())
	}
}

// endShares ends the shares open for grant id (OwnInbox.tla Swept).
func (v *GrantServer) endShares(id string) {
	v.Mu.Lock()
	defer v.Mu.Unlock()
	for k, s := range v.Shares {
		if strings.HasPrefix(k, id+"/") {
			s.stop()
		}
	}
}

// errSharesSpent is why a machine with no account takes nothing now from a
// device with no direct path to it.
var errSharesSpent = &xfer.Refusal{Word: RefusedRelay, Message: fmt.Sprintf("the two found no direct path to each other, and the relay carries no more of this for free today (%s in one transfer). What arrived is kept: put both on the same Wi-Fi and send again, or send again tomorrow", anonshare.Size(LinkBytes))}

// Why a share did not open with the pass it was asked for with: the relay's word.
var (
	errPassRefused = &xfer.Refusal{Word: anoncli.InboxPassRefused, Message: "the relay did not take the Plus pass, which was not used. What arrived is kept: send again, or put both on the same Wi-Fi"}
	errPassHeld    = &xfer.Refusal{Word: anoncli.InboxPassHeld, Message: "a relay that went away still holds the Plus pass, which was not used up. What arrived is kept: send again in two minutes, or put both on the same Wi-Fi"}
	errPassDown    = &xfer.Refusal{Word: anoncli.InboxPassDown, Message: "the server that checks Plus passes did not answer, and the pass was not used. What arrived is kept: send again in a few minutes, or put both on the same Wi-Fi"}
)

// errSharesBusy is the same for a limit that is over within the hour.
var errSharesBusy = &xfer.Refusal{Word: RefusedBusy, Message: "the two found no direct path to each other, and this computer's network opened as many free shares as it may for now. What arrived is kept: send again in an hour at most, or put both on the same Wi-Fi"}

// Why a relay does not serve an address with no account (WhyNot).
const (
	WhyAway      = "relay_away" // the relay is not reached
	WhyNotServed = "not_served" // the relay does not serve this machine
	WhyMany      = "many"       // too many machines of this network are served there
	WhyFull      = "full"       // the relay takes no more for now
	whyIdle      = "idle"       // nobody came for so long that the relay forgot the address: it takes it again at once
)

// relayWords are the relay's refusals of an address with no account. They all
// come with one code, so their words tell them apart, here and nowhere else
// (the app's TestOwnInboxRefused meets each at a relay).
var relayWords = []struct{ text, why string }{
	{"your network keeps its most addresses", WhyMany},
	{"this relay keeps its most addresses", WhyFull},
	{"too many new addresses with no account", WhyFull},
	{"nobody reached this address for so long", whyIdle},
	{"this relay serves no agent without an account", WhyNotServed},
	{"the relay refused the agent", WhyNotServed}, // nfnet.Listen's own words for any other refusal
	{"the listener's agent ended", WhyNotServed},  // and its Accept's: the network never ends it
}

// WhyNot is the word for what a door's server said.
func WhyNot(said string) string {
	for _, w := range relayWords {
		if strings.Contains(said, w.text) {
			return w.why
		}
	}
	return WhyAway
}
