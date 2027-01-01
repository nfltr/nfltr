// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

const (
	GrantSessions = 16               // open at once under one grant, and at the devices' address before their proof
	relayAhead    = 16 << 20         // the relayed bytes written down before they are taken
	relayMargin   = 8 << 20          // the day's last bytes: what a sender has under way when it is told
	directWait    = 10 * time.Second // how long a session waits for a direct path once the day's relayed bytes are used up
)

// RelayPath is nfnet's name for a session's path through the relay.
const RelayPath = "relayed"

// GrantServer serves the inbox's grants while nfltr up runs, or the app: one
// listener for each link, one for all devices, and one for the devices that
// were paired while the machine had no account (parked.go).
type GrantServer struct {
	S      Grants
	Log    Book
	Listen func(ctx context.Context, l *nf1.Listener, relayCap int64) (LinkListener, error) // nil: this machine has no account
	Parked ParkedNet
	Inbox  func() string // where files land; "": the inbox is off, and nothing is served
	Every  time.Duration
	Kind   string // what this machine is (inboxgrant.KindPhone, KindComputer)
	// Pairing waits until no pairing with the device of key is about to be kept
	// (send/spec/InboxPair.tla: it may be asked for the moment the other end
	// kept it). nil: a pairing is kept before the device hears of it.
	Pairing func(ctx context.Context, key ed25519.PublicKey)
	// Events is told what becomes of the transfers of a grant (nil: nobody asks).
	Events func(grant string, e RecvEvent)
	// Waiting keeps files for the paired phones while they are closed (nil: this
	// machine keeps none), and Notice is what a phone tells the device of key of
	// the computer that does so for it (nil: nothing).
	Waiting *Waiting
	Notice  func(key ed25519.PublicKey) []byte
	// Known is how long a transfer that landed is known (0: GrantPart).
	Known time.Duration

	Mu    sync.Mutex
	Gates map[string]*GrantGate // by grant id
	left  map[string]string     // by grant id: why its last sweep failed; run's alone

	Shares map[string]*FallShare // by sharesKey: the shares open for a transfer
	Spent  map[string]time.Time  // by sharesKey: the relay carries no more of it, since when
}

// Run serves until ctx ends, and returns once each listener is closed.
func (v *GrantServer) Run(ctx context.Context) {
	v.left = map[string]string{}
	v.Shares, v.Spent = map[string]*FallShare{}, map[string]time.Time{}
	type serving struct {
		door Door
		root string
		stop context.CancelFunc
		done chan struct{}
	}
	running, retry := map[string]serving{}, map[string]time.Time{} // by name, by address
	v.S.Unsaid()                                                   // of a server that was killed
	defer v.S.Unsaid()
	var all sync.WaitGroup
	defer all.Wait()
	t := time.NewTicker(v.Every)
	defer t.Stop()
	for {
		now, root := time.Now(), v.Inbox()
		want := v.doors(now, root)
		for name, r := range running {
			select {
			case <-r.done:
				delete(running, name)
				retry[r.door.Address] = now.Add(LinkRetry)
				continue
			default:
			}
			if w, ok := want[name]; !ok || w.Address != r.door.Address || root != r.root {
				r.stop()
				<-r.done // its transfers ended: another inbox directory starts with none
				delete(running, name)
				delete(retry, r.door.Address)
				if slices.Contains(phoneDoors, name) {
					_ = os.Remove(v.S.Path(name, ".served"))
				}
			}
		}
		for name, d := range want {
			if _, ok := running[name]; ok || now.Before(retry[d.Address]) {
				continue
			}
			dctx, stop := context.WithCancel(ctx)
			r := serving{d, root, stop, make(chan struct{})}
			running[name] = r
			all.Go(func() {
				defer close(r.done)
				defer stop()
				if err := v.serve(dctx, name, d, root); err != nil && dctx.Err() == nil {
					if v.S.Word(name, d).Error != err.Error() { // said already: the relay may be away for days
						slog.Default().Warn("inbox: a door is not served", "door", name, "err", err)
						_ = v.S.Say(name, DoorWord{Address: d.Address, Error: err.Error()})
					}
				}
			})
		}
		v.Sweep(now, root)
		if v.Waiting != nil { // also while the inbox is off: an item's time ends
			if err := v.Waiting.Sweep(); err != nil {
				slog.Default().Warn("inbox: files that wait for a phone", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// doors are the addresses to serve at now: the devices' while one is paired,
// and the links', those that ended (their holders read why) only as far as
// there is room. The one with no account waits for the first device too, which
// is told of an address that its relay serves already.
func (v *GrantServer) doors(now time.Time, root string) map[string]Door {
	out := map[string]Door{}
	if root == "" {
		return out
	}
	gs := v.S.All()
	slices.Reverse(gs) // the newest first
	for _, good := range []bool{true, false} {
		for _, g := range gs {
			switch {
			case (g.Over(now) == nil) != good || !g.answered(now) || len(out) >= GrantDoors:
			case g.Holder == HolderLink:
				if v.Listen != nil {
					out[g.ID] = Door{Address: g.Address, Key: g.Key}
				}
			case out[DevicesDoor].Address == "" && v.Listen != nil:
				if d, err := v.S.Devices(""); err == nil {
					out[DevicesDoor] = d
				}
			}
		}
	}
	if v.Parked.Listen != nil {
		find := v.S.Parked
		if v.Parked.Door != nil {
			find = v.Parked.Door
		}
		if d, ok := find(now); ok {
			out[ParkedDoor] = d
		}
	}
	return out
}

// relayCap is the most the relay carries to a door in a day: a link's
// own limit, a second bound.
func (v *GrantServer) relayCap(name string, now time.Time) (n int64) {
	if name == DevicesDoor { // paired later than the door opened, too
		return GrantDoors * MaxRelayDay
	}
	if g, err := v.S.Read(name); err == nil && g.Over(now) == nil {
		n = g.RelayDay
	}
	return max(n, 64<<20) // a grant that ended still answers, one of direct paths only still signals
}

func (v *GrantServer) serve(ctx context.Context, name string, d Door, root string) error {
	nl, err := d.Listener()
	if err != nil {
		return err
	}
	link := &DoorLink{Say: func(w DoorWord) error { return v.S.Say(name, w) }, W: DoorWord{Address: d.Address}}
	defer link.End()
	lctx := withEvents(ctx, link.Event)
	var ln LinkListener
	if name == ParkedDoor {
		if ln, err = v.Parked.Listen(lctx, nl); err != nil && WhyNot(err.Error()) == whyIdle {
			ln, err = v.Parked.Listen(lctx, nl)
		}
	} else {
		ln, err = v.Listen(lctx, nl, v.relayCap(name, time.Now()))
	}
	if err != nil {
		return err
	}
	var open sync.WaitGroup
	defer open.Wait()
	defer context.AfterFunc(ctx, func() { _ = ln.Close() })()
	defer ln.Close() //nolint:errcheck
	if err := link.Serves(); err != nil {
		return err
	}
	slots := make(chan struct{}, GrantSessions)
	at := &Serving{Ctx: ctx, Name: name, Address: nl.Address(), Key: d.public(), Root: root, Open: &open}
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default: // nobody proved anything yet: no word, and nothing kept for it
			_ = c.Close()
			continue
		}
		open.Go(func() {
			defer c.Close() //nolint:errcheck
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
			var once sync.Once
			admitted := func() { once.Do(func() { <-slots }) }
			defer admitted()
			v.Session(c, at, false, admitted)
		})
	}
}

// Serving is a door that is served, until ctx ends; open counts what runs at it.
type Serving struct {
	Ctx     context.Context
	Name    string
	Address capaddr.Address
	Key     ed25519.PublicKey // Address's
	Root    string
	Open    *sync.WaitGroup
}

// Session serves one session at door at: whose it is, then the receive of that
// grant. admitted is called once that is known. shared: it came through a share
// opened for one of the door's devices, which proves itself as at the door.
func (v *GrantServer) Session(c net.Conn, at *Serving, shared bool, admitted func()) {
	id := at.Name
	var key ed25519.PublicKey // the device's (nil: a link's holder has none)
	if at.Name == DevicesDoor || at.Name == ParkedDoor {
		_ = c.SetDeadline(time.Now().Add(RecvTransferWait))
		var err error
		if key, err = inboxgrant.Admit(c, at.Address); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		if v.Pairing != nil {
			v.Pairing(at.Ctx, key)
		}
		g, ok := v.S.device(key, time.Now())
		if !ok {
			if v.stranger(c, at, key, shared, admitted) {
				return
			}
			refuseHolder(c, &xfer.Refusal{Word: RefusedNotPaired, Message: "this device is not paired with that inbox. Pair it: nfltr inbox pair, there, then nfltr-send pair here"})
			return
		}
		id = g.ID
	}
	g, err := v.S.Read(id)
	if err != nil {
		refuseHolder(c, errUnreadable)
		return
	}
	if why := g.Over(time.Now()); why != nil {
		if v.stranger(c, at, key, shared, admitted) {
			return
		}
		refuseHolder(c, why)
		return
	}
	if at.Name == ParkedDoor {
		v.S.Visited(time.Now())
	}
	gate := v.Gate(g, at.Root)
	mc := &meteredConn{Conn: c, gate: gate, free: shared}
	mc.turn = &Turn{began: time.Now(), cut: func() { _ = mc.Reset() }, runs: func() *Turn {
		if tr := mc.tr.Load(); tr != nil {
			return tr.turn
		}
		return nil
	}}
	leave, ok := gate.sessions.Now(GrantSessions, mc.turn)
	if !ok {
		refuseHolder(c, errBusy(g))
		return
	}
	defer leave()
	admitted()
	if m, ok := c.(interface{ Message() bool }); ok && m.Message() {
		v.message(c, at, g, key, gate)
		return
	}
	mc.say = func(t push.Transfer) push.About { return v.about(c, at, key, t, gate) }
	mc.buffer = func(t push.Transfer) { v.buffer(mc, at, key, t, shared, false, func() {}) }
	if !mc.start() {
		refuseHolder(c, errRelaySpent(gate.limit))
		return
	}
	gate.Recv.Session(mc)
}

// about answers t, a look or a paired device's own address: what the grant of
// gate allows, and to a device what this machine is and the key that it sends
// with. An address is kept with that grant alone, and only by a computer.
func (v *GrantServer) about(c net.Conn, at *Serving, key ed25519.PublicKey, t push.Transfer, gate *GrantGate) push.About {
	no := push.About{Message: "this inbox keeps no address of that device"}
	var d inboxgrant.Device
	if t.Back {
		var err error
		_ = c.SetReadDeadline(time.Now().Add(RecvTransferWait))
		if d, err = push.ReadBack(c, t, key); err != nil {
			return no
		}
	}
	a := gate.about()
	if a.Refused != "" || a.Message != "" || key == nil {
		return a
	}
	if a.Kind = v.Kind; v.Kind != inboxgrant.KindComputer {
		if v.Notice != nil && t.Look {
			a.Buffer = v.Notice(key)
		}
		if t.Back {
			return no
		}
		return a
	}
	a.Device = at.Key
	if t.Back {
		if _, err := v.S.Keep(gate.Id, time.Now(), func(g *Grant) {
			if g.Back != "" {
				g.Asks = &Asks{g.Back, g.Door}
			}
			if g.Kind, g.Back, g.Door = inboxgrant.KindOf(d.Kind), d.Back, at.Name; d.Back == "" { // it was switched off there
				g.Door, g.Buffer = "", nil
			} else {
				g.Asks = nil
			}
		}); err != nil {
			return push.About{Message: errUnreadable.Message}
		}
	}
	return a
}

var errUnreadable = &xfer.Refusal{Message: "the inbox cannot read this permission to send: tell its owner"}

// refuseHolder tells a sender why, after the protocol's first words: it is no
// more than a sender of any version reads.
func refuseHolder(c net.Conn, why *xfer.Refusal) {
	_ = c.SetDeadline(time.Now().Add(RecvTransferWait))
	if _, err := io.WriteString(c, push.RecvHello); err != nil {
		return
	}
	t, err := push.ReadTransfer(c)
	if err != nil {
		return
	}
	refuseTransfer(c, t, why)
}

// refuseTransfer is refuseHolder once its transfer t was read.
func refuseTransfer(c net.Conn, t push.Transfer, why *xfer.Refusal) {
	if t.Back {
		_, _ = push.ReadBack(c, t, nil) // else its end is cut before it reads why
	}
	if t.Look || t.Share || t.Back {
		_ = push.WriteAbout(c, push.About{Refused: why.Word, Message: why.Message})
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(io.Discard, io.LimitReader(c, relayMargin)) }()
	if xfer.RefuseWith(c, why) == nil {
		select { // the sender ends the session once it read it
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	_ = c.Close()
	<-done
}

func (v *GrantServer) Gate(g Grant, root string) *GrantGate {
	v.Mu.Lock()
	defer v.Mu.Unlock()
	if x := v.Gates[g.ID]; x != nil && x.root == root {
		return x
	}
	x := &GrantGate{S: v.S, Id: g.ID, label: g.Label(), root: root, limit: g.RelayDay, under: map[string]bool{}}
	var events func(RecvEvent)
	if v.Events != nil {
		events = func(e RecvEvent) { v.Events(g.ID, e) }
	}
	x.Recv = NewReceive("", nil, events, v.Log.ForGrant())
	x.Recv.grant = x
	if v.Gates == nil {
		v.Gates = map[string]*GrantGate{}
	}
	v.Gates[g.ID] = x
	return x
}

// Sweep ends the transfers of grants that ended, and deletes what arrived of
// a transfer that nobody goes on with.
func (v *GrantServer) Sweep(now time.Time, root string) {
	if root == "" {
		return
	}
	for _, g := range v.S.All() {
		why := g.Over(now)
		v.Mu.Lock()
		gate := v.Gates[g.ID]
		v.Mu.Unlock()
		if why != nil && gate != nil {
			gate.Recv.stopWith(why)
			v.endShares(g.ID)
		}
		err := v.S.clear(g, root, now, cmp.Or(v.Known, GrantPart), gate.running)
		if last := v.left[g.ID]; err == nil {
			delete(v.left, g.ID)
		} else if err.Error() != last { // once, not at each look
			v.left[g.ID] = err.Error()
			slog.Default().Warn("inbox: what a sender left cannot be deleted", "grant", g.ID, "err", err)
		}
	}
}

// clear deletes the parts of g's transfers that did not land and that nobody
// goes on with: all of them once g ended, else those of grantPart ago.
// running: a receive of the transfer runs.
// known is how long one that landed is known; an item, until its own time.
func (s Grants) clear(g Grant, root string, now time.Time, known time.Duration, running func(key string) bool) error {
	old := func(k string, t *grantTransfer) bool {
		life := GrantPart
		if t.Landed {
			life = known
		}
		return !running(k) && now.Unix() >= t.Until && (now.Sub(time.Unix(t.At, 0)) > life || !t.Landed && g.Over(now) != nil)
	}
	st, err := s.State(g.ID)
	if err != nil {
		return err
	}
	due := false
	for k, t := range st.Transfers {
		due = due || old(k, t)
	}
	if !due {
		return nil
	}
	unlock, err := s.Lock(g.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if st, err = s.State(g.ID); err != nil {
		return err
	}
	for k, t := range st.Transfers {
		if !old(k, t) {
			continue
		}
		if !t.Landed {
			if err := PlaceOf(root, s.Dir).Drop(g.Folder(), t.Folder); err != nil {
				return err
			}
		}
		delete(st.Transfers, k)
	}
	return s.Write(s.Path(g.ID, ".state"), st)
}

// DoorWord is the last of whether the relay serves a door: it does, or why
// not.
type DoorWord struct {
	Address string `json:"address"` // which: a door is made again with another
	Serves  bool   `json:"serves,omitempty"`
	Error   string `json:"error,omitempty"`
	Lost    string `json:"lost,omitempty"` // its connection to the relay is gone, or does not come up: why. It is made again
}

func (s Grants) Say(name string, w DoorWord) error {
	if a, err := capaddr.Parse(w.Address); err == nil {
		w.Address = hex.EncodeToString(a.RID[:]) // no secret in one more file
	}
	return s.Write(s.Path(name, ".served"), w)
}

func (s Grants) Word(name string, d Door) (w DoorWord) {
	var x DoorWord
	a, err := capaddr.Parse(d.Address)
	if err == nil && ReadJSON(s.Path(name, ".served"), &x) == nil && x.Address == hex.EncodeToString(a.RID[:]) {
		w = x
	}
	return w
}

// Served waits up to d until the relay serves the door, or says why it does
// not.
func (s Grants) Served(name string, d Door, wait time.Duration) error {
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		switch w := s.Word(name, d); {
		case w.Serves:
			return nil
		case w.Error != "":
			return errors.New(w.Error)
		}
		if !time.Now().Before(deadline) {
			return ErrNotServed
		}
	}
}

// GrantGate keeps one grant's limits while its transfers run. What it decides
// it writes down first, under the grant's lock, which nfltr inbox revoke
// takes too.
type GrantGate struct {
	S         Grants
	Id, label string
	root      string
	limit     int64 // relayed bytes a day
	Recv      *RecvService
	sessions  Turns // the open ones
	turns     Turns // the transfers under way

	mu     sync.Mutex
	under  map[string]bool  // the transfers under way
	items  map[string]int64 // those that are items a computer kept, and how long each is known (landItem)
	copies map[string]bool  // of them, those that this computer copies for its own person: no limit of the phone's counts

	meter sync.Mutex
	day   int64
	used  int64 // of day, taken
	ahead int64 // of day, written down
}

func (g *GrantGate) running(key string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.under[key]
}

// already is the answer to a transfer whose files are here: the same receipt
// again, for a sender that never read it.
func (g *GrantGate) already(id [16]byte) (a xfer.Answer, ok bool) {
	st, err := g.S.State(g.Id)
	t := st.Transfers[transferKey(id)]
	gr, gerr := g.S.Read(g.Id)
	if err != nil || gerr != nil || t == nil || !t.Landed && !PlaceOf(g.root, g.S.Dir).Placed(gr.Folder(), t.Folder) {
		return xfer.Answer{}, false
	}
	return xfer.Answer{OK: true, Files: t.Files, Bytes: t.Bytes, Receipt: &xfer.Receipt{ID: receiptID(g.Id, t.Folder), Hash: t.Hash}}, true
}

// taken forgets transfer id when it landed and its files are not all here as
// they arrived: their owner moved, changed or deleted one. Sent again they
// come again, in a folder of their own, for "done" tells the sender that they
// are here. Without its item, or when its note cannot be read, it stays as it
// is.
func (g *GrantGate) taken(id [16]byte) {
	st, err := g.S.State(g.Id)
	key := transferKey(id)
	t := st.Transfers[key]
	gr, gerr := g.S.Read(g.Id)
	if err != nil || gerr != nil || t == nil || !t.Landed || t.Item {
		return
	}
	if !g.Recv.Log.Gone(gr.Folder() + "/" + t.Folder) {
		return
	}
	unlock, err := g.S.Lock(g.Id)
	if err != nil {
		return
	}
	defer unlock()
	if st, err = g.S.State(g.Id); err != nil || st.Transfers[key] == nil || !st.Transfers[key].Landed || st.Transfers[key].Folder != t.Folder {
		return
	}
	delete(st.Transfers, key)
	if err := g.S.Write(g.S.Path(g.Id, ".state"), st); err != nil {
		slog.Default().Warn("inbox: files that were taken out are not noted: sent again they do not come again", "grant", g.Id, "err", err)
	}
}

// about is what a holder is told before it offers anything: the grant's own
// limits, or that it is over, as it is on disk now. Never what is there, how
// much room is left or the owner's name for the grant
// (send/spec/InboxGrant.tla Look).
func (g *GrantGate) about() push.About {
	gr, err := g.S.Read(g.Id)
	if err != nil {
		return push.About{Message: errUnreadable.Message}
	}
	if why := gr.Over(time.Now()); why != nil {
		return push.About{Refused: why.Word, Message: why.Message}
	}
	return push.About{From: g.Recv.Log.Called(), Transfer: gr.Transfer, Expires: gr.Expires}
}

// receiving fills in what the grant asks of the receive of transfer id, and
// where it lands (in).
func (g *GrantGate) receiving(id [16]byte, r *xfer.Receiving, in *Landed) {
	key := transferKey(id)
	gr, _ := g.S.Read(g.Id)
	st, _ := g.S.State(g.Id)
	folder := ""
	if t := st.Transfers[key]; t != nil {
		folder = t.Folder
	} else {
		var b [4]byte
		_, _ = rand.Read(b[:])
		folder = time.Now().UTC().Format("2006-01-02 150405") + " " + hex.EncodeToString(b[:])
	}
	r.Private, r.MaxEntries, r.MaxManifest = true, grantEntries, 64<<20
	r.MaxBytes = 1 << 60 // ask's to say, in the grant's own words
	PlaceOf(g.root, g.S.Dir).Into(r, gr.Folder(), folder, PlaceNote{Sender: g.label, Grant: g.Id, Transfer: key}, in)
	check := r.Check
	r.Check = func(m xfer.Manifest) error {
		if err := check(m); err != nil {
			return err
		}
		return g.ask(key, folder, r.Dir, m)
	}
	r.Landing = g.Landing
}

// ask admits transfer key of m, or refuses it, and sets its space aside: one
// step under the grant's lock (send/spec/InboxGrant.tla Ask).
func (g *GrantGate) ask(key, folder, dir string, m xfer.Manifest) error {
	unlock, err := g.S.Lock(g.Id)
	if err != nil {
		return err
	}
	defer unlock()
	gr, err := g.S.Read(g.Id)
	if err != nil {
		return err
	}
	now := time.Now()
	if why := gr.Over(now); why != nil {
		return why
	}
	g.mu.Lock()
	copied := g.copies[key]
	g.mu.Unlock()
	var bytes int64
	files := 0
	for _, e := range m.Entries {
		if !e.Dir {
			files++
		}
		if bytes += max(e.Size, 0); bytes > gr.Transfer && !copied {
			return &xfer.Refusal{Word: RefusedTooBig, Message: fmt.Sprintf("this is more than %s, the most the inbox takes in one transfer: send it in parts, or ask the owner of the inbox for more", Size(gr.Transfer))}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st, err := g.S.State(g.Id)
	if err != nil {
		return err
	}
	held, err := st.Held(PlaceOf(g.root, g.S.Dir), gr, key)
	if err != nil {
		return err
	}
	set, same, until := spaceOf(m), sameFiles(m), g.items[key]
	if g.twice(st, gr, key, same, until != 0) {
		return errComes
	}
	if copied {
		set = 0 // the space of what others sent to the phone is not the phone's
	} else if held+set > gr.Space {
		return &xfer.Refusal{Word: RefusedFull, Message: "the space the inbox keeps for you is used up: ask its owner to take the files out, or try again later"}
	}
	st.Transfers[key] = &grantTransfer{Folder: folder, Set: set, At: now.Unix(), Files: files, Bytes: bytes, Hash: m.Hash(), Item: until != 0, Until: until, Same: same}
	if err := g.S.Write(g.S.Path(g.Id, ".state"), st); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return err
	}
	g.under[key] = true
	return nil
}

// errComes ends a transfer of files that come, or came, another way: by
// themselves and as an item that a computer kept. Asked again a moment later, its
// sender hears that they are here.
var errComes = &xfer.Refusal{Word: RefusedBusy, Message: "these files come in another way right now: send again in a moment"}

// twice is whether the files that transfer key brings (Same) are here already or
// come in now, where one of the two is an item: a person gets each file once
// (PhoneBuffer.tla Once). What landed is noted as key's too, so that its sender
// is answered. Under g.mu and the grant's lock.
func (g *GrantGate) twice(st grantState, gr Grant, key, same string, item bool) bool {
	for k, t := range st.Transfers {
		if k == key || t.Same != same || !item && !t.Item {
			continue
		}
		if g.under[k] {
			return true
		}
		if !t.Landed && !PlaceOf(g.root, g.S.Dir).Placed(gr.Folder(), t.Folder) || g.Recv.Log.Gone(gr.Folder()+"/"+t.Folder) {
			continue
		}
		n := *t
		n.Landed, n.Item, n.Until = true, item, g.items[key]
		st.Transfers[key] = &n
		if err := g.S.Write(g.S.Path(g.Id, ".state"), st); err != nil {
			slog.Default().Warn("inbox: files that are here already are not noted", "grant", g.Id, "err", err)
		}
		return true
	}
	return false
}

// Landing takes the grant's lock for the moment a transfer's files are put in
// place, when the grant is still good (send/spec/InboxGrant.tla Land).
func (g *GrantGate) Landing() (done func(), err error) {
	unlock, err := g.S.Lock(g.Id)
	if err != nil {
		return nil, err
	}
	gr, err := g.S.Read(g.Id)
	if err == nil {
		if why := gr.Over(time.Now()); why != nil {
			err = why
		}
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// Landed notes that transfer key's files are in place, under the lock landing
// took, and returns the sender's receipt. A note that cannot be written
// changes nothing for the sender: placed finds the files.
func (g *GrantGate) Landed(key string) *xfer.Receipt {
	st, err := g.S.State(g.Id)
	t := st.Transfers[key]
	if err != nil || t == nil {
		return nil
	}
	t.Landed, t.At = true, time.Now().Unix()
	if err := g.S.Write(g.S.Path(g.Id, ".state"), st); err != nil {
		slog.Default().Warn("inbox: a transfer that landed is not noted", "grant", g.Id, "err", err)
	}
	return &xfer.Receipt{ID: receiptID(g.Id, t.Folder), Hash: t.Hash}
}

// ended is the end of transfer id's receive, however it ended.
func (g *GrantGate) ended(id [16]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.under, transferKey(id))
}

func errBusy(g Grant) *xfer.Refusal {
	return &xfer.Refusal{Word: RefusedBusy, Message: fmt.Sprintf("the inbox takes %d transfers at once here, and as many run: try again later", g.Senders)}
}

func errRelaySpent(limit int64) *xfer.Refusal {
	if limit == 0 { // tomorrow is no better
		return &xfer.Refusal{Word: RefusedRelay, Message: "the inbox takes nothing through the relay, and no direct path to it came up from here: run the same command on another network, or ask its owner to allow the relay"}
	}
	return &xfer.Refusal{Word: RefusedRelay, Message: fmt.Sprintf("the inbox takes %s a day through the relay, and today's are used up. What arrived is kept: run the same command tomorrow (after 00:00 UTC), or from a network with a direct path to the inbox", Size(limit))}
}

// margin is the end of the day's relayed bytes: once a sender is told, what it
// has under way still comes.
func (g *GrantGate) margin() int64 { return min(relayMargin, g.limit/8) }

// today makes the counts those of now's day; under g.meter.
func (g *GrantGate) today(now time.Time) {
	d := now.Unix() / 86400
	if g.day == d {
		return
	}
	g.day, g.used, g.ahead = d, 0, 0
	if st, err := g.S.State(g.Id); err != nil {
		g.used = g.limit // unknown: none
	} else if st.Day == d { // what an earlier process set aside may have been taken
		g.used, g.ahead = st.Relayed, st.Relayed
	}
}

// spent is whether the day's relayed bytes are used up but for the margin.
func (g *GrantGate) spent() bool {
	g.meter.Lock()
	defer g.meter.Unlock()
	g.today(time.Now())
	return g.used >= g.limit-g.margin()
}

var errDaySpent = errors.New("the day's relayed bytes are used up")

// Take sets up to n relayed bytes aside and writes them down before they are
// taken (send/spec/InboxGrant.tla Count): how many may be.
func (g *GrantGate) Take(n int64) (int64, error) {
	g.meter.Lock()
	defer g.meter.Unlock()
	g.today(time.Now())
	if n = min(n, g.limit-g.used); n <= 0 {
		return 0, errDaySpent
	}
	if g.used+n > g.ahead {
		ahead := min(max(g.used+n, g.used+relayAhead), g.limit)
		if err := g.write(ahead); err != nil {
			return 0, err
		}
		g.ahead = ahead
	}
	g.used += n
	return n, nil
}

func (g *GrantGate) write(ahead int64) error {
	unlock, err := g.S.Lock(g.Id)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := g.S.State(g.Id)
	if err != nil {
		return err
	}
	st.Day, st.Relayed = g.day, ahead
	return g.S.Write(g.S.Path(g.Id, ".state"), st)
}

// back gives back what take set aside and did not come.
func (g *GrantGate) back(n int64) {
	g.meter.Lock()
	defer g.meter.Unlock()
	g.used = max(g.used-n, 0)
}

// meteredConn counts what comes through the relay against the grant's day.
type meteredConn struct {
	net.Conn
	gate *GrantGate
	tr   atomic.Pointer[recvTransfer]   // the transfer it is a session of, once known
	say  func(push.Transfer) push.About // the answer to one that offers nothing
	// buffer serves one of files that a computer keeps for a phone.
	buffer func(push.Transfer)
	free   bool  // a share's: the relay's free limits bound it, not the grant's day
	turn   *Turn // its place among the grant's sessions (nil: it has none)
}

func (c *meteredConn) relayed() bool {
	if c.free {
		return false
	}
	p, ok := c.Conn.(interface{ Info() nfnet.Info })
	return !ok || p.Info().Path == RelayPath
}

// start is whether the session may begin: with the day used up, only on a
// direct path, which comes a moment after the session.
func (c *meteredConn) start() bool {
	for deadline := time.Now().Add(directWait); c.relayed() && c.gate.spent(); time.Sleep(100 * time.Millisecond) {
		if !time.Now().Before(deadline) {
			return false
		}
	}
	return true
}

func (c *meteredConn) Read(p []byte) (n int, err error) {
	defer func() { c.turn.got(n) }()
	if len(p) == 0 || !c.relayed() {
		return c.Conn.Read(p)
	}
	most, err := c.gate.Take(int64(len(p)))
	if err != nil {
		return 0, err
	}
	n, err = c.Conn.Read(p[:most])
	if left := most - int64(n); left > 0 {
		c.gate.back(left)
	}
	if tr := c.tr.Load(); tr != nil && c.gate.spent() {
		tr.Cancel(errRelaySpent(c.gate.limit))
	}
	return n, err
}

func (c *meteredConn) Reset() error {
	if r, ok := c.Conn.(interface{ Reset() error }); ok {
		return r.Reset()
	}
	return c.Conn.Close()
}
