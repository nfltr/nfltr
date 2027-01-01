// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nfltr/blake3"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// The files that this computer keeps for its person's phones until Ferryit opens
// there (send/spec/PhoneBuffer.tla): what a sender
// leaves, sealed to the phone, and what ends it. Each item is a directory of the
// store, named by the item:
//
//	envelope  as its sender signed it
//	sealed    its bytes, as far as they came; nothing here can read them
//	state     itemState: replaced whole and synced before anybody is told
//
// An item with no state is a part, which its sender goes on with. The state is
// what counts: the bytes go after it says that the item is gone, and a server
// that starts again finishes that (Sweep).

const (
	waitingMost  = 10_000           // items of one phone, those that ended too: each keeps its envelope until its time
	waitingOwn   = 1000             // of them from one sender
	waitingComes = 4                // that come in at once, for one phone, and half of them from one sender
	waitingQuiet = 2 * time.Minute  // how long a sender's session may take for waitingChunk
	waitingWord  = time.Minute      // and for a word to it
	phoneQuiet   = 10 * time.Minute // and a phone's: it checks and puts away what it fetched
	waitingSweep = time.Minute      // between two sweeps
	waitingChunk = 256 << 10        // read and written at once
	waitingSpace = MaxSpace         // for one phone, in all
	askedMost    = 16               // questions of one sender about its items in askedEach
	askedEach    = time.Hour
	askedTakes   = 250 * time.Millisecond // each answer to one: how long looking took says nothing
	endedKeep    = 366 * 24 * time.Hour   // an end is kept as long as any authorisation from before it
	freeMargin   = int64(2 << 30)         // of the disk that no item may use, and no copy of one
	settingName  = "phones"               // the switch's file
	settingExt   = ".setting"
)

// ForPhones is the inbox's one switch for it.
type ForPhones struct {
	On   bool `json:"on"`
	Keep bool `json:"keep,omitempty"` // a copy that this computer can read is kept of what a phone collected
	Days int  `json:"days,omitempty"` // how long an item waits (0: PhoneDays)
}

// PhoneDays is how long an item waits when nothing else was said, and
// PhoneDaysMost the most that may be.
const (
	PhoneDays     = 30
	PhoneDaysMost = 90
)

// ErrPhoneDays is a number of days that is not allowed.
var ErrPhoneDays = errors.New("files wait for a phone for 1 to " + strconv.Itoa(PhoneDaysMost) + " days")

// ForPhones reads the switch: off when nothing was said, or it cannot be read.
func (s Grants) ForPhones() (f ForPhones) {
	if ReadJSON(s.Path(settingName, settingExt), &f) != nil {
		f = ForPhones{}
	}
	f.Days = cmp.Or(f.Days, PhoneDays)
	return f
}

// SetForPhones sets the switch. What waits stays, also when it goes off: the
// phone still fetches it.
func (s Grants) SetForPhones(f ForPhones) error {
	if f.Days = cmp.Or(f.Days, PhoneDays); f.Days < 1 || f.Days > PhoneDaysMost {
		return ErrPhoneDays
	}
	unlock, err := s.Lock("grants")
	if err != nil {
		return err
	}
	defer unlock()
	return s.Write(s.Path(settingName, settingExt), f)
}

// itemState is what became of a whole item.
type itemState struct {
	At      int64  `json:"at"`             // when it was whole and on the disk
	Ends    int64  `json:"ends"`           // when it stops waiting (phonebuffer.Fetch.Ends)
	Made    int64  `json:"made"`           // when its authorisation was made (phonebuffer.Deposit.Made)
	Gone    string `json:"gone,omitempty"` // why it does not wait any more: goneReceipt, goneTime, goneSender
	Receipt []byte `json:"receipt,omitempty"`
}

const (
	goneReceipt = "receipt"
	goneTime    = "time"
	goneSender  = "sender" // the phone removed its sender
)

// Waiting is the store, of the one process that serves the inbox.
type Waiting struct {
	S Grants
	// Now, Free, and Wrote are a test's: the clock, the disk's room, and a moment
	// before each write to the disk (its error stops the server there, as a crash
	// would).
	Now   func() time.Time
	Free  func(dir string) (int64, bool)
	Wrote func(step string) error

	mu      sync.Mutex
	coming  map[phonebuffer.ID]*comes
	copying map[phonebuffer.ID]bool
	swept   time.Time
	asked   map[string]asks // by phone and sender
}

// asks are the questions of a sender since a moment.
type asks struct {
	since time.Time
	n     int
}

// comes is an item whose bytes come in now.
type comes struct {
	to   ed25519.PublicKey
	from ed25519.PublicKey
	stop context.CancelFunc
	over chan struct{}
}

func (w *Waiting) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Waiting) step(name string) error {
	if w.Wrote != nil {
		return w.Wrote(name)
	}
	return nil
}

func (w *Waiting) root() string { return filepath.Join(w.S.Dir, "waiting") }

func (w *Waiting) dir(id phonebuffer.ID) string {
	return filepath.Join(w.root(), hex.EncodeToString(id[:]))
}

func (w *Waiting) at(id phonebuffer.ID, name string) string {
	return filepath.Join(w.dir(id), name)
}

// kept is one item of the store.
type kept struct {
	id       phonebuffer.ID
	envelope []byte
	item     phonebuffer.Item
	state    itemState // At 0: a part
}

func (k kept) waits(now time.Time) bool {
	return k.state.At != 0 && k.state.Gone == "" && now.Unix() < k.state.Ends
}

// takes is what k uses of the disk while it waits, or comes.
func (k kept) takes() int64 {
	if k.state.Gone != "" {
		return 0
	}
	return OnDisk(k.item.Size) + 3*Block
}

func (w *Waiting) read(id phonebuffer.ID) (k kept, ok bool, err error) {
	b, err := os.ReadFile(w.at(id, "envelope")) // #nosec G304 -- beside this user's config
	if errors.Is(err, fs.ErrNotExist) {
		return k, false, nil
	}
	if err != nil {
		return k, false, err
	}
	k.envelope = b
	if k.item, k.id, err = phonebuffer.OpenItem(b); err != nil || k.id != id {
		return k, false, errors.Join(err, errors.New("an item's envelope is damaged"))
	}
	if err := ReadJSON(w.at(id, "state"), &k.state); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return k, false, err // never taken for a part: a part is deleted
	}
	return k, true, nil
}

// all are the items for the phone of key (nil: every phone's), by their names.
func (w *Waiting) all(key ed25519.PublicKey) (ks []kept) {
	for k := range w.after(nil) {
		if key == nil || k.item.To.Equal(key) {
			ks = append(ks, k)
		}
	}
	return ks
}

// after are the items whose names come after id, in their order.
func (w *Waiting) after(id []byte) iter.Seq[kept] {
	return func(yield func(kept) bool) {
		es, _ := os.ReadDir(w.root()) // by their names
		for _, e := range es {
			b, err := hex.DecodeString(e.Name())
			if err != nil || len(b) != len(phonebuffer.ID{}) || bytes.Compare(b, id) <= 0 {
				continue
			}
			if k, ok, err := w.read(phonebuffer.ID(b)); ok && err == nil && !yield(k) {
				return
			}
		}
	}
}

func (w *Waiting) save(id phonebuffer.ID, st itemState) error {
	if err := w.step("state"); err != nil {
		return err
	}
	return w.S.Write(w.at(id, "state"), st)
}

// drop deletes the directory of id.
func (w *Waiting) drop(id phonebuffer.ID) error {
	if err := w.step("drop"); err != nil {
		return err
	}
	return os.RemoveAll(w.dir(id))
}

// Fetches are the grants to fetch. An nfltr from before them takes none of
// these files for a grant (Grants.Read).
func (s Grants) fetches() (gs []phonebuffer.Fetch) {
	es, _ := os.ReadDir(s.Dir)
	for _, e := range es {
		id, ok := strings.CutSuffix(e.Name(), ".grant")
		if !ok || !IsGrantID(id) {
			continue
		}
		b, err := os.ReadFile(s.Path(id, ".grant")) // #nosec G304 -- beside this user's config
		if err != nil {
			continue
		}
		if g, err := phonebuffer.Decode[phonebuffer.Fetch](b); err == nil && g.ID == id {
			gs = append(gs, g)
		}
	}
	return gs
}

// fetch is the grant to fetch of the paired phone of g, as the switch is now;
// it is made at the phone's first question. ok false: it has none.
func (w *Waiting) fetch(g Grant) (f phonebuffer.Fetch, ok bool, err error) {
	have, want, ok := w.wanted(g)
	if !ok || reflect.DeepEqual(have, want) {
		return have, ok, nil
	}
	unlock, err := w.S.Lock("grants")
	if err != nil {
		return f, false, err
	}
	defer unlock()
	if have, want, ok = w.wanted(g); !ok || reflect.DeepEqual(have, want) { // made meanwhile
		return have, ok, nil
	}
	if want.ID == "" {
		want.ID, want.Made = w.S.next(), w.now().Unix()
	}
	b, err := phonebuffer.Encode(want)
	if err != nil {
		return f, false, err
	}
	return want, true, atomicfile.Write(w.S.Path(want.ID, ".grant"), b, 0o600)
}

// wanted is the grant to fetch that the phone of g has, and what it is to be.
func (w *Waiting) wanted(g Grant) (have, want phonebuffer.Fetch, ok bool) {
	set := w.S.ForPhones()
	for _, x := range w.S.fetches() {
		if x.Device.Equal(g.Device) && x.Revoked == 0 {
			have, ok = x, true
		}
	}
	if !ok && !set.On {
		return have, want, false
	}
	want = have
	want.Type, want.Holder, want.Name, want.Device = phonebuffer.TypeFetch, HolderDevice, g.Name, g.Device
	want.Expires, want.Space = g.Expires, waitingSpace
	if set.On {
		want.Hold, want.Keep = int64(set.Days)*86400, set.Keep
	}
	return have, want, true
}

// endedAt is when the phone last ended each sender's authorisations, by the
// sender's key in hex.
func (w *Waiting) endedAt(phone ed25519.PublicKey) (ends map[string]int64, err error) {
	err = ReadJSON(w.endsPath(phone), &ends)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if ends == nil {
		ends = map[string]int64{}
	}
	return ends, err
}

func (w *Waiting) endsPath(phone ed25519.PublicKey) string {
	return w.S.Path("ended-"+hex.EncodeToString(phone), ".phone")
}

// authorised is the authorisation b of the sender that proved key, at the door
// whose address and key are at's, and the pairing of the phone that signed it.
// It reads everything again each time: an end counts from the moment that it is
// written.
func (w *Waiting) authorised(b []byte, key ed25519.PublicKey, at *Serving) (d phonebuffer.Deposit, phone Grant, why string) {
	if !w.S.ForPhones().On {
		return d, phone, push.BufferOff
	}
	now := w.now()
	if d, phone, why = w.signed(b); why != "" {
		return d, phone, why
	}
	if !d.Sender.Equal(key) || d.CheckComputer(at.Key) != nil {
		return d, phone, push.BufferOther
	}
	if now.Unix() >= d.Expires {
		return d, phone, push.BufferOver
	}
	ends, err := w.endedAt(d.Phone)
	if err != nil { // unknown: it takes nothing
		return d, phone, push.BufferBusy
	}
	if d.Made <= max(ends[hex.EncodeToString(d.Sender)], ends[hex.EncodeToString(d.Phone)]) {
		return d, phone, push.BufferEnded
	}
	return d, phone, ""
}

// signed is the authorisation b of a phone that is paired here, and its pairing.
func (w *Waiting) signed(b []byte) (d phonebuffer.Deposit, phone Grant, why string) {
	now := w.now()
	for _, f := range w.S.fetches() {
		d, err := phonebuffer.OpenDeposit(b, f.Device)
		if err != nil || f.Revoked != 0 {
			continue
		}
		if g, ok := w.S.device(f.Device, now); ok && g.Over(now) == nil {
			return d, g, ""
		}
		why = push.BufferEnded // the phone is not paired any more
	}
	return d, phone, cmp.Or(why, push.BufferOther)
}

// Asked answers a sender, which proved key, on session c that push.BufferHello
// began: what became of the items that it left here for a phone
// (PhoneBuffer.tla Answer). First a word, why not or none, and then the States.
// Every answer takes as long.
func (w *Waiting) Asked(ctx context.Context, c bufferConn, at *Serving, key ed25519.PublicKey) error {
	_ = c.SetReadDeadline(time.Now().Add(RecvTransferWait))
	auth, err := push.ReadBuffer(c)
	if err != nil {
		return err
	}
	b, err := push.ReadBuffer(c)
	if err != nil {
		return err
	}
	q, err := phonebuffer.Decode[phonebuffer.Asked](b)
	if err != nil {
		return err
	}
	said := time.NewTimer(askedTakes)
	defer said.Stop()
	is, why, err := w.states(auth, key, at, q)
	if err != nil {
		why = push.BufferBusy
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-said.C:
	}
	_ = c.SetWriteDeadline(time.Now().Add(waitingWord))
	if werr := push.WriteBufferWord(c, push.BufferWord{No: why}); why != "" || werr != nil {
		return errors.Join(err, werr)
	}
	if b, err = phonebuffer.Encode(is); err != nil {
		return err
	}
	return push.WriteBuffer(c, b)
}

// states are the answers to q, asked under the authorisation auth. One that is
// over for new items, or whose computer takes none now, is good for a question,
// and so is one from before the phone dropped this computer: what waits still
// comes.
func (w *Waiting) states(auth []byte, key ed25519.PublicKey, at *Serving, q phonebuffer.Asked) (is phonebuffer.States, why string, err error) {
	d, _, why := w.signed(auth)
	if why != "" {
		return is, why, nil
	}
	switch err := d.Asks(key, w.now()); {
	case errors.Is(err, phonebuffer.ErrOver):
		return is, push.BufferOver, nil
	case err != nil || d.CheckComputer(at.Key) != nil:
		return is, push.BufferOther, nil
	}
	if !w.mayAsk(d) {
		return is, push.BufferBusy, nil
	}
	for _, id := range q.Items { // a part that comes in may become whole: its session ends, and then it cannot
		w.mu.Lock()
		c := w.coming[phonebuffer.ID(id)]
		w.mu.Unlock()
		if c != nil && c.from.Equal(key) {
			c.stop()
			<-c.over
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ends, err := w.endedAt(d.Phone)
	if err != nil {
		return is, "", err
	}
	if d.Made <= ends[hex.EncodeToString(d.Sender)] {
		return is, push.BufferEnded, nil
	}
	is.V = 1
	for _, id := range q.Items {
		s, err := w.state(phonebuffer.ID(id), d)
		if err != nil {
			return is, "", err
		}
		is.Items = append(is.Items, s)
	}
	return is, "", nil
}

// state is what became of item id, for the sender of d: of an item that is not
// its own no more than of one that never was.
func (w *Waiting) state(id phonebuffer.ID, d phonebuffer.Deposit) (phonebuffer.State, error) {
	gone := phonebuffer.State{State: phonebuffer.StateGone}
	k, ok, err := w.read(id)
	switch {
	case !d.Of(k.item):
		return gone, nil // also of one that cannot be read
	case err != nil || !ok:
		return gone, err
	case k.waits(w.now()):
		traceBuffer("AnswerWaits", id, w.S.Dir)
		return phonebuffer.State{State: phonebuffer.StateWaits, Ends: k.state.Ends}, nil
	case k.state.Gone == goneReceipt && w.now().Unix() < k.state.Ends:
		traceBuffer("AnswerFetched", id, w.S.Dir)
		return phonebuffer.State{State: phonebuffer.StateFetched, Receipt: k.state.Receipt}, nil
	}
	traceBuffer("AnswerGone", id, w.S.Dir)
	return gone, nil
}

// mayAsk counts a question of d's sender, and is whether it may ask it. It is
// counted over all authorisations of the phone for that sender.
func (w *Waiting) mayAsk(d phonebuffer.Deposit) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	maps.DeleteFunc(w.asked, func(_ string, a asks) bool { return now.Sub(a.since) >= askedEach })
	if w.asked == nil {
		w.asked = map[string]asks{}
	}
	who := string(d.Phone) + string(d.Sender)
	a, ok := w.asked[who]
	if !ok {
		a.since = now
	}
	a.n++
	w.asked[who] = a
	return a.n <= askedMost
}

// known is what a sender that offers id again is told, when the item is here or
// was.
func (w *Waiting) known(id phonebuffer.ID) (word push.BufferWord, ok bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, ok, err := w.read(id)
	if err != nil || !ok || k.state.At == 0 {
		return word, false, err
	}
	switch {
	case k.state.Gone == goneReceipt:
		return push.BufferWord{Receipt: k.state.Receipt}, true, nil
	case k.state.Gone == goneSender:
		return push.BufferWord{No: push.BufferEnded}, true, nil
	case !k.waits(w.now()):
		return push.BufferWord{No: push.BufferOver}, true, nil
	}
	if ends, err := w.endedAt(k.item.To); err != nil {
		return word, false, err
	} else if k.state.Made <= ends[hex.EncodeToString(k.item.To)] { // the phone dropped this computer
		return push.BufferWord{No: push.BufferEnded}, true, nil
	}
	if g, ok := w.S.device(k.item.To, w.now()); !ok || g.Over(w.now()) != nil { // nobody can fetch it now
		return push.BufferWord{No: push.BufferEnded}, true, nil
	}
	traceBuffer("Say", id, w.S.Dir)
	return push.BufferWord{Here: true, Ends: k.state.Ends}, true, nil
}

// begin sets the space of item i aside for its sender and makes its place:
// first the envelope, by which its sender goes on with it. An earlier session
// of the same item ends. whole: that one, or the phone, was done with it.
func (w *Waiting) begin(ctx context.Context, d phonebuffer.Deposit, envelope []byte, i phonebuffer.Item, id phonebuffer.ID) (_ context.Context, end func(), whole bool, why string, err error) {
	for {
		w.mu.Lock()
		c := w.coming[id]
		if c == nil {
			break
		}
		w.mu.Unlock()
		c.stop()
		<-c.over
	}
	defer w.mu.Unlock()
	if k, _, err := w.read(id); err != nil || k.state.At != 0 {
		return nil, nil, err == nil, "", err
	}
	n, mine, busy, own := 0, 0, 0, 0
	for _, c := range w.coming {
		if c.to.Equal(d.Phone) {
			busy++
			if c.from.Equal(d.Sender) {
				own++
			}
		}
	}
	if busy >= waitingComes || own >= waitingComes/2 {
		return nil, nil, false, push.BufferBusy, nil
	}
	takes := kept{item: i}.takes()
	its, all := takes, takes
	for _, k := range w.all(d.Phone) {
		if n++; k.id == id {
			continue
		}
		all += k.takes()
		if k.item.From.Equal(d.Sender) {
			its += k.takes()
			mine++
		}
	}
	// The authorisation's limits are of the sealed bytes; blocks are the disk's.
	if its-takes+i.Size > d.Space || all > waitingSpace || n >= waitingMost || mine >= waitingOwn {
		return nil, nil, false, push.BufferFull, nil
	}
	if _, err := os.Stat(w.at(id, "envelope")); err != nil {
		if err := w.step("envelope"); err != nil {
			return nil, nil, false, "", err
		}
		if err := os.MkdirAll(w.dir(id), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
			return nil, nil, false, whyFull(err), err
		}
		if err := errors.Join(atomicfile.SyncDir(w.S.Dir), atomicfile.SyncDir(w.root()), atomicfile.Write(w.at(id, "envelope"), envelope, 0o600)); err != nil {
			return nil, nil, false, whyFull(err), err
		}
	}
	if w.coming == nil {
		w.coming = map[phonebuffer.ID]*comes{}
	}
	ctx, stop := context.WithCancel(ctx)
	c := &comes{to: d.Phone, from: d.Sender, stop: stop, over: make(chan struct{})}
	w.coming[id] = c
	return ctx, func() {
		stop()
		w.mu.Lock()
		delete(w.coming, id)
		w.mu.Unlock()
		close(c.over)
	}, false, "", nil
}

func whyFull(err error) string {
	if xfer.DiskFull(err) || errors.Is(err, syscall.EDQUOT) {
		return push.BufferFull
	}
	return ""
}

// room is whether need more bytes fit on the disk.
func (w *Waiting) room(need int64) bool {
	free := w.Free
	if free == nil {
		free = xfer.FreeSpace
	}
	n, known := free(w.S.Dir)
	return !known || n-freeMargin >= need
}

// bufferConn is a session at the store. Reset tells the other end nothing.
type bufferConn interface {
	io.ReadWriter
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// shareAsk answers a sender that asks for a share to leave left bytes for phone
// through. An error is a question that did not read.
type shareAsk func(phone Grant, d phonebuffer.Deposit, left int64) (push.BufferWord, error)

// Deposit takes an item on session c, which push.BufferHello began, from the
// sender that proved key. meter is c counted against the pairing of the phone,
// or why it cannot be. share, for a small message, opens a share for a sender
// with no direct path.
func (w *Waiting) Deposit(ctx context.Context, c bufferConn, at *Serving, key ed25519.PublicKey, meter func(phone Grant) (bufferConn, string), share shareAsk) error {
	say := func(word push.BufferWord) error {
		_ = c.SetWriteDeadline(time.Now().Add(waitingWord))
		return push.WriteBufferWord(c, word)
	}
	no := func(why string) error { return say(push.BufferWord{No: why}) }
	_ = c.SetReadDeadline(time.Now().Add(RecvTransferWait))
	auth, err := push.ReadBuffer(c)
	if err != nil {
		return err
	}
	if share != nil {
		left, err := push.ReadBufferSize(c)
		if err != nil {
			return err
		}
		d, phone, why := w.authorised(auth, key, at)
		if why == "" && left > d.Transfer {
			why = push.BufferTooBig
		}
		if why != "" {
			return no(why)
		}
		word, err := share(phone, d, left)
		if err != nil {
			return err
		}
		return say(word)
	}
	envelope, err := push.ReadBuffer(c)
	if err != nil {
		return err
	}
	i, id, err := phonebuffer.OpenItem(envelope)
	if err != nil || !i.From.Equal(key) {
		return no(push.BufferOther)
	}
	if word, ok, err := w.known(id); ok || err != nil {
		if err != nil {
			return errors.Join(err, no(push.BufferBusy))
		}
		return say(word)
	}
	d, phone, why := w.authorised(auth, key, at)
	if why == "" {
		why = whyNotTaken(d.Takes(key, i, w.now()))
	}
	if why == "" {
		var mc bufferConn
		if mc, why = meter(phone); why == "" {
			c = mc
		}
	}
	if why != "" {
		return no(why)
	}
	ctx, end, whole, why, err := w.begin(ctx, d, envelope, i, id)
	if why != "" {
		return no(why)
	}
	if err != nil {
		return errors.Join(err, no(push.BufferBusy))
	}
	if whole {
		word, _, err := w.known(id)
		if err != nil {
			return errors.Join(err, no(push.BufferBusy))
		}
		return say(word)
	}
	defer end()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) }) // a newer session has it, or the server ends
	defer stop()
	why, err = w.take(ctx, c, id, i, say)
	if why != "" || err != nil {
		traceBuffer("Drop", id, w.S.Dir) // to the model a part is nothing yet
		if why == push.BufferFull {      // what came would only keep the disk full
			err = errors.Join(err, w.drop(id))
		}
		if why != "" {
			return errors.Join(err, no(why))
		}
		return err
	}
	if why, err = w.land(id, i, auth, key, at); why != "" || err != nil {
		if why == "" {
			why = push.BufferBusy
		}
		return errors.Join(err, no(why))
	}
	word, _, err := w.known(id)
	if err != nil {
		return err
	}
	return say(word)
}

func whyNotTaken(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, phonebuffer.ErrOver):
		return push.BufferOver
	case errors.Is(err, phonebuffer.ErrTooBig):
		return push.BufferTooBig
	}
	return push.BufferOther
}

// take brings the item's bytes to the disk, from the first that is not there,
// and returns once all of them are synced and are what the envelope says.
func (w *Waiting) take(ctx context.Context, c bufferConn, id phonebuffer.ID, i phonebuffer.Item, say func(push.BufferWord) error) (why string, err error) {
	f, err := os.OpenFile(w.at(id, "sealed"), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- beside this user's config
	if err != nil {
		return whyFull(err), err
	}
	defer f.Close() //nolint:errcheck // synced below
	have, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", err
	}
	if have > i.Size { // not of this item
		if have, err = 0, f.Truncate(0); err != nil {
			return "", err
		}
	}
	copied := int64(0) // what a copy takes while the sealed bytes are there too
	if i.Keep {
		copied = i.Size
	}
	if !w.room(i.Size - have + copied) {
		return push.BufferFull, nil
	}
	if i.Keep {
		traceBuffer("Told", id, w.S.Dir)
	}
	traceBuffer("Put", id, w.S.Dir)
	if err := say(push.BufferWord{Have: have}); err != nil {
		return "", err
	}
	b, told := make([]byte, waitingChunk), time.Now()
	for next := have; have < i.Size; {
		if have >= next {
			_ = c.SetReadDeadline(time.Now().Add(waitingQuiet))
			next = have + waitingChunk
		}
		if ctx.Err() != nil { // its end may have set the deadline before this did
			return "", ctx.Err()
		}
		n, err := c.Read(b[:min(int64(len(b)), i.Size-have)])
		if n > 0 {
			if serr := w.step("bytes"); serr != nil {
				return "", serr
			}
			if _, werr := f.WriteAt(b[:n], have); werr != nil {
				return whyFull(werr), werr
			}
			have += int64(n)
		}
		if err != nil && have < i.Size {
			return "", err
		}
		if time.Since(told) >= recvProgress {
			told = time.Now()
			if !w.room(i.Size - have + copied) { // others came in too, or it filled up otherwise
				return push.BufferFull, nil
			}
			if err := say(push.BufferWord{Have: have}); err != nil {
				return "", err
			}
		}
	}
	_ = c.SetReadDeadline(time.Time{})
	h := blake3.New(32, nil)
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, i.Size)); err != nil {
		return "", err
	}
	if !bytes.Equal(h.Sum(nil), i.Hash) { // a crash left bytes that were never synced, or the sender lied
		return push.BufferAgain, f.Truncate(0)
	}
	if err := w.step("sync"); err != nil {
		return "", err
	}
	if err := errors.Join(f.Sync(), atomicfile.SyncDir(filepath.Dir(f.Name()))); err != nil {
		return whyFull(err), err
	}
	return "", nil
}

// land makes a whole item one that waits, if its sender may still leave it:
// under the lock that ends a pairing, and the one that an end is written under
// (PhoneBuffer.tla Sync).
func (w *Waiting) land(id phonebuffer.ID, i phonebuffer.Item, auth []byte, key ed25519.PublicKey, at *Serving) (why string, err error) {
	_, phone, why := w.authorised(auth, key, at)
	if why == "" {
		unlock, err := w.S.Lock(phone.ID)
		if err != nil {
			return "", err
		}
		defer unlock()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	d, phone, why := w.authorised(auth, key, at)
	if why == "" {
		why = whyNotTaken(d.Takes(key, i, w.now()))
	}
	if why != "" {
		traceBuffer("Drop", id, w.S.Dir)
		return why, w.drop(id)
	}
	now := w.now()
	f, ok, err := w.fetch(phone)
	if err != nil || !ok {
		return push.BufferBusy, err
	}
	if err := w.save(id, itemState{At: now.Unix(), Ends: f.Ends(i, now), Made: d.Made}); err != nil {
		return whyFull(err), err
	}
	traceBuffer("Sync", id, w.S.Dir)
	return "", nil
}

// Phone answers the questions of the paired phone of g on session c.
// putCopy lands a readable copy (nil: none is made).
func (w *Waiting) Phone(ctx context.Context, c bufferConn, at *Serving, g Grant, putCopy func(context.Context, phonebuffer.ID, *phonebuffer.Contents) error) error {
	f, ok, err := w.fetch(g)
	if err != nil {
		return errors.Join(err, push.WriteBufferWord(c, push.BufferWord{No: push.BufferBusy}))
	}
	if !ok {
		return push.WriteBufferWord(c, push.BufferWord{No: push.BufferOff})
	}
	first := push.BufferWord{Key: at.Key}
	if w.S.ForPhones().On {
		if first.Grant, err = phonebuffer.Encode(f); err != nil {
			return err
		}
	}
	if err := push.WriteBufferWord(c, first); err != nil {
		return err
	}
	for {
		_ = c.SetDeadline(time.Now().Add(phoneQuiet))
		b, err := push.ReadBuffer(c)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		q, err := phonebuffer.Decode[phonebuffer.Request](b)
		if err != nil {
			return err
		}
		if g, err = w.S.Read(g.ID); err != nil || g.Over(w.now()) != nil { // as it is now
			return errors.Join(err, push.WriteBufferWord(c, push.BufferWord{No: push.BufferEnded}))
		}
		if err := w.answer(ctx, c, f, g.Device, q, putCopy); err != nil {
			return err
		}
	}
}

func (w *Waiting) answer(ctx context.Context, c bufferConn, f phonebuffer.Fetch, key ed25519.PublicKey, q phonebuffer.Request, putCopy func(context.Context, phonebuffer.ID, *phonebuffer.Contents) error) error {
	word := func(why string, err error) error {
		if err != nil && why == "" {
			why = push.BufferBusy
		}
		_ = c.SetWriteDeadline(time.Now().Add(waitingWord)) // a copy may have taken long
		return errors.Join(err, push.WriteBufferWord(c, push.BufferWord{No: why}))
	}
	switch q.Op {
	case phonebuffer.OpList:
		l := phonebuffer.Listed{V: 1}
		for k := range w.after(q.Item) {
			if k.waits(w.now()) && f.May(key, k.item, w.now()) == nil {
				l.Item, l.Ends = k.envelope, k.state.Ends
				break
			}
		}
		b, err := phonebuffer.Encode(l)
		if err != nil {
			return err
		}
		return push.WriteBuffer(c, b)
	case phonebuffer.OpEnd:
		return word("", w.end(key, q))
	}
	k, ok, err := w.read(phonebuffer.ID(q.Item))
	switch {
	case err != nil:
		return word("", err)
	case !ok || k.state.At == 0 || f.May(key, k.item, w.now()) != nil:
		return word(push.BufferGone, nil)
	case q.Op == phonebuffer.OpFetch:
		return w.give(ctx, c, k, q.From)
	}
	return word(w.confirm(ctx, k, q, putCopy))
}

// end writes that the phone ended a sender, and deletes what waits from it under
// an authorisation from before that (PhoneBuffer.tla End, Remove): the phone takes
// none of it any more. Of the phone's own key: it dropped this computer, which
// takes nothing for it under any authorisation from before, and keeps what waits
// until its time.
func (w *Waiting) end(phone ed25519.PublicKey, q phonebuffer.Request) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	ends, err := w.endedAt(phone)
	if err != nil {
		return err
	}
	for s, until := range ends {
		if w.now().Sub(time.Unix(until, 0)) > endedKeep {
			delete(ends, s)
		}
	}
	s := hex.EncodeToString(q.Sender)
	ends[s] = max(ends[s], q.Until)
	if err := w.step("ends"); err != nil {
		return err
	}
	if err := w.S.Write(w.endsPath(phone), ends); err != nil {
		return err
	}
	for _, c := range w.coming { // it asks again, and hears it
		if c.to.Equal(phone) && (c.from.Equal(q.Sender) || phone.Equal(q.Sender)) {
			c.stop()
		}
	}
	var errs []error
	for _, k := range w.all(phone) {
		if !k.item.From.Equal(q.Sender) && !phone.Equal(q.Sender) {
			continue
		}
		traceBuffer("End", k.id, w.S.Dir)
		if phone.Equal(q.Sender) || k.state.At == 0 || k.state.Gone != "" || k.state.Made > q.Until || w.copying[k.id] {
			continue
		}
		st := k.state
		st.Gone = goneSender
		if err := w.save(k.id, st); err != nil {
			errs = append(errs, err) // it is asked again
			continue
		}
		traceBuffer("Remove", k.id, w.S.Dir)
		errs = append(errs, w.forget(k.id))
	}
	return errors.Join(errs...)
}

// give sends k's bytes from off on, as long as it waits.
func (w *Waiting) give(ctx context.Context, c bufferConn, k kept, off int64) error {
	if !k.waits(w.now()) || off > k.item.Size {
		return push.WriteBufferWord(c, push.BufferWord{No: push.BufferGone})
	}
	f, err := os.Open(w.at(k.id, "sealed")) // #nosec G304 -- beside this user's config
	if err != nil {
		return errors.Join(err, push.WriteBufferWord(c, push.BufferWord{No: push.BufferGone}))
	}
	defer f.Close() //nolint:errcheck // read only
	if err := push.WriteBufferWord(c, push.BufferWord{Have: k.item.Size}); err != nil {
		return err
	}
	b := make([]byte, waitingChunk)
	for off < k.item.Size {
		if ctx.Err() != nil || !k.waits(w.now()) {
			return errors.New("the item's time is over") // the phone reads a cut, and then that it is gone
		}
		n, err := f.ReadAt(b[:min(int64(len(b)), k.item.Size-off)], off)
		if n == 0 {
			return err
		}
		_ = c.SetWriteDeadline(time.Now().Add(waitingQuiet))
		if _, err := c.Write(b[:n]); err != nil {
			return err
		}
		off += int64(n)
	}
	return nil
}

// confirm takes the phone's receipt for k: the item goes, and first a readable
// copy is made when the phone released it (PhoneBuffer.tla Confirm, CopySync,
// Swap).
func (w *Waiting) confirm(ctx context.Context, k kept, q phonebuffer.Request, putCopy func(context.Context, phonebuffer.ID, *phonebuffer.Contents) error) (why string, err error) {
	r, err := phonebuffer.OpenReceipt(q.Receipt, k.envelope)
	if err != nil {
		return push.BufferOther, nil //nolint:nilerr // it is told
	}
	w.mu.Lock()
	now, ok, err := w.read(k.id)
	switch {
	case err != nil:
		w.mu.Unlock()
		return "", err
	case ok && now.state.Gone == goneReceipt:
		w.mu.Unlock()
		return "", nil // its answer was lost
	case !ok || now.state.Gone != "":
		w.mu.Unlock()
		return push.BufferGone, nil
	case w.copying[k.id]:
		w.mu.Unlock()
		return push.BufferBusy, nil
	}
	if w.copying == nil {
		w.copying = map[phonebuffer.ID]bool{}
	}
	w.copying[k.id] = true // its time does not end it now
	w.mu.Unlock()
	defer func() { w.mu.Lock(); defer w.mu.Unlock(); delete(w.copying, k.id) }()
	if r.Kept {
		traceBuffer("Confirm", k.id, w.S.Dir)
		if putCopy == nil {
			return push.BufferOther, nil
		}
		if err := w.copy(ctx, k, [phonebuffer.KeySize]byte(q.Key), putCopy); err != nil {
			traceBuffer("CopyLost", k.id, w.S.Dir)
			if errors.Is(err, phonebuffer.ErrPart) || errors.Is(err, phonebuffer.ErrContents) {
				return push.BufferOther, nil // another key than the item's
			}
			no, _ := errors.AsType[*xfer.Refusal](err)
			if whyFull(err) != "" || errors.As(err, new(*xfer.NoSpaceError)) || no != nil && no.Word == RefusedFull {
				return push.BufferFull, err
			}
			return "", err
		}
		traceBuffer("CopySync", k.id, w.S.Dir)
	}
	st := now.state
	st.Gone, st.Receipt = goneReceipt, q.Receipt
	if err := w.save(k.id, st); err != nil {
		return whyFull(err), err
	}
	if r.Kept {
		traceBuffer("Swap", k.id, w.S.Dir)
	} else {
		traceBuffer("Confirm", k.id, w.S.Dir)
	}
	return "", w.forget(k.id)
}

// copy makes the readable copy: it returns once that is on the disk.
func (w *Waiting) copy(ctx context.Context, k kept, key [phonebuffer.KeySize]byte, putCopy func(context.Context, phonebuffer.ID, *phonebuffer.Contents) error) error {
	f, err := os.Open(w.at(k.id, "sealed")) // #nosec G304 -- beside this user's config
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read only
	c, err := phonebuffer.OpenContents(key, f, k.item.Size)
	if err != nil {
		return err
	}
	if err := w.step("copy"); err != nil {
		return err
	}
	return putCopy(ctx, k.id, c)
}

// forget deletes the bytes of an item whose state says that it is gone.
func (w *Waiting) forget(id phonebuffer.ID) error {
	if err := w.step("forget"); err != nil {
		return err
	}
	if err := os.Remove(w.at(id, "sealed")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Sweep ends the items whose time is over, deletes parts that nobody goes on
// with, and finishes what a server that was killed had begun.
func (w *Waiting) Sweep() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if !w.swept.IsZero() && now.Sub(w.swept) < waitingSweep {
		return nil
	}
	w.swept = now
	var errs []error
	for _, k := range w.all(nil) {
		if w.coming[k.id] != nil || w.copying[k.id] {
			continue
		}
		over := now.Unix() >= k.item.Expires
		switch {
		case k.state.At == 0:
			fi, err := os.Stat(w.at(k.id, "sealed"))
			if err != nil {
				fi, err = os.Stat(w.at(k.id, "envelope"))
			}
			if over || err == nil && now.Sub(fi.ModTime()) > GrantPart {
				traceBuffer("Drop", k.id, w.S.Dir)
				errs = append(errs, w.drop(k.id))
			}
		case k.state.Gone == "" && now.Unix() >= k.state.Ends:
			st := k.state
			st.Gone = goneTime
			if err := w.save(k.id, st); err != nil {
				errs = append(errs, err)
				continue
			}
			traceBuffer("Expire", k.id, w.S.Dir)
			errs = append(errs, w.forget(k.id))
		case k.state.Gone != "" && now.Unix() >= k.state.Ends:
			if k.state.Gone == goneReceipt {
				traceBuffer("Shed", k.id, w.S.Dir)
			}
			errs = append(errs, w.drop(k.id))
		case k.state.Gone != "":
			errs = append(errs, w.forget(k.id))
		}
	}
	return errors.Join(errs...)
}

// NoRoomForPhones is whether the disk has too little left for the smallest item:
// senders are refused (push.BufferFull) until there is room. What waits, and every
// copy, stays.
func (s Grants) NoRoomForPhones() bool { return !(&Waiting{S: s}).room(0) }

// PhonesFloor is what must stay free on the disk for an item to be taken.
const PhonesFloor = freeMargin

// WaitingFor is what waits here for each phone, for the inbox's owner.
type WaitingFor struct {
	Name  string `json:"name"`
	Items int    `json:"items"`
	Bytes int64  `json:"bytes"` // sealed

	Device ed25519.PublicKey `json:"-"`
}

// Waits lists what waits, by phone. No name of a file is known here.
func (s Grants) Waits(now time.Time) (out []WaitingFor) {
	w := &Waiting{S: s}
	for _, f := range s.fetches() {
		n := WaitingFor{Name: f.Name, Device: f.Device}
		for _, k := range w.all(f.Device) {
			if k.waits(now) {
				n.Items++
				n.Bytes += k.item.Size
			}
		}
		if n.Items > 0 {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b WaitingFor) int { return strings.Compare(a.Name, b.Name) })
	return out
}
