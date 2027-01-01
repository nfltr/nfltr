// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// Collect is a phone's side of the files that its person's computer kept for it
// (send/spec/PhoneBuffer.tla Fetch to Sign): what a
// run asks and does. The order of what it writes is the model's: the bytes that
// came, then the files in place with the item's name, and only then a receipt.
type Collect struct {
	Dir      string // of what was fetched from this computer and is not in place yet
	To       push.Grant
	Seal     hpke.PrivateKey
	Computer capaddr.Address
	// Ask opens a small message to the computer, and Open a session of its own to
	// fetch item id by, of which left bytes are to come, and what waits beside it.
	Ask  func(ctx context.Context) (push.Conn, error)
	Open func(ctx context.Context, id phonebuffer.ID, left int64) (push.Conn, error)
	// Pass is the phone's Plus pass that a relay may ask for (nil: none), for one item
	// at a time: a session that one was lent for brings no other.
	Pass fetchPass
	// Gate is the grant that the sender of key has here (false: none that is
	// good, and nothing of it is taken).
	Gate func(key ed25519.PublicKey) (*GrantGate, bool)
	// Ends are the senders that this phone ended and the computer was not told of
	// yet; Told runs once it was.
	Ends []SenderEnd
	Told func(SenderEnd)
	// Alone is whether no other run brings item id now, from another computer that
	// has it too, until done (nil: none does).
	Alone func(id phonebuffer.ID) (done func(), ok bool)
	// Leave: this phone is about to drop the computer. Once what waits was fetched
	// the computer is told that it takes nothing more for this phone (Told gets
	// the phone's own key), and what came in meanwhile is fetched too.
	Leave bool
	// Waits is told how many items of each sender still wait there, by its key in
	// hex. all false: the session was cut, and there may be more: n is what was
	// seen there, and got how many of those are here now.
	Waits func(n, got map[string]int, all bool)
	// Terms gets what the computer grants this phone (nil: it takes nothing new),
	// and the key of its address.
	Terms func(f *phonebuffer.Fetch, key ed25519.PublicKey)
	// Fetching is told the bytes of an item that are here, sealed. Its end is
	// told with Stopped.
	Fetching func(id phonebuffer.ID, from ed25519.PublicKey, done, total int64)
	Stopped  func(id phonebuffer.ID)
	// Free and Wrote are a test's (Waiting).
	Free  func(dir string) (int64, bool)
	Wrote func(step string) error
}

// fetchPass is a Collect's side of anoncli.LeavePass (FetchWays).
type fetchPass interface {
	lent() string                             // names the pass that the computer has now ("": none)
	pays(c push.Conn) bool                    // what c carries now goes by a relay with it
	fetched(ctx context.Context, name string) // the item is in place, and its last bytes came by the pass name
	// end is the item's, or that of all: the pass is back where it is not used up. more:
	// another item follows, whose pass is its own.
	end(ctx context.Context, finished, more bool)
}

// SenderEnd ends a sender's authorisations made up to Until (Unix seconds), and
// what waits under them is deleted. Of the phone itself: every sender's, and what
// waits stays.
type SenderEnd struct {
	Sender ed25519.PublicKey `json:"sender"`
	Until  int64             `json:"until"`
}

var errSenderEnded = errors.New("its sender may not send here any more")

// ErrElsewhere is an item that comes from another computer now.
var ErrElsewhere = errors.New("it comes from another computer now")

// ErrNoRoom is a phone with no room for what waits for it: it takes the item
// twice for a moment, sealed and open.
var ErrNoRoom = errors.New("not enough free space for what waits")

// collectTries is how often an item's bytes are fetched from their start again.
const collectTries = 2

func (c *Collect) step(name string) error {
	if c.Wrote != nil {
		return c.Wrote(name)
	}
	return nil
}

func (c *Collect) at(id phonebuffer.ID) string {
	return filepath.Join(c.Dir, hex.EncodeToString(id[:]))
}

// Run asks the computer what waits, and brings all of it here. It asks by a
// small message first, and opens a session with a path of its own only when
// something waits. An item that cannot be taken stays there and is no reason to
// leave the next one: the error is the last one's.
func (c *Collect) Run(ctx context.Context) (err error) {
	r := newRound()
	for {
		var next *toCome
		conn, err := c.Ask(ctx)
		if err == nil {
			next, err = c.ask(ctx, conn, r, nil)
		}
		if err == nil && next == nil {
			return r.last
		}
		if err == nil {
			conn, err = c.Open(ctx, next.id, next.left)
		}
		if err != nil {
			c.ended(ctx, false, false)
			if len(r.got) > 0 && c.Waits != nil {
				c.Waits(r.waits, r.got, false)
			}
			return err
		}
		_, err = c.ask(ctx, conn, r, c.take)
		more := errors.Is(err, errNext)
		c.ended(ctx, err == nil || more && r.done, more)
		if !more {
			return err
		}
	}
}

func (c *Collect) ended(ctx context.Context, finished, more bool) {
	if c.Pass != nil {
		c.Pass.end(ctx, finished, more)
	}
}

// round is what a Run saw of the list, over its sessions.
type round struct {
	after  []byte // the last item that it was done with
	listed map[phonebuffer.ID]bool
	waits  map[string]int // Collect.Waits
	got    map[string]int
	last   error // why the last item that stays there does
	done   bool  // the last item is here, and the computer knows it
}

func newRound() *round {
	return &round{listed: map[phonebuffer.ID]bool{}, waits: map[string]int{}, got: map[string]int{}}
}

// toCome is the first item that waits, and its bytes that are to come (none, where it
// is not taken now, or is here already).
type toCome struct {
	id   phonebuffer.ID
	left int64
}

// errNext ends a session that brought the one item of its pass.
var errNext = errors.New("the next item has a session of its own")

// asking is a session at the computer.
type asking struct {
	push.Conn
	quiet *time.Timer // ends it when the computer is silent for long
}

func (s asking) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if n > 0 && s.quiet != nil {
		s.quiet.Reset(phoneQuiet)
	}
	return n, err
}

func (s asking) question(q phonebuffer.Request) error {
	q.V = 1
	b, err := phonebuffer.Encode(q)
	if err != nil {
		return err
	}
	return push.WriteBuffer(s, b)
}

func (s asking) word(q phonebuffer.Request) (push.BufferWord, error) {
	if err := s.question(q); err != nil {
		return push.BufferWord{}, err
	}
	return push.ReadBufferWord(s)
}

func (s asking) list(after []byte) (phonebuffer.Listed, error) {
	if err := s.question(phonebuffer.Request{Op: phonebuffer.OpList, Item: after}); err != nil {
		return phonebuffer.Listed{}, err
	}
	b, err := push.ReadBuffer(s)
	if err != nil {
		return phonebuffer.Listed{}, err
	}
	return phonebuffer.Decode[phonebuffer.Listed](b)
}

// ask tells the computer on conn, which it closes, the ends that are owed, and
// runs take for each item that waits. take nil: conn is a small message, and it
// returns the first one.
func (c *Collect) ask(ctx context.Context, conn push.Conn, r *round, take func(context.Context, asking, phonebuffer.Listed) (landed bool, err error)) (next *toCome, err error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Reset() })
	quiet := time.AfterFunc(phoneQuiet, func() { _ = conn.Reset() })
	defer func() {
		stop()
		quiet.Stop()
		if err == nil || errors.Is(err, errNext) {
			_ = conn.Close()
		} else {
			_ = conn.Reset()
		}
	}()
	s := asking{conn, quiet}
	if err := c.To.OpenBuffer(s, push.BufferFetch); err != nil {
		return nil, err
	}
	w, err := push.ReadBufferWord(s)
	if errors.Is(err, push.BufferRefusal(push.BufferOff)) {
		c.Terms(nil, nil)
		if c.Waits != nil {
			c.Waits(nil, nil, true)
		}
		if c.Leave {
			c.Told(SenderEnd{Sender: c.own()})
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := c.terms(w); err != nil {
		return nil, err
	}
	for len(c.Ends) > 0 {
		e := c.Ends[0]
		if _, err := s.word(phonebuffer.Request{Op: phonebuffer.OpEnd, Sender: e.Sender, Until: e.Until}); err != nil {
			return nil, err
		}
		c.Ends = c.Ends[1:]
		c.Told(e)
		if take == nil { // two do not fit one: the rest at the next question
			break
		}
	}
	next, err = c.all(ctx, s, r, take)
	if !c.Leave || next != nil || err != nil && !stays(err) {
		return next, err
	}
	e := SenderEnd{Sender: c.own(), Until: time.Now().Unix()}
	if _, err := s.word(phonebuffer.Request{Op: phonebuffer.OpEnd, Sender: e.Sender, Until: e.Until}); err != nil {
		return nil, err
	}
	c.Told(e)
	return c.all(ctx, s, r, take)
}

func (c *Collect) own() ed25519.PublicKey {
	return c.To.Device.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
}

// all runs take for each item that waits after those of r (ask). Once it saw all of
// them r begins anew.
func (c *Collect) all(ctx context.Context, s asking, r *round, take func(context.Context, asking, phonebuffer.Listed) (landed bool, err error)) (next *toCome, err error) {
	whole := false
	defer func() {
		if c.Waits != nil && next == nil && !errors.Is(err, errNext) {
			c.Waits(r.waits, r.got, whole)
		}
		if last := r.last; whole {
			*r = *newRound()
			r.last = last
		}
	}()
	for {
		l, err := s.list(r.after)
		if err != nil {
			return nil, err
		}
		if len(l.Item) == 0 {
			break
		}
		i, id, err := phonebuffer.OpenItem(l.Item)
		if err != nil {
			return nil, err
		}
		if take == nil {
			return &toCome{id, c.left(i, id)}, nil
		}
		if r.listed[id] || len(r.listed) == waitingMost { // it would never end
			return nil, fmt.Errorf("%w: a list that goes on for ever", xfer.ErrProtocol)
		}
		r.listed[id], r.after = true, id[:]
		from := hex.EncodeToString(i.From)
		r.waits[from]++
		alone := c.Pass != nil && c.Pass.lent() != "" // take may use it up
		landed, err := take(ctx, s, l)
		if landed {
			r.got[from]++
		}
		if r.done = err == nil; err != nil {
			r.last = err
			if !stays(err) {
				return nil, err
			}
		}
		if alone {
			return nil, errNext
		}
	}
	whole = true
	for from, n := range r.got {
		if r.waits[from] -= n; r.waits[from] == 0 {
			delete(r.waits, from)
		}
	}
	c.sweep(r.listed)
	return nil, r.last
}

// terms gives the caller what the computer grants.
func (c *Collect) terms(w push.BufferWord) error {
	key := ed25519.PublicKey(w.Key)
	if inboxgrant.CheckSends(c.Computer, key) != nil {
		return phonebuffer.ErrComputer
	}
	if len(w.Grant) == 0 {
		c.Terms(nil, nil)
		return nil
	}
	f, err := phonebuffer.Decode[phonebuffer.Fetch](w.Grant)
	if err != nil {
		return err
	}
	c.Terms(&f, key)
	return nil
}

// left is how many bytes of item i are to come.
func (c *Collect) left(i phonebuffer.Item, id phonebuffer.ID) int64 {
	if gate, ok := c.Gate(i.From); !ok || gate.itemLanded(id) {
		return 0
	}
	if c.Alone != nil {
		done, ok := c.Alone(id)
		if !ok {
			return 0
		}
		done()
	}
	have := int64(0)
	if fi, err := os.Stat(c.at(id)); err == nil && fi.Size() <= i.Size {
		have = fi.Size()
	}
	if !c.fits(i, have) {
		return 0
	}
	return i.Size - have
}

// fits is whether there is room for item i, of which have bytes are here.
func (c *Collect) fits(i phonebuffer.Item, have int64) bool {
	free := c.Free
	if free == nil {
		free = xfer.FreeSpace
	}
	n, known := free(c.Dir)
	return !known || n >= 2*i.Size-have
}

// due names the pass that the last bytes of item id came by ("": none), which counts
// once its files are in place (relaycore/spec/PlusLend.tla Settle). It is written
// beside the bytes before they come: an app that dies has it.
func (c *Collect) due(id phonebuffer.ID) string {
	b, _ := os.ReadFile(c.at(id) + passExt) // #nosec G304 -- in the app's own directory
	return string(b)
}

func (c *Collect) setDue(id phonebuffer.ID, name string) error {
	switch {
	case c.due(id) == name:
		return nil
	case name == "":
		return os.Remove(c.at(id) + passExt)
	}
	return atomicfile.Write(c.at(id)+passExt, []byte(name), 0o600)
}

const passExt = ".pass"

// settle has the pass that is due for item id used up, whose files are in place, and
// then forgets it: an app that dies between the two finds that pass no more.
func (c *Collect) settle(ctx context.Context, id phonebuffer.ID) error {
	name := c.due(id)
	if name == "" || c.Pass == nil {
		return nil
	}
	if err := c.step("settle"); err != nil {
		return err
	}
	c.Pass.fetched(ctx, name)
	if err := c.step("settled"); err != nil {
		return err
	}
	_ = c.setDue(id, "") // still there, it names a pass that is gone
	return nil
}

// itemStays is why an item was not taken now, on a session that goes on.
type itemStays struct{ error }

func (e itemStays) Unwrap() error { return e.error }

func stays(err error) bool { return errors.As(err, new(itemStays)) }

// take brings one item here, puts its files in place, and confirms it. landed: they
// are in place, also when the computer did not hear of it.
func (c *Collect) take(ctx context.Context, s asking, l phonebuffer.Listed) (landed bool, err error) {
	i, id, err := phonebuffer.OpenItem(l.Item)
	if err != nil {
		return false, err
	}
	if !i.To.Equal(c.own()) {
		return false, itemStays{phonebuffer.ErrNotYours}
	}
	gate, ok := c.Gate(i.From)
	if !ok {
		return false, itemStays{errSenderEnded}
	}
	key, err := i.Unseal(c.Seal)
	if err != nil {
		return false, itemStays{err}
	}
	if c.Alone != nil {
		done, ok := c.Alone(id)
		if !ok { // the other run has it
			return false, itemStays{ErrElsewhere}
		}
		defer done()
	}
	if !gate.itemLanded(id) {
		if err := c.bring(ctx, s, gate, i, id, key, l.Ends); err != nil {
			return false, err
		}
	} else {
		if err := gate.settled(); err != nil {
			return false, itemStays{err}
		}
		traceBuffer("Land", id, "") // before this phone was killed, or by the other way
	}
	if err := c.settle(ctx, id); err != nil {
		return true, err
	}
	if err := c.step("sign"); err != nil {
		return true, err
	}
	r, err := phonebuffer.SignReceipt(c.To.Device, l.Item, i.Size, [32]byte(i.Hash), i.Keep, time.Now())
	if err != nil {
		return true, itemStays{err}
	}
	traceBuffer("Sign", id, "")
	q := phonebuffer.Request{Op: phonebuffer.OpConfirm, Item: id[:], Receipt: r}
	if i.Keep {
		q.Key = key[:]
	}
	_ = os.Remove(c.at(id)) // its files are in place
	_, err = s.word(q)
	if errors.As(err, new(push.BufferRefusal)) { // it is still listed the next time, or its time was over
		return true, itemStays{err}
	}
	return true, err
}

// bring fetches item i, from the first byte that is not here, checks all of it,
// and puts its files in place.
func (c *Collect) bring(ctx context.Context, s asking, gate *GrantGate, i phonebuffer.Item, id phonebuffer.ID, key [phonebuffer.KeySize]byte, ends int64) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return itemStays{err}
	}
	f, err := os.OpenFile(c.at(id), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- in the app's own directory
	if err != nil {
		return itemStays{err}
	}
	defer f.Close() //nolint:errcheck // a part that is lost is fetched again
	if c.Stopped != nil {
		defer c.Stopped(id)
	}
	for try := 1; ; try++ {
		if err := c.fetch(ctx, s, f, i, id); err != nil {
			return err
		}
		x, err := phonebuffer.OpenContents(key, f, i.Size)
		var hash [32]byte
		if err == nil {
			hash, err = x.Check()
		}
		if err == nil && !bytes.Equal(hash[:], i.Hash) {
			err = phonebuffer.ErrPart
		}
		if err == nil {
			traceBuffer("Whole", id, "")
			if err := c.step("land"); err != nil {
				return err
			}
			// Known for as long as the computer may list it.
			if err := landItem(ctx, gate, id, x, max(ends, i.Expires)+int64(GrantPart/time.Second), false); err != nil {
				if ctx.Err() != nil {
					return err
				}
				return itemStays{err}
			}
			traceBuffer("Land", id, "")
			return nil
		}
		// Not what its sender sealed: a crash left bytes that were never synced, or
		// the computer changed some. All of it comes again, once.
		if terr := f.Truncate(0); terr != nil || try == collectTries {
			return itemStays{errors.Join(err, terr)}
		}
	}
}

func (c *Collect) fetch(ctx context.Context, s asking, f *os.File, i phonebuffer.Item, id phonebuffer.ID) error {
	have, err := f.Seek(0, io.SeekEnd)
	if err == nil && have > i.Size {
		have, err = 0, f.Truncate(0)
	}
	if err != nil {
		return itemStays{err}
	}
	if !c.fits(i, have) {
		return itemStays{ErrNoRoom}
	}
	tell := func() {
		if c.Fetching != nil {
			c.Fetching(id, i.From, have, i.Size)
		}
	}
	tell()
	if have == i.Size {
		return nil
	}
	pays := func() error { // another path may have it by now
		if c.Pass == nil {
			return nil
		}
		name := ""
		if c.Pass.pays(s.Conn) {
			name = c.Pass.lent()
		}
		return c.setDue(id, name)
	}
	if err := pays(); err != nil {
		return itemStays{err}
	}
	w, err := s.word(phonebuffer.Request{Op: phonebuffer.OpFetch, Item: id[:], From: have})
	if errors.As(err, new(push.BufferRefusal)) {
		traceBuffer("Forget", id, "")
		_ = f.Truncate(0)
		return itemStays{err}
	}
	if err != nil {
		return err
	}
	if w.Have != i.Size {
		return fmt.Errorf("%w: another size than the item's", xfer.ErrProtocol)
	}
	traceBuffer("Fetch", id, "")
	b := make([]byte, waitingChunk)
	for told := time.Now(); have < i.Size; {
		n, err := s.Read(b[:min(int64(len(b)), i.Size-have)])
		if n > 0 {
			if serr := c.step("bytes"); serr != nil {
				return serr
			}
			if _, werr := f.WriteAt(b[:n], have); werr != nil {
				return werr // the rest of the bytes is on its way: this session ends
			}
			have += int64(n)
			if time.Since(told) >= recvProgress {
				if _, ok := c.Gate(i.From); !ok {
					return errSenderEnded // the rest of the bytes is on its way: this session ends
				}
				if perr := pays(); perr != nil {
					return perr
				}
				told = time.Now()
				tell()
			}
		}
		if err != nil && have < i.Size {
			return err
		}
	}
	tell()
	return pays()
}

// sweep deletes what was fetched of items that the computer does not list any
// more (PhoneBuffer.tla Forget).
func (c *Collect) sweep(listed map[phonebuffer.ID]bool) {
	es, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, e := range es {
		b, err := hex.DecodeString(strings.TrimSuffix(e.Name(), passExt))
		if err != nil || len(b) != len(phonebuffer.ID{}) || listed[phonebuffer.ID(b)] {
			continue
		}
		traceBuffer("Forget", phonebuffer.ID(b), "")
		_ = os.Remove(filepath.Join(c.Dir, e.Name()))
	}
	_ = atomicfile.SyncDir(c.Dir)
}

// FetchWays are a phone's ways to its computer: one for each item that a pass of the
// phone's brings, and one for all others. Its methods are Collect's Ask, Open and Pass.
type FetchWays struct {
	To        push.Grant
	RelayOnly bool // no address of this phone is sent
	// Lends runs before a pass of the context's (anoncli.WithPasses) is lent for item
	// id: it is used up if the item comes by the relay. It returns at once.
	Lends func(id phonebuffer.ID)

	way  *anoncli.BufferWay
	pass *anoncli.LeavePass
}

func (w *FetchWays) at(ctx context.Context) (*anoncli.BufferWay, error) {
	if w.way != nil {
		return w.way, nil
	}
	pass := anoncli.NewLeavePass(ctx, "")
	way, err := anoncli.NewBufferWay(ctx, w.To, nil, pass, w.RelayOnly)
	if err != nil {
		return nil, err
	}
	w.way, w.pass = way, pass
	return way, nil
}

func (w *FetchWays) Ask(ctx context.Context) (push.Conn, error) {
	way, err := w.at(ctx)
	if err != nil {
		return nil, err
	}
	return way.Ask(ctx)
}

func (w *FetchWays) Open(ctx context.Context, id phonebuffer.ID, left int64) (push.Conn, error) {
	way, err := w.at(ctx)
	if err != nil {
		return nil, err
	}
	w.pass.For("fetch/"+transferKey(itemTransfer(id)), func() {
		if left > 0 { // else it brings nothing, and is not used up
			w.Lends(id)
		}
	})
	return way.Open(ctx, left)
}

func (w *FetchWays) lent() string { return w.pass.Lent() }

func (w *FetchWays) pays(c push.Conn) bool { return w.way.Pays(c) }

func (w *FetchWays) fetched(ctx context.Context, name string) { w.pass.Fetched(ctx, w.way, name) }

func (w *FetchWays) end(ctx context.Context, finished, more bool) {
	if w.way == nil {
		return
	}
	w.pass.End(finished)
	if over := w.way.Close(); more { // the computer ends a share as it opens the next one: this one's word first
		select {
		case <-over:
		case <-ctx.Done():
		}
	}
	w.way, w.pass = nil, nil
}
