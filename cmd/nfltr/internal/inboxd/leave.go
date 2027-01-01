// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/phonebuffer"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// LeftItem is what a sender keeps of an item that it leaves, or left, for a
// phone at its person's computer: a secret of the sender. With it a cut deposit
// goes on, and the same files sent again are the same item.
type LeftItem struct {
	Envelope []byte `json:"envelope"`
	Key      []byte `json:"key"`
	Nonce    []byte `json:"nonce"`

	// What is asked of it later (asked.go): the computers that it went to, and when
	// the phone signed that it has it (Unix seconds; 0: this device did not hear so).
	At   []LeftAt `json:"at,omitempty"`
	Done int64    `json:"done,omitempty"`
	// What is what a list calls it (nil: the caller keeps its own list).
	What *LeftWhat `json:"what,omitempty"`
}

// LeftAt is a computer that was given an item's bytes, or some of them.
type LeftAt struct {
	Address string `json:"address"`
	Deposit []byte `json:"deposit"`         // the phone's word for it
	Ends    int64  `json:"ends,omitempty"`  // it said that it has the item until then (0: it did not say so)
	Gone    bool   `json:"gone,omitempty"`  // it does not have it any more
	Asked   int64  `json:"asked,omitempty"` // when it was last asked, Unix seconds
	Tries   int64  `json:"tries"`           // how often the item went there: an answer from before the last is void
	// Pass: its last bytes went there by a relay with a Plus pass, which counts once
	// this device knows that the item is there (relaycore/spec/PlusLend.tla).
	Pass bool `json:"pass,omitempty"`
}

// LeftWhat is an item as its sender's list shows it.
type LeftWhat struct {
	Time  int64  `json:"time"` // when it was left, Unix seconds
	To    string `json:"to"`   // the phone's name
	Name  string `json:"name"` // the first file's
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
}

// goes notes that the item goes to the computer of the phone's word signed, or, with
// ends, that it is there: what that said of it before is void. pass is LeftAt.Pass.
func (l *LeftItem) goes(address string, signed []byte, ends int64, pass bool) {
	at := LeftAt{Address: address}
	l.At = slices.Clone(l.At)
	i := slices.IndexFunc(l.At, func(a LeftAt) bool { return a.Address == address })
	if i < 0 {
		i, l.At = len(l.At), append(l.At, at)
	}
	at = l.At[i]
	at.Deposit, at.Ends, at.Gone, at.Tries, at.Pass = signed, max(at.Ends, ends), false, at.Tries+1, pass
	l.At[i] = at
}

// paysAt is LeftAt.Pass of the computer at address.
func (l *LeftItem) paysAt(address string) bool {
	return slices.ContainsFunc(l.At, func(a LeftAt) bool { return a.Address == address && a.Pass })
}

// Ends is when nothing knows the item any more (Unix seconds; 0: it is none).
func (l LeftItem) Ends() int64 {
	i, _, err := phonebuffer.OpenItem(l.Envelope)
	if err != nil {
		return 0
	}
	return i.Expires
}

const (
	leftName = "left"
	leftMost = 64 // items that a sender goes on with, or asks for again
)

// LeftItem is what this device kept of the item that transfer key was left as
// (nil: nothing). They are beside the grants, in a file of this user's.
func (s Grants) LeftItem(key string) *LeftItem {
	l, ok := s.lefts()[key]
	if !ok || l.Ends() == 0 {
		return nil
	}
	return &l
}

func (s Grants) lefts() (all map[string]LeftItem) {
	if ReadJSON(s.Path(leftName, ".json"), &all) != nil {
		return nil
	}
	return all
}

// KeepLeft keeps l for transfer key (nil: it forgets it), and no item whose time
// is over.
func (s Grants) KeepLeft(key string, l *LeftItem) error {
	return s.changeLeft(func(all map[string]LeftItem) {
		delete(all, key)
		if l != nil {
			for len(all) >= leftMost {
				keys := slices.Collect(maps.Keys(all))
				delete(all, slices.MinFunc(keys, func(a, b string) int { return cmp.Compare(all[a].Ends(), all[b].Ends()) }))
			}
			all[key] = *l
		}
	})
}

// changeLeft writes what f makes of all that is kept, but for the items whose time
// is over.
func (s Grants) changeLeft(f func(all map[string]LeftItem)) error {
	unlock, err := s.Lock(leftName)
	if err != nil {
		return err
	}
	defer unlock()
	all := map[string]LeftItem{}
	if err := ReadJSON(s.Path(leftName, ".json"), &all); err != nil && !errors.Is(err, fs.ErrNotExist) {
		all = map[string]LeftItem{} // damaged: what it knew is only sent as new items
	}
	now := time.Now().Unix()
	maps.DeleteFunc(all, func(_ string, l LeftItem) bool { return l.Ends() <= now })
	f(all)
	return s.Write(s.Path(leftName, ".json"), all)
}

// Leave leaves files for a phone at one of the computers that the phone's notice
// names, sealed to the phone.
type Leave struct {
	Notice []byte // the phone's word (phonebuffer.Notice)
	Phone  ed25519.PublicKey
	From   ed25519.PrivateKey // the key that the phone knows this sender by
	Src    *xfer.Source
	// Kept is what was kept of an earlier try for these files as an item of which a
	// computer keeps a copy, or none (nil: nothing), and Keep keeps it, before a
	// byte goes; Keep of nil forgets it.
	Kept func(copied bool) *LeftItem
	Keep func(copied bool, l *LeftItem) error
	// Open opens a session to the computer of d, for left bytes at most. signed is
	// the phone's word for it.
	Open func(ctx context.Context, d phonebuffer.Deposit, signed []byte, left int64) (push.Conn, error)
	// Never are the computers, by their address, that take none of these files: it
	// asks none of them, and adds those that say so. true: nor any other.
	Never map[string]bool
	What  *LeftWhat // LeftItem's
	// Progress gets the item's bytes that are there, and all.
	Progress func(done, total int64)
	// Here says that the phone is open now: the send goes straight to it, unless
	// most of the item is at the computer already (nil: it never does).
	Here <-chan struct{}
	// Pass is the Plus pass that a relay may ask for (nil: none).
	Pass leavePass
	// Patience is how long it tries while no computer is reached (0: leaveWait).
	Patience time.Duration
}

// leavePass is a Leave's side of anoncli.LeavePass, by a computer's address.
type leavePass interface {
	pays(address string, c push.Conn) bool // what c carries now goes by a relay with a pass
	used(address string)                   // the item is there, and its last bytes went so
	free(address string)                   // that computer takes nothing now: another may have the pass
}

// Left is how a Leave ended: the item waits there until Ends, at a computer that
// then keeps a Copy it can open or none, or the phone Has it already.
type Left struct {
	Ends int64
	Copy bool
	Has  bool
}

// errNoItem is with why the files are no item: no computer is asked then.
var errNoItem = errors.New("the files cannot be sealed")

// ErrPhoneHere ends a Leave because the phone is open.
var ErrPhoneHere = errors.New("the phone is open now")

const (
	leaveWait   = 20 * time.Second // while no computer answers at all
	leaveOutage = 2 * time.Minute  // once one did
	leaveNext   = 3 * time.Second  // until the next computer is asked beside one that did not answer
	leaveMost   = grantEntries     // files and folders: what the phone's receive takes
)

// NoticeOf are the computers that notice lets own leave files at now, for phone,
// which signed it (nil: none).
func NoticeOf(notice []byte, phone, own ed25519.PublicKey, now time.Time) []phonebuffer.Deposit {
	_, all, err := phonebuffer.OpenNotice(notice, phone, own)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(all, func(d phonebuffer.Deposit) bool { return now.Unix() >= d.Expires })
}

// Copies is whether one of them keeps a copy that it can open.
func Copies(all []phonebuffer.Deposit) bool {
	return slices.ContainsFunc(all, func(d phonebuffer.Deposit) bool { return d.Keep })
}

// keeper is a computer that a Leave asks.
type keeper struct {
	phonebuffer.Deposit
	signed []byte
	no     error // it takes none of it now
	again  int
}

// leaving are the files as an item: one for the computers that keep a copy, and
// one for those that do not.
type leaving struct {
	*phonebuffer.Sealed
	envelope []byte
	item     *LeftItem // as it is kept
	fresh    bool      // made now
}

// Run leaves the item at one of the computers, and goes on over cuts: they are
// asked in the phone's order, the next one as soon as one refuses or is not
// reached, or beside one that is slow. A push.BufferRefusal is a computer's word;
// push.ErrNoBuffer one from before this.
func (l *Leave) Run(ctx context.Context) (Left, error) {
	own := l.From.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
	signed, all, _ := phonebuffer.OpenNotice(l.Notice, l.Phone, own)
	var ks []*keeper
	for i, d := range all {
		if _, never := l.Never[d.Address]; !never && time.Now().Unix() < d.Expires {
			ks = append(ks, &keeper{Deposit: d, signed: signed[i]})
		}
	}
	if len(ks) == 0 {
		return Left{}, push.BufferRefusal(push.BufferOver)
	}
	if len(l.Src.Manifest.Entries) > leaveMost {
		return Left{}, push.BufferRefusal(push.BufferTooBig)
	}
	files, from, done := itemsOf(l.Src)
	defer done()
	items := map[bool]*leaving{}
	item := func(k *keeper) (it *leaving, err error) {
		if it = items[k.Keep]; it == nil {
			it, err = l.item(k.Deposit, files, from)
			items[k.Keep] = it
		}
		return it, err
	}
	defer func() {
		for _, k := range ks {
			l.never(k)
		}
	}()
	last, began := time.Now(), false
	for try := 1; ; try++ {
		open := slices.DeleteFunc(slices.Clone(ks), func(k *keeper) bool { return k.no != nil })
		if len(open) == 0 {
			return Left{}, ks[len(ks)-1].no
		}
		k, got, err := l.offer(ctx, open, item)
		if err == nil {
			if got.Has { // sent once more, they are a new item
				_ = l.Keep(k.Keep, nil)
			}
			return got, nil
		}
		if ctx.Err() != nil || errors.Is(err, errNoItem) || errors.Is(err, ErrPhoneHere) || errors.Is(err, phonebuffer.ErrChanged) {
			return Left{}, err
		}
		if k != nil { // it answered: it is the first to be asked again
			last, began, try = time.Now(), true, 1
			ks = append([]*keeper{k}, slices.DeleteFunc(ks, func(o *keeper) bool { return o == k })...)
		}
		// An earlier item ended there, or was for other terms: these files are a new one.
		anew := map[bool]phonebuffer.Deposit{}
		for _, o := range open {
			if no, _ := errors.AsType[push.BufferRefusal](o.no); (no == push.BufferOver || no == push.BufferOther) && !items[o.Keep].fresh {
				o.no, anew[o.Keep] = nil, o.Deposit
			}
		}
		for copied, d := range anew {
			if items[copied], err = l.seal(d, files, from); err != nil {
				return Left{}, err
			}
		}
		if len(anew) > 0 || !slices.ContainsFunc(ks, func(k *keeper) bool { return k.no == nil }) {
			continue // the next, at once
		}
		wait := cmp.Or(l.Patience, leaveWait)
		if began {
			wait = max(wait, leaveOutage)
		}
		if time.Since(last) >= wait {
			return Left{}, err
		}
		select {
		case <-ctx.Done():
			return Left{}, ctx.Err()
		case <-l.Here:
			return Left{}, ErrPhoneHere
		case <-time.After(time.Duration(min(try, 5)) * time.Second):
		}
	}
}

// never notes a computer that takes none of these files, whatever is sent later.
func (l *Leave) never(k *keeper) {
	no, refused := errors.AsType[push.BufferRefusal](k.no)
	switch {
	case l.Never == nil:
	case errors.Is(k.no, push.ErrNoBuffer), no == push.BufferOff, no == push.BufferEnded, no == push.BufferOver, no == push.BufferOther:
		l.Never[k.Address] = true
	case refused && no != push.BufferFull && no != push.BufferBusy && no != push.BufferAgain && no != anoncli.InboxPassDown && no != anoncli.InboxPassRefused:
		l.Never[k.Address] = false
	}
}

// item is these files as an item for d and those that do the same with a copy:
// the one of an earlier try, when nothing in it changed.
func (l *Leave) item(d phonebuffer.Deposit, files []phonebuffer.File, from []io.ReaderAt) (*leaving, error) {
	kept := l.Kept(d.Keep)
	if kept == nil {
		return l.seal(d, files, from)
	}
	s, err := reseal(*kept, files, from)
	switch {
	case err == nil:
		return &leaving{Sealed: s, envelope: kept.Envelope, item: kept}, nil
	case errors.Is(err, phonebuffer.ErrChanged), errors.Is(err, phonebuffer.ErrRecord), errors.Is(err, phonebuffer.ErrSignature):
		return l.seal(d, files, from)
	}
	return nil, err
}

// seal makes these files an item, and keeps what goes on with it.
func (l *Leave) seal(d phonebuffer.Deposit, files []phonebuffer.File, from []io.ReaderAt) (*leaving, error) {
	s, err := phonebuffer.Seal(files, from)
	if err != nil {
		return nil, err
	}
	envelope, err := phonebuffer.NewItem(l.From, d, s.Size, s.Hash, time.Now(), s.Key)
	switch {
	case errors.Is(err, phonebuffer.ErrTooBig):
		return nil, push.BufferRefusal(push.BufferTooBig)
	case errors.Is(err, phonebuffer.ErrOver):
		return nil, push.BufferRefusal(push.BufferOver)
	case err != nil:
		return nil, err
	}
	item := &LeftItem{Envelope: envelope, Key: s.Key[:], Nonce: s.Nonce[:], What: l.What}
	return &leaving{s, envelope, item, true}, l.Keep(d.Keep, item)
}

func reseal(k LeftItem, files []phonebuffer.File, from []io.ReaderAt) (*phonebuffer.Sealed, error) {
	if len(k.Key) != phonebuffer.KeySize || len(k.Nonce) != phonebuffer.NonceSize {
		return nil, phonebuffer.ErrRecord
	}
	return phonebuffer.Reseal(k.Envelope, [phonebuffer.KeySize]byte(k.Key), [phonebuffer.NonceSize]byte(k.Nonce), files, from)
}

// answer is what a computer said first, on a session that goes on.
type answer struct {
	k     *keeper
	it    *leaving
	c     push.Conn
	w     push.BufferWord
	alive func()
	end   func() // of the session
	err   error
}

// offer has one of ks take the item: the first that answers. k is that one (nil:
// none answered), and an error with it is a cut. What each refused is in its no.
func (l *Leave) offer(ctx context.Context, ks []*keeper, item func(*keeper) (*leaving, error)) (k *keeper, got Left, err error) {
	a, err := l.first(ctx, ks, item)
	if err != nil {
		return nil, got, err
	}
	defer a.end()
	got, err = l.give(a)
	got.Copy = a.k.Keep
	if no, refused := errors.AsType[push.BufferRefusal](err); no == push.BufferAgain && a.k.again < 2 {
		a.k.again++
	} else if refused {
		a.k.no = err
		l.free(a.k)
	}
	return a.k, got, err
}

// first asks each of ks, the next one when one refused or was not reached, or is
// slow, and is the first that takes the item or has it.
func (l *Leave) first(ctx context.Context, ks []*keeper, item func(*keeper) (*leaving, error)) (*answer, error) {
	said := make(chan *answer, len(ks))
	stops := map[*keeper]context.CancelFunc{}
	out := 0
	var none error // no item could be made
	ask := func() {
		if len(stops) < len(ks) && none == nil {
			k := ks[len(stops)]
			it, err := item(k)
			if err != nil {
				none = errors.Join(errNoItem, err)
				return
			}
			ctx, stop := context.WithCancel(ctx)
			stops[k] = stop
			out++
			go func() { said <- l.ask(ctx, k, it) }()
		}
	}
	leave := func(but *keeper) {
		for k, stop := range stops {
			if k != but {
				stop()
			}
		}
		for range out {
			if a := <-said; a.err == nil {
				_ = a.c.Reset()
				a.end()
			}
		}
	}
	ask()
	next := time.NewTicker(leaveNext)
	defer next.Stop()
	var err error
	for out > 0 {
		select {
		case a := <-said:
			out--
			if a.err == nil {
				leave(a.k)
				return a, nil
			}
			err = a.err
			if errors.As(err, new(push.BufferRefusal)) || errors.Is(err, push.ErrNoBuffer) || push.Final(err) {
				a.k.no = err
			}
			l.free(a.k)
			ask()
		case <-next.C:
			ask()
		case <-l.Here:
			leave(nil)
			return nil, ErrPhoneHere
		}
	}
	leave(nil)
	return nil, cmp.Or(none, err)
}

func (l *Leave) free(k *keeper) {
	if l.Pass != nil {
		l.Pass.free(k.Address)
	}
}

// ask shows the item to the computer k, and hears what it has of it.
func (l *Leave) ask(ctx context.Context, k *keeper, it *leaving) *answer {
	a := &answer{k: k, it: it}
	a.c, a.err = l.Open(ctx, k.Deposit, k.signed, it.Size)
	if a.err != nil {
		return a
	}
	c := a.c
	stop := context.AfterFunc(ctx, func() { _ = c.Reset() })
	slow := time.AfterFunc(RecvTransferWait, func() { _ = c.Reset() })
	a.alive = func() { slow.Reset(phoneQuiet) }
	a.end = func() { slow.Stop(); stop() }
	at, _ := capaddr.Parse(k.Address) // never fails: the deposit is good
	a.err = push.Grant{Address: at, Device: l.From}.OpenBuffer(c, push.BufferPut)
	if a.err == nil {
		a.err = errors.Join(push.WriteBuffer(c, k.signed), push.WriteBuffer(c, it.envelope))
	}
	if a.err == nil {
		a.w, a.err = push.ReadBufferWord(c)
	}
	if a.err != nil {
		a.end()
		_ = c.Reset()
		return a
	}
	a.alive()
	return a
}

// give sends what the computer does not have yet, and hears its last word.
func (l *Leave) give(a *answer) (got Left, err error) {
	defer func() {
		if err == nil {
			_ = a.c.Close()
		} else {
			_ = a.c.Reset()
		}
	}()
	w, it := a.w, a.it
	due := it.item.paysAt(a.k.Address) // from a try whose answer was lost, or that was cut
	if !w.Here && w.Receipt == nil {
		if w.Have > it.Size {
			return got, xfer.ErrProtocol
		}
		moves := w.Have < it.Size
		if moves {
			due = l.pays(a)
		}
		if err := l.goes(a, 0, due); err != nil { // its last word may be lost
			return got, err
		}
		w, err = l.bytes(a.c, it.Sealed, w.Have, a.alive, func() {
			if now := l.pays(a); moves && now != due { // another path has it
				due = now
				_ = l.keepPays(a, due)
			}
		})
		if err != nil {
			return got, err
		}
	}
	switch {
	case w.Receipt != nil: // believed only when the phone signed it for this item
		if _, err := phonebuffer.OpenReceipt(w.Receipt, it.envelope); err != nil {
			return got, err
		}
		return Left{Has: true}, l.settle(a, due)
	case w.Here:
		if err := l.goes(a, w.Ends, due); err != nil {
			return got, err
		}
		return Left{Ends: w.Ends}, l.settle(a, due)
	}
	return got, xfer.ErrProtocol
}

func (l *Leave) pays(a *answer) bool { return l.Pass != nil && l.Pass.pays(a.k.Address, a.c) }

// settle has the pass of an item that is there used up, where one is due. That none
// is any more, at either computer, is written down first: an app that dies between
// the two, or sends the same files again, pays no second one.
func (l *Leave) settle(a *answer, due bool) error {
	if !due {
		return nil
	}
	for _, copied := range []bool{false, true} {
		if i := l.Kept(copied); i != nil && slices.ContainsFunc(i.At, func(at LeftAt) bool { return at.Pass }) {
			next := *i
			next.At = slices.Clone(i.At)
			for n := range next.At {
				next.At[n].Pass = false
			}
			if err := l.Keep(copied, &next); err != nil {
				return err
			}
		}
	}
	if l.Pass != nil {
		l.Pass.used(a.k.Address)
	}
	return nil
}

// keepPays keeps LeftAt.Pass of the item of a at its computer.
func (l *Leave) keepPays(a *answer, due bool) error {
	if a.it.item.paysAt(a.k.Address) == due {
		return nil
	}
	next := *a.it.item
	next.At = slices.Clone(next.At)
	next.At[slices.IndexFunc(next.At, func(at LeftAt) bool { return at.Address == a.k.Address })].Pass = due
	a.it.item = &next
	return l.Keep(a.k.Keep, &next)
}

// goes keeps that the item of a may be at its computer from now on.
func (l *Leave) goes(a *answer, ends int64, pass bool) error {
	next := *a.it.item
	next.goes(a.k.Address, a.k.signed, ends, pass)
	a.it.item = &next
	return l.Keep(a.k.Keep, &next)
}

// bytes sends the sealed bytes from off on, and returns the computer's last
// word: it may come before they all went. Until then the computer says how many
// it has. told is called each time that it said so, and never twice at once.
func (l *Leave) bytes(c push.Conn, s *phonebuffer.Sealed, off int64, alive, told func()) (push.BufferWord, error) {
	var there atomic.Int64
	tell := func(n int64) {
		if there.Store(n); l.Progress != nil {
			l.Progress(n, s.Size)
		}
		told()
	}
	tell(off)
	var word push.BufferWord
	var werr error
	over := make(chan struct{}) // word and werr are there
	var beside sync.WaitGroup
	defer beside.Wait()
	beside.Go(func() {
		defer close(over)
		for {
			if word, werr = push.ReadBufferWord(c); werr != nil || word.Here || word.Receipt != nil {
				return
			}
			if n := min(word.Have, s.Size); n > there.Load() { // the same again is no sign of life
				alive()
				tell(n)
			}
		}
	})
	var here atomic.Bool
	beside.Go(func() {
		select {
		case <-over:
		case <-l.Here:
			if there.Load() < s.Size/2 {
				here.Store(true)
				_ = c.Reset()
			}
		}
	})
	b := make([]byte, waitingChunk)
	for off < s.Size {
		n, err := s.ReadAt(b[:min(int64(len(b)), s.Size-off)], off)
		if n == 0 {
			_ = c.Reset()
			return push.BufferWord{}, err // a file changed
		}
		if _, err := c.Write(b[:n]); err != nil { // its last word may have come first
			slow := time.AfterFunc(time.Second, func() { _ = c.Reset() })
			defer slow.Stop()
			break
		}
		off += int64(n)
		alive()
	}
	if <-over; here.Load() {
		return push.BufferWord{}, ErrPhoneHere
	}
	if werr == nil {
		tell(s.Size)
	}
	return word, werr
}

// KeptFor is what a send to a phone does while that is away: it leaves the files
// at one of the computers that the phone's word names, if there is one.
type KeptFor struct {
	S         Grants // where this device keeps what it left
	To        push.Grant
	Phone     ed25519.PublicKey
	Notice    []byte // the phone's word (nil: none)
	RelayOnly bool   // no address of this device is sent
	Name      string // the phone's, for LeftItem.What ("": the caller keeps its own list)
	Src       *xfer.Source
	Here      <-chan struct{}         // the phone was heard of (nil: it never is)
	Progress  func(done, total int64) // Leave's
	Wait      *anoncli.AwayWait       // the send's: it says anew that it waits, after a Progress that came to nothing
	Forget    func()                  // the phone's word is good at no computer any more

	never map[string]bool // Leave's
	last  time.Time
	comes int // Comes said so
}

// ErrNotKept is a phone whose files no computer takes, now or at all: they wait
// here.
var ErrNotKept = errors.New("no computer keeps the files for the phone")

// keptLeast is the least time between two tries at computers that took nothing.
const keptLeast = time.Minute

// left names what is kept of the transfer key as an item with a copy, or none.
func left(key string, copied bool) string {
	if copied {
		return key + copyKey
	}
	return key
}

// Leave leaves the files at one of the computers. ErrPhoneHere: the phone is open
// now. Any other error: they wait here, and it may be called again.
func (k *KeptFor) Leave(ctx context.Context) (Left, error) {
	all := NoticeOf(k.Notice, k.Phone, k.To.Device.Public().(ed25519.PublicKey), time.Now()) //nolint:forcetypeassert // an Ed25519 key's
	open := func(d phonebuffer.Deposit) bool { _, never := k.never[d.Address]; return !never }
	if !slices.ContainsFunc(all, open) || !k.last.IsZero() && time.Since(k.last) < keptLeast {
		return Left{}, ErrNotKept
	}
	t, err := k.To.Transfer(k.Src.Manifest, [8]byte{}, 1)
	if err != nil {
		return Left{}, err
	}
	if k.never == nil {
		k.never = map[string]bool{}
	}
	key := transferKey(t.ID)
	ways := &ways{k: k, all: map[string]*anoncli.BufferWay{}, pass: anoncli.NewLeavePass(ctx, "inbox/"+key)} // as the send's own: one transfer has one pass
	defer ways.close()
	l := Leave{Notice: k.Notice, Phone: k.Phone, From: k.To.Device, Src: k.Src, Never: k.never, Open: ways.open, Pass: ways, Here: k.Here, Progress: k.progress,
		Kept: func(copied bool) *LeftItem { return k.S.LeftItem(left(key, copied)) },
		Keep: func(copied bool, l *LeftItem) error { return k.S.KeepLeft(left(key, copied), l) }}
	if k.Name != "" {
		l.What = whatOf(k.Src, k.Name)
	}
	got, err := l.Run(ctx)
	ways.pass.End(err == nil)
	if err == nil || ctx.Err() != nil || errors.Is(err, ErrPhoneHere) {
		return got, err
	}
	k.last = time.Now()
	if errors.Is(err, push.BufferRefusal(push.BufferTooBig)) { // for all: what one item may be is the phone's word
		for _, d := range all {
			k.never[d.Address] = k.never[d.Address]
		}
	}
	if !slices.ContainsFunc(all, func(d phonebuffer.Deposit) bool { return !k.never[d.Address] }) {
		k.Forget() // until the phone says so anew
	}
	return got, err
}

// ways are the ways to the computers that a Leave asks, each opened once.
type ways struct {
	k    *KeptFor
	pass *anoncli.LeavePass
	mu   sync.Mutex
	all  map[string]*anoncli.BufferWay
}

func (w *ways) at(address string) *anoncli.BufferWay {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.all[address]
}

func (w *ways) pays(address string, c push.Conn) bool { return w.at(address).Pays(c) }

func (w *ways) used(address string) { w.pass.Used(w.at(address)) }

func (w *ways) free(address string) {
	if way := w.at(address); way != nil && w.pass.Free(way) {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.all, address)
	}
}

func (w *ways) open(ctx context.Context, d phonebuffer.Deposit, signed []byte, left int64) (push.Conn, error) {
	w.mu.Lock()
	way := w.all[d.Address]
	if way == nil {
		a, err := capaddr.Parse(d.Address)
		if err == nil {
			way, err = anoncli.NewBufferWay(context.WithoutCancel(ctx), push.Grant{Address: a, Device: w.k.To.Device}, signed, w.pass, w.k.RelayOnly)
		}
		if err != nil {
			w.mu.Unlock()
			return nil, err
		}
		w.all[d.Address] = way
	}
	w.mu.Unlock()
	return way.Open(ctx, left)
}

func (w *ways) close() {
	for _, way := range w.all {
		way.Close()
	}
}

func (k *KeptFor) progress(done, total int64) {
	if k.Progress != nil {
		k.Wait.Anew = true
		k.Progress(done, total)
	}
}

// comesMost is how often a phone is asked again that says that the files come in
// another way: it may still fetch them from its computer.
const comesMost = 40

// Comes is whether a send to the phone that failed with err is tried again: the
// files are there, or come, from the phone's computer, where this device left
// them. It returns when it is time.
func (k *KeptFor) Comes(ctx context.Context, err error) bool {
	no, ok := errors.AsType[*xfer.Refusal](err)
	if !ok || no.Word != RefusedBusy || k.comes >= comesMost {
		return false
	}
	if t, err := k.To.Transfer(k.Src.Manifest, [8]byte{}, 1); err != nil || k.S.LeftItem(left(transferKey(t.ID), false)) == nil && k.S.LeftItem(left(transferKey(t.ID), true)) == nil {
		return false
	}
	k.comes++
	select {
	case <-ctx.Done():
		return false
	case <-time.After(3 * time.Second):
		return true
	}
}

// itemsOf are src's entries as an item lists them, and where each is read. done
// closes what is open.
func itemsOf(src *xfer.Source) (files []phonebuffer.File, from []io.ReaderAt, done func()) {
	o := &openFile{src: src, at: -1}
	for i, e := range src.Manifest.Entries {
		f := phonebuffer.File{Name: e.Path, Dir: e.Dir}
		if !e.Dir {
			f.Size, f.Time = e.Size, e.MTime/int64(time.Second)
			from = append(from, entry{o, i})
		} else {
			from = append(from, nil)
		}
		files = append(files, f)
	}
	return files, from, o.close
}

// openFile holds the one file that is read now: an item may have more of them
// than a process may have open.
type openFile struct {
	src *xfer.Source
	at  int
	r   xfer.FileReader
}

func (o *openFile) close() {
	if o.r != nil {
		_ = o.r.Close()
	}
	o.r, o.at = nil, -1
}

type entry struct {
	o *openFile
	i int
}

func (e entry) ReadAt(b []byte, off int64) (int, error) {
	if e.o.at != e.i {
		e.o.close()
		r, err := e.o.src.Open(e.i)
		if err != nil {
			return 0, err
		}
		e.o.r, e.o.at = r, e.i
	}
	return e.o.r.ReadAt(b, off)
}
