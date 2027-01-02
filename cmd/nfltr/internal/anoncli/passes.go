// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/xfer"
)

// Passes is an app's Plus passes (the mobile binding's,
// relay-core/core/pluspass; any listed relay takes one: the issuer holds
// the one spent set). A pass taken stays held, but is the share's alone
// until Return or Drop, or until its process ends: a crash costs none.
type Passes interface {
	// Take is an unspent pass that no relay refused for transfer (the
	// offer's manifest), PickPass's, nil and why when there is none (the
	// share goes as the free plan takes it; a refusal of it says why).
	Take(ctx context.Context, transfer string) (*HeldPass, error)
	// Retake is Take of the pass a relay refused longest ago, nil when
	// there is none: a refusal is the relay's word alone, so the pass may
	// be good.
	Retake(transfer string) *HeldPass
	// Return gives back a pass its share did not use up (Refused: a
	// relay refused it); an error is a pass not kept as it is now.
	Return(p *HeldPass) error
	// Drop forgets a pass its share used up.
	Drop(p *HeldPass)
}

// ErrNoPass is why Passes.Take had none for a person who has Plus.
type ErrNoPass struct {
	Why string // NoPassDown, NoPassUsed or NoPassRefused
	Err error
}

const (
	NoPassDown    = "down"    // the server that gives them did not answer: again later
	NoPassUsed    = "used"    // all of the month were given
	NoPassRefused = "refused" // Err says what the person can do
)

func (e ErrNoPass) Error() string { return e.Err.Error() }
func (e ErrNoPass) Unwrap() error { return e.Err }

type passesKey struct{}

// WithPasses is ctx whose shares use a pass of p each when the relay would
// not carry them without one.
func WithPasses(ctx context.Context, p Passes) context.Context {
	return context.WithValue(ctx, passesKey{}, p)
}

// PlusKeys are the Plus pass keys of the current signed relay list (the
// only keys an issuer's answer is taken under).
func PlusKeys(ctx context.Context) []pluspass.Key {
	return envOf(ctx).relays.current(ctx).PlusKeys
}

// ShareID is the share's id at the Plus pass issuer for an open with
// pass: derived from the pass, so one for the pass's whole life (every
// try, relay and re-run: a re-run after its relay died takes the share
// over, pluspass.IssuerLease, instead of being refused as spent). Every
// open with a pass (nfltr send, the app) uses it.
func ShareID(pass []byte) [16]byte {
	h := sha256.Sum256(append([]byte("nfltr plus share id\x00"), pass...))
	return [16]byte(h[:16])
}

// sharePass is the one Plus pass of a share the person started: the first
// open that needs one takes it, and every later open of that share (the
// next listed relay, a Reissue) uses the same one, so a relay that refuses
// or drops the share costs no further pass.
type sharePass struct {
	from     Passes // nil: the share opens without a pass
	transfer string // the offer's manifest: a pass that carried a part of it goes on with it
	held     *HeldPass
	why      error     // none was to be had
	at       *inboxWay // the machine that it is lent to: one at a time (askCode)
	lends    func()    // before it is lent there (nil: nobody asks)
}

// have takes the share's pass unless it has one already: whether it has one.
func (sp *sharePass) have(ctx context.Context) bool {
	if sp.from != nil && sp.held == nil {
		if sp.held, sp.why = sp.from.Take(ctx, sp.transfer); sp.held == nil {
			sp.held = sp.from.Retake(sp.transfer)
		}
	}
	return sp.held != nil
}

func newSharePass(ctx context.Context) *sharePass {
	p, _ := ctx.Value(passesKey{}).(Passes)
	return &sharePass{from: p}
}

// giveBack returns the pass of a share that ended with err and did not use
// it up: it opens the next share under the same ShareID whether
// or not a relay asked the issuer for it. One the relay refused is marked,
// and used only once no other is left. It returns why the pass could not
// be kept (nil: it was, or there was none).
func (sp *sharePass) giveBack(err error) error {
	if sp.held == nil {
		return nil
	}
	if errors.Is(err, anonshare.ErrPass) {
		sp.held.Refused = true
	}
	why := sp.from.Return(sp.held)
	sp.held = nil
	return why
}

// ErrPassNotKept is a share that failed with Err (nil: it was closed), its
// Plus pass good but not written back (Why: a full disk, say).
type ErrPassNotKept struct{ Err, Why error }

func (e ErrPassNotKept) Error() string {
	if e.Err == nil {
		return "the share's Plus pass could not be written back: " + e.Why.Error()
	}
	return e.Err.Error()
}
func (e ErrPassNotKept) Unwrap() error { return e.Err }

// notKept is err, as ErrPassNotKept when why says a pass was not kept.
func notKept(err, why error) error {
	if why == nil {
		return err
	}
	return ErrPassNotKept{err, why}
}

// settlePass gives back the pass of a joined share that ended with err, or
// drops it when it is used up. The rule, as the person reads it: a transfer
// that fails before its files arrive does not count. A pass is used up once
// the transfer finished by the relay (direct: its path as it ended was not
// the relay). When files that came complete by the relay add up to more
// than the free plan carries (HeldPass.Arrived), it is this transfer's
// alone, to finish it: another takes another pass.
func (o *Outgoing) settlePass(err error, direct bool) error {
	o.passMu.Lock()
	defer o.passMu.Unlock()
	if o.pass == nil || o.pass.held == nil {
		return err
	}
	h := o.pass.held
	finished := err == nil || errors.Is(err, ErrUnconfirmed)
	used := finished && o.usesPass(direct)
	h.Arrived += o.arrived.Swap(0)
	if used {
		o.pass.from.Drop(h)
		o.pass.held = nil
		return err
	}
	if finished {
		h.For, h.Arrived = "", 0
	}
	if o.passErr = o.pass.giveBack(err); finished {
		return err // sent all the same; the pass is held as it was
	}
	return notKept(err, o.passErr)
}

// usesPass is whether the share, finished now, used its pass up. passMu held.
func (o *Outgoing) usesPass(direct bool) bool {
	return o.pass != nil && o.pass.held != nil && (!direct || o.pass.held.Arrived+o.arrived.Load() > MaxShare)
}

// joinWatch is a share's mailbox that notes when this side confirms the
// receiver: from then on Run gives its pass back, or uses it up.
type joinWatch struct {
	box
	joined *atomic.Bool
}

// Under is the box (anonshare.Session.CanPark).
func (w joinWatch) Under() anonshare.Mailbox { return w.box }

func (w joinWatch) Send(ctx context.Context, f anonshare.Frame) error {
	if f.Kind == anonshare.FrameConfirm {
		w.joined.Store(true) // before it goes: one that failed may have arrived
	}
	return w.box.Send(ctx, f)
}

// openShareAt opens a share at relay, its code placed at at (a listed id,
// or the configured relay's relaylist.Nines: no pass, a pass is for the
// listed relays) with the share's pass sp when it has one. Else as the free
// plan takes it: only where that refuses it (its network's day is used up,
// or the free relay is paused) a pass is taken for it, and with none to
// take that refusal says why. A refused pass
// (anonshare.ErrPass) opens nothing and no other pass is tried: the person
// is told. The pass opens with its own ShareID, the same on every try,
// relay and re-run (a pass spent for it is spent again for it: the
// issuer's spend is idempotent per pass and share).
//
// A request whose connection broke is sent again, and one at a relay the
// person named that did not take it (openAgain), openWaitDefault at most:
// nobody has a code yet, and the person who shares waits.
func openShareAt(ctx context.Context, relay string, at anonshare.At, bytes int64, sp *sharePass, named bool) (op anonshare.Opened, err error) {
	start := time.Now()
	for n := 1; ; n++ {
		op, err = openShareOnce(ctx, relay, at, bytes, sp)
		wait := relayoutage.RedialDelay(n, start, relayoutage.FastRedialMax)
		if err == nil || !openAgain(err, named) || time.Since(start)+wait >= openWaitDefault {
			return op, err
		}
		select {
		case <-ctx.Done():
			return op, err
		case <-time.After(wait):
		}
	}
}

// A connection that broke, and one that nothing took: the system's errors
// (in numbers, Winsock's, which syscall has other names for).
var (
	connBroke = []error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE, syscall.Errno(10053), syscall.Errno(10054)}
	connNone  = []error{syscall.ECONNREFUSED, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.Errno(10051), syscall.Errno(10061), syscall.Errno(10065)}
)

// openAgain: an open that ended for a reason that passes: its connection
// broke before the answer came, or nothing took it at a relay the person
// named (it restarts, or this network comes back; a listed one is skipped
// for the next instead). A relay's answer, a name nobody knows and a wrong
// certificate are final. An answer that was lost leaves a share whose code
// nobody has, which the relay ends by itself.
func openAgain(err error, named bool) bool {
	is := func(target error) bool { return errors.Is(err, target) }
	return slices.ContainsFunc(connBroke, is) || named && slices.ContainsFunc(connNone, is)
}

// openShareOnce is one try of openShareAt.
func openShareOnce(ctx context.Context, relay string, at anonshare.At, bytes int64, sp *sharePass) (anonshare.Opened, error) {
	c := relayClient(ctx, relay)
	c.At = at
	if sp.from == nil || at.Relay == relaylist.Nines(at.Digits) {
		return c.Open(ctx, anonshare.KindShare, bytes)
	}
	if sp.held == nil {
		op, err := c.Open(ctx, anonshare.KindShare, bytes)
		switch {
		case err == nil && !op.Signal, err != nil && !overFree(err):
			return op, err
		case !sp.have(ctx):
			if err != nil && sp.why != nil {
				err = fmt.Errorf("%w (Plus: %w)", err, sp.why)
			}
			return op, err
		case err == nil: // paused: opened again, with the pass
			_ = op.Mailbox.Send(ctx, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(anonshare.ReasonCancelled)})
		}
	}
	return c.OpenPass(ctx, anonshare.KindShare, bytes, sp.held.Pass, ShareID(sp.held.Pass))
}

// overFree is an open the free plan refuses for its bytes, which a pass
// pays for. The refusal for the shares started in an hour is one for all.
func overFree(err error) bool {
	return errors.Is(err, anonshare.ErrAppsFull) || errors.Is(err, anonshare.ErrBudget) && !strings.HasPrefix(err.Error(), "this network started ")
}

// IssuerHTTP is the client passes are fetched with: the relays' (PinRelay's
// pin also pins a lab's issuer, which a lab relay serves; "": the system's CAs).
func IssuerHTTP() *http.Client { return procEnv.trust.Load().http }

// UseList makes l the relay list every later share uses, as if fetched
// and verified (a lab, the binding's tests); restore puts the previous
// one back.
func UseList(l relaylist.List) (restore func()) { return procEnv.useList(l) }

// UseNF1 carries every later share's transfer on the nf1 relay cfg,
// whatever share relay holds its box (a lab's or a test's: nf1Config's
// mapping, host and host:443, does not fit one); restore puts the
// previous mapping back. A lab/test hook, never set in production.
func UseNF1(cfg nfnet.Config) (restore func()) {
	old := procEnv.nf1Relay
	procEnv.nf1Relay = func(string) nfnet.Config { return cfg }
	return func() { procEnv.nf1Relay = old }
}

func (e *env) useList(l relaylist.List) (restore func()) {
	relays := e.relays
	relays.mu.Lock()
	defer relays.mu.Unlock()
	keys, old, have, loaded, fixed := e.rootKeys, relays.list, relays.have, relays.loaded, relays.fixed
	e.rootKeys = []ed25519.PublicKey{make(ed25519.PublicKey, ed25519.PublicKeySize)} // not the built-in list
	relays.list, relays.have, relays.loaded, relays.fixed = l, true, true, true      // never fetched
	return func() {
		relays.mu.Lock()
		defer relays.mu.Unlock()
		e.rootKeys, relays.list, relays.have, relays.loaded, relays.fixed = keys, old, have, loaded, fixed
	}
}

// arrivedEvery is how often the receiver says what came by the relay.
const arrivedEvery = 5 * time.Second

// sayArrived is OnFile, noting the files that come complete by the relay:
// every arrivedEvery, when there are more, it says their bytes to the sender
// until ctx ends (recArrived). Bytes that came while the path was direct do
// not count, nor what a stage held (resumed: it held some, so the first
// bytes a file reports may be old ones).
func (in *Incoming) sayArrived(ctx context.Context, direct *atomic.Bool, resumed func() bool) func(index int, done, size int64) {
	var whole atomic.Int64
	go func() {
		said := int64(0)
		every := time.NewTicker(arrivedEvery)
		defer every.Stop()
		for {
			select {
			case <-every.C:
			case <-ctx.Done():
				return
			}
			if n := whole.Load(); n > said && !in.pause.quiet() {
				c, cancel := context.WithTimeout(ctx, arrivedEvery)                                  // a box that takes no word: the next one says it as well
				if in.ch.Send(c, recArrived, binary.BigEndian.AppendUint64(nil, uint64(n))) == nil { // #nosec G115 -- a count
					said = n
				}
				cancel()
			}
		}
	}()
	seen, relayed := map[int]int64{}, map[int]int64{}
	return func(i int, done, size int64) {
		last, ok := seen[i]
		if !ok && resumed() {
			last = done
		}
		seen[i] = done
		if !direct.Load() {
			relayed[i] += done - last
		}
		if done == size {
			whole.Add(relayed[i])
			delete(seen, i)
			delete(relayed, i)
		}
		if in.OnFile != nil {
			in.OnFile(i, done, size)
		}
	}
}

// relayedFiles counts, at a sender, the bytes of the files that came complete by
// the relay (relaycore/spec/PlusLend.tla Carry): a file counts once the receiver
// says that it holds as much as had gone when the file's last byte went. What
// goes twice after a cut makes it count late or not at all, never too much.
type relayedFiles struct {
	mu      sync.Mutex
	entries []xfer.Entry
	sent    map[int]int64 // of file i in this run
	relayed map[int]int64 // of those, by the relay
	base    int64         // what the receiver held before
	gone    int64
	wait    []relayedFile
	n       int64
}

type relayedFile struct{ at, n int64 }

func newRelayedFiles(es []xfer.Entry) *relayedFiles {
	return &relayedFiles{entries: es, sent: map[int]int64{}, relayed: map[int]int64{}}
}

// wrote: n more bytes of file i went.
func (f *relayedFiles) wrote(i int, n int64, relayed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone += n
	was := f.sent[i]
	f.sent[i] += n
	if relayed {
		f.relayed[i] += n
	}
	if size := f.entries[i].Size; was < size && f.sent[i] >= size {
		f.wait = append(f.wait, relayedFile{f.base + f.gone, min(f.relayed[i], size)})
	}
}

// holds: the receiver has n bytes of the transfer.
func (f *relayedFiles) holds(n int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone == 0 {
		f.base = n
	}
	for len(f.wait) > 0 && f.wait[0].at <= n {
		f.n += f.wait[0].n
		f.wait = f.wait[1:]
	}
}

func (f *relayedFiles) arrived() int64 { f.mu.Lock(); defer f.mu.Unlock(); return f.n }
