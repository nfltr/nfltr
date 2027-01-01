// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/share/lan"
	"github.com/nfltr/nfltr/send/xfer"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// This file is the share itself, without a terminal: `nfltr send` and
// `nfltr receive` (anoncli.go) and the phone apps both run it, so an app
// adds no logic of its own. Errors are anonshare's (ErrDeclined, ErrCancelled, ...), the
// refusals below, ctx.Err() after a cancel, or a transport error; each
// caller words the next step for its own user.

// Offer is what the receiver is asked to accept.
type Offer = offer

// MaxShare is the most the relay carries of a share: its cap for one
// without an account (anonshare.DefaultLimits.Cap, 5 GB). A larger one goes
// only directly (directonly.go).
var MaxShare = anonshare.DefaultLimits.Cap

type maxShareKey struct{}

// WithMaxShare is ctx of whose shares the relay carries up to n bytes each
// (an app's entitlement, share.SetPurchase); without it, MaxShare.
func WithMaxShare(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, maxShareKey{}, n)
}

// MaxShareOf is the most the relay carries of a share opened with ctx.
func MaxShareOf(ctx context.Context) int64 {
	if n, ok := ctx.Value(maxShareKey{}).(int64); ok && n > 0 {
		return n
	}
	return MaxShare
}

type relayOnlyKey struct{}

// WithRelayOnly is ctx whose shares stay on the relay (on): no address of
// this machine is sent. Share fixes it, as it registers the share's
// address before the code exists.
func WithRelayOnly(ctx context.Context, on bool) context.Context {
	return context.WithValue(ctx, relayOnlyKey{}, on)
}

func relayOnlyOf(ctx context.Context) bool {
	on, _ := ctx.Value(relayOnlyKey{}).(bool)
	return on
}

// ErrTooBig is an offer over Max (MaxShareOf) at a device that hides its
// address (WithRelayOnly), so that only the relay could carry it: refused
// before any session.
type ErrTooBig struct {
	Offer Offer
	Max   int64
	// NoPass is why there was no Plus pass, which carries more (nil: it was not
	// asked for): the reason to say, and not the size.
	NoPass error
}

func (e ErrTooBig) Unwrap() error { return e.NoPass }

func (e ErrTooBig) Error() string {
	if e.NoPass != nil {
		return fmt.Sprintf("%s is %s, which the relay carries only with a Plus pass, and none was to be had: %v", strings.Join(e.Offer.Names, ", "), anonshare.Size(anonshare.Over(e.Offer.Bytes, MaxShare)), e.NoPass)
	}
	return fmt.Sprintf("%s is %s; the relay carries at most %s of a share, and with this device's address hidden nothing else can", strings.Join(e.Offer.Names, ", "), anonshare.Size(anonshare.Over(e.Offer.Bytes, e.Max)), anonshare.Size(e.Max))
}

// ErrPath is a path to send that cannot be read; nothing was opened.
type ErrPath struct{ Err error }

func (e ErrPath) Error() string { return e.Err.Error() }
func (e ErrPath) Unwrap() error { return e.Err }

// ErrExists is an offered name already in the receiving directory; the
// offer was declined.
type ErrExists struct{ Name, Dir string }

func (e ErrExists) Error() string { return e.Name + " already exists in " + e.Dir }

// ErrRefused is the receiver's refusal of the transfer itself (xfer's
// answer), after it accepted the offer.
type ErrRefused struct{ Message string }

func (e ErrRefused) Error() string { return "the receiver refused: " + e.Message }

// PartSaved: the receiver saved some of the files, or none yet, and stopped
// there: the same files shared again go on with the rest (ErrStoppedSave, as
// the sender hears it).
func (e ErrRefused) PartSaved() bool {
	return strings.HasPrefix(e.Message, "saved: ") || strings.HasPrefix(e.Message, "not saved: ") || strings.HasPrefix(e.Message, "saved before, ")
}

// ErrStoppedSave is a receive whose files all arrived and whose save, the
// move of each into Dir, stopped part way: some may be saved, the others are
// kept (xfer.StoppedCommitError names both).
type ErrStoppedSave struct {
	*xfer.StoppedCommitError
	Dir string
}

func (e ErrStoppedSave) Unwrap() error { return e.StoppedCommitError }

// Next is what the person does to have every file.
func (e ErrStoppedSave) Next() string {
	switch {
	case len(e.Left) == 0 && len(e.Gone) > 0 && !errors.Is(e.Err, xfer.ErrNotOurs):
		return "to receive them again, pick another directory (--to DIR) and ask the sender to share the same files again"
	case errors.Is(e.Err, xfer.ErrExists), errors.Is(e.Err, xfer.ErrNotOurs):
		return "move that one away, then ask the sender to share the same files again: the rest is saved then, and nothing is sent again"
	}
	return "once that is fixed, ask the sender to share the same files again: the rest is saved then, and nothing is sent again"
}

// NoSpace: the receiver refused the offer for its size: its disk has no
// room for it (xfer's Receiving.MaxBytes, which Accept sets to the free
// space when no stage could be resumed, or xfer's own check of the free
// space against the bytes its stage does not hold yet).
func (e ErrRefused) NoSpace() bool {
	return strings.Contains(e.Message, "more than this receiver takes") || strings.Contains(e.Message, "bytes free and this transfer needs")
}

// ErrNoSpace is the receiver's disk without room for the offer: refused
// before a byte was written (Free: what it had), or a write that failed
// with ENOSPC (Free -1).
type ErrNoSpace struct{ Need, Free int64 }

func (ErrNoSpace) Error() string { return "not enough space on this device" }

// noSpace is err as ErrNoSpace when it says the disk is full: a write's
// ENOSPC, or xfer's refusal of an offer over room (the free space; -1
// unknown). Else nil.
func noSpace(err error, need, room int64) error {
	var xfull *xfer.NoSpaceError
	if errors.As(err, &xfull) { // a resume: what the stage does not hold yet
		return ErrNoSpace{Need: xfull.Need, Free: xfull.Free}
	}
	if xfer.DiskFull(err) {
		return ErrNoSpace{Need: need, Free: -1}
	}
	if room >= 0 && need > room && errors.Is(err, xfer.ErrRefused) {
		return ErrNoSpace{Need: need, Free: room}
	}
	return nil
}

// Result is a finished transfer.
type Result struct {
	Files int
	Bytes int64
}

// Landed is, once an Accept succeeded, the top-level names it put in its
// directory, and what of the offer has another name there than the offered
// one.
type Landed struct {
	Names   []string
	Renamed []xfer.Renamed
}

// Outgoing is a share that waits for its receiver: one relay session,
// one code, shown typed, as a link and as its QR.
type Outgoing struct {
	Offer   Offer
	Code    string    // the code, <channel><relay>-<words> (relaylist.List.Number)
	Link    string    // the same code as a link (and the QR's payload)
	Expires time.Time // when the relay drops an unclaimed code
	// Fallback says which listed relays were skipped (no answer, or no
	// room) and which one took the share; "" when the first one did.
	Fallback string
	// FallbackRelay is the host of the relay that took the share when
	// Fallback is said ("" otherwise): the apps say it in their own words.
	FallbackRelay string
	// Local: no relay holds the share: the code works on this device's own
	// network only (UseLocalNetwork).
	Local bool
	// OnPath gets the path's changes (set before Run; may be nil).
	OnPath PathFunc
	// OnNetwork gets the network's stalls and resumes while the transfer
	// runs (set before Run; may be nil).
	OnNetwork NetFunc
	// OnFile gets each data frame's bytes with its entry's index in
	// Entries (set before Run; may be nil; calls do not overlap).
	OnFile func(index int, n int64)
	// OnHeld gets the bytes the receiver held already as it started, when
	// it resumes, before the first count (set before Run; may be nil).
	OnHeld    func(held int64)
	src       *xfer.Source
	files     files
	relayOnly bool          // WithRelayOnly's at Share: no address of this machine is sent
	addr      *nf1.Listener // the share's nf1 address, registered (ln) before the code exists
	ln        listener      // its sender's agent, registered with the nf1 relay; a local share's own
	relay     string        // the share relay's host (its nf1 relay: nf1Config)
	named     bool          // the caller named relay (else it is from the list)
	mb        box
	sd        *anonshare.Sender
	ending    chan struct{} // one slot: end's, never given back
	ended     chan struct{} // closed: end is done
	passMu    sync.Mutex
	pass      *sharePass   // passMu: whoever takes it out gives it back (unjoined) or opens again with it (Reissue)
	passErr   error        // passMu: why it was not kept
	noPass    error        // why there was none, of one that goes only directly (NoPass, ErrDirectOnly)
	reached   atomic.Bool  // a session of the receiver's came (of one that goes only directly: on a direct path)
	joined    atomic.Bool  // this side confirmed a receiver: the relay may have spent the pass
	arrived   atomic.Int64 // the bytes of the files that came complete by the relay, as the receiver says (recArrived)
	untold    bool         // Close's CLOSE was not held by the relay within cancelWait
	e         *env         // its context's
	pause     pausing
	paths     *agent.PathLog // its address's agent's (PathFacts)
}

// Share checks paths and opens the share at relay ("": one picked from
// the relay list, whose id prefixes the code; a listed relay that does not
// answer, or has no room (elsewhere), is skipped for another, each at most
// once, and none left is ErrNoRelay),
// declaring its size: one session, one code (a session runs one PAKE).
// Nothing opens when a path is wrong, or the share is over MaxShare and may
// not go directly (WithRelayOnly; checked before any file is read), or when
// the relay refuses its size. The code
// exists only once the share's nf1 address is registered with the relay
// (ErrNotServed otherwise): no code is shown that its sender cannot serve.
func Share(ctx context.Context, relay string, paths []string) (*Outgoing, error) {
	return openShare(ctx, relay, files{paths: paths}, "", relayOnlyOf(ctx), newSharePass(ctx))
}

// ShareFiles is Share of items (xfer.NewSourceFiles: files an app opened
// itself, an Android content:// URI through its descriptor); cache, when
// not "", keeps each file's hash by its ID, size and mtime, so a file
// shared again is not read twice before the offer.
func ShareFiles(ctx context.Context, relay string, items []xfer.Item, cache string) (*Outgoing, error) {
	return openShare(ctx, relay, files{items: items, cache: cache}, "", relayOnlyOf(ctx), newSharePass(ctx))
}

// files is what a share offers: paths, or an app's items.
type files struct {
	paths []string
	items []xfer.Item
	cache string
}

// measure is the offer of f from its sizes alone (no file is read).
func (f files) measure() (offer, error) {
	if f.items == nil {
		return measure(f.paths)
	}
	var o offer
	for _, it := range f.items {
		top, _, nested := strings.Cut(it.Path, "/")
		if !nested && !slices.Contains(o.Names, top) {
			o.Names = append(o.Names, top)
		}
		if it.File == nil {
			o.Dirs++
			continue
		}
		size, _, err := it.File.Stat()
		if err != nil {
			return o, err
		}
		o.Files++
		o.Bytes += size
	}
	return o, nil
}

func (f files) source() (*xfer.Source, error) {
	if f.items == nil {
		return xfer.NewSource(f.paths)
	}
	return xfer.NewSourceFiles(f.items, f.cache)
}

// Entries are the offer's entries, in the order OnFile's index counts.
func (o *Outgoing) Entries() []xfer.Entry { return o.src.Manifest.Entries }

// Reissue is the same share with a new code, for a share whose relay was
// lost before a receiver joined (ErrRelayLost): on another listed relay
// (the lost one only when no other is left), or again at the relay the
// caller named. The old code no longer works. It uses the share's own Plus
// pass again, never another; one still held for the lost relay
// (anonshare.ErrHeld) or refused ends the share, and the pass is kept.
func (o *Outgoing) Reissue(ctx context.Context) (*Outgoing, error) {
	relay := ""
	if o.named {
		relay = o.relay
	}
	pass := o.takePass()
	if pass == nil { // an earlier Reissue has it
		pass = newSharePass(ctx)
	}
	n, err := openShare(ctx, relay, o.files, o.relay, o.relayOnly, pass)
	if n != nil {
		n.OnPath, n.OnFile, n.OnNetwork = o.OnPath, o.OnFile, o.OnNetwork
	}
	return n, err
}

// ErrNoRelay is a share no listed relay took: none answered, or the last
// had no room (Tried, in order; Err the last one's error).
type ErrNoRelay struct {
	Tried []string
	Err   error
}

func (e ErrNoRelay) Error() string {
	if len(e.Tried) == 0 {
		return "the relay list names no share relay to use"
	}
	if errors.Is(e.Err, anonshare.ErrBusy) || errors.Is(e.Err, anonshare.ErrBudget) || errors.Is(e.Err, anonshare.ErrNotHere) {
		return "no share relay took the share (tried " + strings.Join(e.Tried, ", ") + "; the last: " + e.Err.Error() + ")"
	}
	return "could not reach any share relay (tried " + strings.Join(e.Tried, ", ") + "; the last: " + e.Err.Error() + ")"
}
func (e ErrNoRelay) Unwrap() error { return e.Err }

// ErrAddressRefused is the share's nf1 relay refusing the sender's
// address over its limit on registrations with no account (from this
// network, or in all): the code is spent, and a new one now is refused
// the same way.
type ErrAddressRefused struct{ Relay, Msg string }

func (e ErrAddressRefused) Error() string {
	return "the relay " + e.Relay + " refused this share's address (" + e.Msg + ")"
}

// overLimit is the relay's message when err is its typed refusal over a
// limit (ResourceExhausted, ERROR_REASON_LIMIT_EXCEEDED).
func overLimit(err error) (string, bool) {
	var g interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &g) {
		return "", false
	}
	st := g.GRPCStatus()
	if st.Code() != codes.ResourceExhausted {
		return "", false
	}
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetReason() == relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED.String() {
			return st.Message(), true
		}
	}
	return "", false
}

// ErrRelayLost is the connection to the share's relay lost before a
// receiver joined (the relay died, or this side's network): nothing was
// sent and the code no longer works; Reissue gives a new one.
type ErrRelayLost struct {
	Relay string
	Err   ErrConnLost
}

func (e ErrRelayLost) Error() string {
	return "the connection to the relay " + e.Relay + " was lost before a receiver joined (" + e.Err.Error() + ")"
}
func (e ErrRelayLost) Unwrap() error { return e.Err }

func openShare(ctx context.Context, relay string, f files, avoid string, relayOnly bool, pass *sharePass) (_ *Outgoing, err error) {
	defer func() {
		if err != nil {
			err = notKept(err, pass.giveBack(err))
		}
	}()
	max := MaxShareOf(ctx)
	if of, err := f.measure(); err == nil && of.Bytes > max && relayOnly {
		return nil, ErrTooBig{Offer: of, Max: max}
	}
	src, err := f.source()
	if err != nil {
		return nil, ErrPath{err}
	}
	o := &Outgoing{e: envOf(ctx), Offer: summarize(src.Manifest), src: src, files: f, relay: relay, named: relay != "", relayOnly: relayOnly,
		ending: make(chan struct{}, 1), ended: make(chan struct{}), pass: pass}
	o.Offer.Moving = true
	if o.Offer.Manifest, err = src.Sum(); err != nil {
		return nil, ErrPath{err}
	}
	if o.Offer.Bytes > max && relayOnly { // grew since measure
		return nil, ErrTooBig{Offer: o.Offer, Max: max}
	}
	pass.transfer = o.Offer.Manifest
	local := o.e.localNetwork()              // read once: a switch never changes a share under way
	if local && localOnly(ctx) && !o.named { // a named relay may be on this network
		if relayOnly {
			return nil, ErrHidden
		}
		return o.local(ctx)
	}
	// Over what the free plan carries: with no pass to be had, only directly.
	if free := cmp.Or(o.e.freeShare, MaxShare); o.Offer.Bytes > free && o.Offer.Bytes <= max {
		c, cancel := context.WithTimeout(ctx, openWaitDefault)
		if o.named && namedAt(ctx, relay).Relay == relaylist.Nines(namedAt(ctx, relay).Digits) || !pass.have(c) {
			max = free
		}
		cancel()
		if o.Offer.Bytes > max && relayOnly {
			return nil, ErrTooBig{o.Offer, max, pass.why}
		}
	}
	relayed, spend := o.Offer.Bytes, pass // what the relay is asked to carry, and the pass for it
	if o.Offer.Bytes > max {
		o.Offer.Direct, relayed, spend = max, 0, &sharePass{}
	}
	var at anonshare.At
	var op anonshare.Opened
	// The address is registered while the box opens: neither needs what the
	// other brings, and the code needs both (TestCodeRoundTrips).
	var served *serving
	if o.named {
		at = namedAt(ctx, relay) // a relay on no list: the configured relay's id (relaylist.Nines)
		served = o.listen(ctx, relay)
		op, err = openShareAt(ctx, relay, at, relayed, spend, true)
		if err != nil {
			served.drop()
			return nil, openErr(ctx, relay, err)
		}
	} else {
		failed := map[string]bool{}
		var tried, skipped []string
		region := ""     // a full relay's: its next is in the same region first
		reached := false // a relay answered, if only to refuse
		// a relay gone (Reissue's, or one that did not answer): the list
		// may have dropped it or named its replacement; pickRelay fetches
		// it on every use, so the next pick sees that
		rctx, hosts, stop := ctx, []string(nil), func() {}
		if local && !o.relayOnly {
			rctx, hosts, stop = untilSilent(ctx)
		}
		defer stop()
		for {
			r, ok := pickRelay(rctx, failed, avoid, region)
			if silent(rctx) {
				ok, err = false, ErrUnreachable{strings.Join(hosts, ", "), errSilent}
			}
			if !ok {
				if !reached && local && !o.relayOnly && ctx.Err() == nil {
					stop() // nothing more is asked
					l, lerr := o.local(ctx)
					if lerr == nil {
						return l, nil
					}
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					if errors.Is(lerr, lan.ErrRefused) { // what the person can change
						return nil, lerr
					}
					debugf("no local share either: %v", lerr)
				}
				return nil, ErrNoRelay{tried, err}
			}
			relay, at = r.Host(), listedAt(ctx, r.ID)
			served = o.listen(ctx, relay)
			op, err = openListed(rctx, relay, at, relayed, spend)
			if err == nil {
				stop()
				break
			}
			served.drop()
			if silent(rctx) {
				tried = append(tried, relay)
				continue
			}
			err = openErr(ctx, relay, err)
			if !elsewhere(err) {
				return nil, err
			}
			reached = reached || !errors.As(err, new(ErrUnreachable))
			failed[relay], tried, region = true, append(tried, relay), r.Region
			skipped = append(skipped, "share relay "+relay+" ("+why(err)+")")
		}
		o.relay = relay
		if len(skipped) > 0 {
			o.Fallback = "skipped " + strings.Join(skipped, ", ") + "; this share uses share relay " + relay + ", which its code names"
			o.FallbackRelay = relay
		}
	}
	mb := op.Mailbox.(*anonshare.HTTPMailbox)
	o.mb = mb
	o.pause.before(o.e, mb, false)
	if o.relayOnly && mb.Signal() { // the relay carries no files and this side goes nowhere else: say so before a code
		served.drop()
		o.end()
		if pass.held == nil && pass.why != nil { // its person has Plus: that is the reason
			return nil, fmt.Errorf("%w (Plus: %w)", mb.Paused(), pass.why)
		}
		return nil, mb.Paused()
	}
	if o.Offer.Paused = pausedAs(mb.Paused()); o.Offer.Paused != "" && o.Offer.Direct == 0 { // known only now: its address must say it (listenShare)
		served.drop()
		served = o.listen(ctx, relay)
	}
	if o.Offer.OnlyDirect() && pass.held == nil {
		o.noPass = pass.why
	}
	if err := served.wait(); err != nil {
		o.end()
		return nil, err
	}
	if hook := envOf(ctx).servedHook; hook != nil {
		hook(o.addr.Address())
	}
	number, err := codeNumber(at, op.Channel)
	if err != nil {
		o.end()
		return nil, err
	}
	code, pw, err := anonshare.NewCode(number)
	if err != nil {
		o.end()
		return nil, err
	}
	o.Code, o.Link, o.Expires = code, anonshare.ShareLink(code), op.Expires
	o.sd = anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: op.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), envOf(ctx).recNow)
	return o, nil
}

// openWaitDefault bounds an open at a listed relay: one that takes the
// connection and answers nothing is skipped as one that refuses it.
const openWaitDefault = 15 * time.Second

// openListed is openShareAt at a listed relay within the env's open wait
// (openWaitDefault); past it, ErrUnreachable (the caller's own end stays
// ctx's).
func openListed(ctx context.Context, relay string, at anonshare.At, bytes int64, pass *sharePass) (anonshare.Opened, error) {
	openWait := openWaitDefault
	if d := envOf(ctx).openWait; d > 0 {
		openWait = d
	}
	octx, cancel := context.WithTimeout(ctx, openWait)
	defer cancel()
	op, err := openShareAt(octx, relay, at, bytes, pass, false)
	if err != nil && ctx.Err() == nil && octx.Err() != nil {
		return op, ErrUnreachable{relay, fmt.Errorf("no answer in %v", openWait)}
	}
	return op, err
}

// elsewhere is an open refused for this relay alone, which another listed
// relay may take: no answer, not a share relay, no room (ErrBusy: its
// session cap), a relay that does not carry the share (ErrNotHere: not its
// Plus tier), or this network's day budget at it (each relay keeps its
// own). Not: a share over the cap (the same at every relay), the rate
// limit (said as it is, not multiplied by the relays), the free relay
// paused (ErrPaused, notice 21: paused fleet-wide, every relay says so) or
// the pass held by another relay (ErrHeld: every relay asks the issuer),
// or the pass refused (ErrPass: the person is told; the pass is kept).
func elsewhere(err error) bool {
	return errors.As(err, new(ErrUnreachable)) || errors.As(err, new(ErrNotShareRelay)) || errors.Is(err, anonshare.ErrBusy) ||
		errors.Is(err, anonshare.ErrNotHere) || errors.Is(err, anonshare.ErrBudget) && strings.HasPrefix(err.Error(), dayBudget)
}

// dayBudget begins relay-core's day budget refusal (Limits.dayErr;
// TestDayBudgetFailsOver fails when it changes).
const dayBudget = "this network relayed its "

// DaySpent is whether err is a relay's refusal because this network used the
// free amount of the day, which a share with a Plus pass is not held to.
func DaySpent(err error) bool {
	var none ErrNoRelay
	if errors.As(err, &none) && none.Err != nil {
		err = none.Err
	}
	return isBudget(err, dayBudget)
}

// why is a skipped relay's refusal, without its next step.
func why(err error) string {
	if errors.As(err, new(ErrUnreachable)) {
		return "no answer"
	}
	if errors.As(err, new(ErrNotShareRelay)) {
		return "not a share relay"
	}
	what, _, _ := strings.Cut(err.Error(), "; ")
	return what
}

// measure is the offer of paths from their sizes alone (no file is read).
func measure(paths []string) (offer, error) {
	var o offer
	for _, p := range paths {
		o.Names = append(o.Names, filepath.Base(filepath.Clean(p)))
		err := filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				o.Dirs++
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			o.Files++
			o.Bytes += fi.Size()
			return nil
		})
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// Close cancels a share that Run never ran or that is still running: the
// code stops working, the receiver (if any) is told, both streams end, and
// the share's address is no longer served. The Plus pass of a share no
// receiver joined is given back; its error is ErrPassNotKept. A joined
// one's Run settles (settlePass).
func (o *Outgoing) Close() error {
	o.end()
	return o.returnPass(nil)
}

// Suspend is Close for an app its phone is about to suspend: the receiver
// reads that (anonshare.ErrPeerSuspended). Call it before cancelling
// Run's ctx with ErrSuspended. The pass is back when it returns: the app
// may not run again.
func (o *Outgoing) Suspend() error {
	o.endOnce(func() bool { return cancelIn(suspendWait, o.mb, o.closing(anonshare.ReasonSuspended)) })
	return o.returnPass(nil) // suspended
}

// closing sends this share's CLOSE with reason.
func (o *Outgoing) closing(reason string) func(context.Context) error {
	return func(c context.Context) error {
		return o.mb.Send(c, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(reason)})
	}
}

// end is Close without the pass.
func (o *Outgoing) end() {
	o.endOnce(func() bool { return cancelOn(o.e, o.mb, o.closing(anonshare.ReasonCancelled)) })
}

// endOnce ends the share, once; a call beside another waits for it. tell
// sends the CLOSE and is whether the relay took it.
func (o *Outgoing) endOnce(tell func() bool) {
	select {
	case o.ending <- struct{}{}:
	default:
		<-o.ended
		return
	}
	defer close(o.ended)
	o.untold = !tell()
	if o.ln != nil {
		_ = o.ln.Close()
	}
}

// returnPass gives back, once, the pass of a share that ended (end) with
// err before a receiver joined, and is err, as ErrPassNotKept (to each
// caller) when the pass was not kept.
func (o *Outgoing) returnPass(err error) error {
	if o.joined.Load() {
		return err
	}
	o.passMu.Lock()
	defer o.passMu.Unlock()
	if o.pass != nil {
		if why := o.pass.giveBack(err); why != nil { // a later call gives back nothing
			o.passErr = why
		}
	}
	return notKept(err, o.passErr)
}

func (o *Outgoing) takePass() *sharePass {
	o.passMu.Lock()
	defer o.passMu.Unlock()
	pass := o.pass
	o.pass = nil
	return pass
}

// ErrNotServed is a share whose address its sender could not register
// with the relay's nf1 host: no code was made and nothing was sent.
type ErrNotServed struct {
	Relay string
	Err   error
}

func (e ErrNotServed) Error() string {
	if nfnet.CodeOf(e.Err) == nfnet.CodeUnreachable { // its text is the retry's last error ("context canceled")
		return fmt.Sprintf("this device could not register the share's address with the relay %s: no answer within %v", e.Relay, listenWait)
	}
	return "this device could not register the share's address with the relay " + e.Relay + " (" + e.Err.Error() + ")"
}
func (e ErrNotServed) Unwrap() error { return e.Err }

// listen mints the share's nf1 address at its relay's nf1 host and
// registers it there (the sender's agent): before the code exists, so a
// sender that cannot serve it (a browser, a relay that refuses the agent)
// shows no code that fails once a receiver claims it.
func (o *Outgoing) listen(ctx context.Context, relay string) *serving {
	ctx, cancel := context.WithCancel(ctx)
	s := &serving{cancel: cancel, done: make(chan struct{})}
	paths, direct := &agent.PathLog{}, o.Offer.OnlyDirect() // read here: the relay's answer changes the offer meanwhile
	go func() {
		defer close(s.done)
		var l *nf1.Listener
		if l, s.ln, s.err = listenShare(ctx, relay, o.relayOnly, direct, paths); s.err == nil {
			s.keep = func() { o.addr, o.ln, o.paths = l, s.ln, paths }
		}
	}()
	return s
}

// serving is a registration under way (Outgoing.listen): one of wait and
// drop ends it.
type serving struct {
	cancel context.CancelFunc
	done   chan struct{}
	ln     *nfnet.Listener
	err    error
	keep   func()
}

// wait returns once the address is registered, the share's from then on.
func (s *serving) wait() error {
	defer s.cancel() // the first registration only: the agent outlives it
	<-s.done
	if s.err == nil {
		s.keep()
	}
	return s.err
}

// drop gives the registration up: the relay opened no box for it.
func (s *serving) drop() {
	s.cancel()
	<-s.done
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

// listenShare mints a share's address at relay's nf1 host and serves it
// there; directOnly: its sessions go only directly.
func listenShare(ctx context.Context, relay string, relayOnly, directOnly bool, paths *agent.PathLog) (*nf1.Listener, *nfnet.Listener, error) {
	e := envOf(ctx)
	cfg, mode := e.nf1Config(relay), e.nf1Mode(relayOnly)
	l, _, err := nf1.Mint(cfg.Relay)
	if err == nil && mode != nfnet.DirectOff {
		l, err = l.WithDirect()
	}
	if err == nil && directOnly {
		l, err = l.WithAnonymous()
	}
	if err != nil {
		return nil, nil, err
	}
	cfg.PathLog = paths
	var id [4]byte
	_, _ = rand.Read(id[:])
	cfg.Agent = "share-" + hex.EncodeToString(id[:])
	lctx, lcancel := context.WithTimeout(e.withDevice(ctx), listenWait) // the first registration only: the agent outlives it
	defer lcancel()
	if e.nf1Agent != nil {
		lctx = e.nf1Agent(lctx)
	}
	lo := nfnet.ListenOptions{Address: l, Share: true, Direct: mode}
	if mode != nfnet.DirectOff && e.browserDirect != nil {
		lo.BrowserDirect = e.browserDirect(e.stunOf(relay)) // a receiving page's direct path
	}
	ln, err := nfnet.Listen(lctx, cfg, "share", lo)
	if err != nil {
		if msg, ok := overLimit(err); ok {
			return nil, nil, ErrAddressRefused{cfg.Relay, msg}
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, ErrNotServed{cfg.Relay, err}
	}
	return l, ln, nil
}

// The transfer runs on the one nf1 path:
// after CPace on the box the sender mints a capability nf1 address at the
// share relay's nf1 host, binds it to the box and sends it sealed
// (send/share.Offer); the receiver dials it (send/share.Claim). The box
// carries signalling only: the OFFER, ACCEPT or DECLINE and the sender's
// END as sealed WORDs (recOffer...), and CLOSE. The sender's address serves
// the one transfer the offer names (its manifest digest, which each
// session's first bytes must carry) and nothing after the transfer's
// verdict: the listener closes there. Every nf1 session, at both ends,
// runs under the share's end bounds (share.Watch).

// maxSessions bounds the sessions the sender serves at once: whoever holds
// the address may open them.
const maxSessions = 16

// listenWait bounds the sender's registration of its nf1 address.
const listenWait = 30 * time.Second

// openBound bounds one nf1 session's open at the receiver.
const openBound = time.Minute

// receiveOutage is how long a receive goes on opening nf1 sessions while
// none opens (xfer.Receiving.Outage): several opens' bounds, since one open
// asks a relay that is away again until openBound. The box ends the share
// itself once its own connection to the relay was gone for a minute.
const receiveOutage = 4 * openBound

// answered is an open that something answered with a refusal another open
// would only repeat: xfer counts it as a failed session, not an outage.
type answered struct{ error }

func (e answered) Unwrap() error        { return e.error }
func (e answered) Is(target error) bool { return target == xfer.ErrRefused }

// endWordWait bounds the receiver's wait for the sender's END word over
// the box once it kept what it committed (the word only ends both sides
// together: nothing is kept or removed on it), and the sender's sending
// of it.
const endWordWait = 5 * time.Second

// boxWordWait bounds the receiver's wait for the box to say why the share
// ended, once the relay treats its address as one of no share (why).
const boxWordWait = 5 * time.Second

// errOtherTransfer refuses a session that names another transfer than the
// one the address serves (or comes after the verdict).
var errOtherTransfer = errors.New("this share serves another transfer, or has ended; ask the sender for a new code")

// manifestDigest is an offer's manifest SHA-256 (hex) as bytes, the
// transfer id; a bad one is an offer this version cannot take.
func manifestDigest(h string) ([]byte, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, errOldOffer
	}
	return b, nil
}

// errOldOffer is an OFFER without a manifest digest: an older nfltr.
var errOldOffer error = versionErr("the sender's nfltr is older and cannot send to this one; both sides need the same nfltr release: update it (brew upgrade nfltr, or the app), then share again")

// versionErr is the other side's nfltr too old for this one: it is
// anonshare.ErrVersion (the app words that as its update message).
type versionErr string

func (e versionErr) Error() string { return string(e) }
func (e versionErr) Unwrap() error { return anonshare.ErrVersion }

// Run waits for the receiver, offers, and sends once it accepts; it
// succeeds only on the receiver's xfer OK (every chunk and each file's
// BLAKE3 root checked where it landed). connected is called when a
// receiver paired, sent with each growth of the bytes the receiver holds
// (verified and written, as it tells them: first what its stage held from
// an earlier try; the whole offer only with its OK) (either may be nil).
// Cancelling ctx ends the share and tells the receiver. A receiver that
// leaves is ErrReceiverGone; the relay lost before a receiver joined is
// ErrRelayLost (Reissue, or Close to give up). A share no receiver joined
// gives its Plus pass back. Whatever the outcome the code is spent: share
// again for a new one. A failure gives the Plus pass back (settlePass).
// After a success the share's address serves nothing
// more, and what its listener still drains (bounded) goes on after Run
// returned: nothing of the share waits for it, and the program may exit.
func (o *Outgoing) Run(ctx context.Context, connected func(), sent func(n int64)) (res Result, err error) {
	defer endMailbox(o.mb, ctx)
	ln := o.ln // registered by Share, before the code
	defer func() {
		if err != nil {
			_ = ln.Close()
		}
	}()
	defer func() { err = o.directEnd(err) }()
	tr := newTravel(o.relayOnly)
	defer func() {
		if o.joined.Load() {
			err = o.settlePass(err, tr.direct())
		}
	}()
	id, err := manifestDigest(o.Offer.Manifest)
	if err != nil {
		o.end()
		return Result{}, o.returnPass(err)
	}
	o.pause.listen(o.OnNetwork)
	s, err := share.Offer(ctx, o.sd, joinWatch{o.mb, &o.joined}, o.addr)
	if err != nil {
		err = o.pause.over(err)
		o.end()
		if ctx.Err() != nil {
			return Result{}, o.returnPass(untoldIf(o.untold, ctx.Err()))
		}
		err = forgotten(err, ErrReceiverGone)
		if lost, ok := err.(ErrConnLost); ok && !o.Local {
			return Result{}, ErrRelayLost{o.relay, lost} // Reissue's, or Close's, to give back
		}
		return Result{}, o.returnPass(err)
	}
	// The address was served before the code existed (listen); the
	// receiver dials it after the OFFER, which follows.
	if connected != nil {
		connected()
	}
	ch := s.Pair()
	o.pause.allow(o.e, s, ch)
	of := o.Offer
	o.passMu.Lock()
	of.Plus = o.pass != nil && o.pass.held != nil
	o.passMu.Unlock()
	body, _ := json.Marshal(of)
	if err := ch.Send(ctx, recOffer, body); err != nil {
		return Result{}, endOn(ctx, o.mb, s, err, ErrReceiverGone)
	}
	t, _, err := o.pause.recv(ctx, ch) // the receiver's answer: no limit (a person decides)
	switch {
	case err != nil:
		return Result{}, endOn(ctx, o.mb, s, err, ErrReceiverGone)
	case t == recDecline:
		closeSession(s, anonshare.ReasonDeclined)
		return Result{}, anonshare.ErrDeclined
	case t != recAccept:
		closeSession(s, anonshare.ReasonFailed)
		return Result{}, anonshare.ErrRecord
	}
	learnAddress(ln) // the receiver's direct path asks for it a few round trips from now
	tr.start()
	bye := sync.OnceFunc(func() { // the share went well: this side's report, then its CLOSE
		o.passMu.Lock()
		tr.used.Store(o.usesPass(tr.direct()))
		o.passMu.Unlock()
		tr.report(ctx, o.mb, o.OnPath)
		closeSession(s, anonshare.ReasonDone)
	})
	pulse := newPulse(o.OnNetwork, o.mb, o.Local)
	o.pause.moving(pulse, true) // accepted: from here the transfer waits only for the network
	defer pulse.Stop()
	defer func() { err = networkDead(ctx, pulse, err) }()
	a, err := o.serve(ctx, ch, ln, id, sent, tr, pulse, bye)
	if errors.Is(err, ErrUnconfirmed) { // after the OK: this side is done, whatever ctx does
		closeSession(s, anonshare.ReasonDone)
		return Result{}, err
	}
	if err != nil {
		return Result{}, endOn(ctx, o.mb, s, err, ErrReceiverGone)
	}
	if !a.OK { // refused (its disk full, say)
		closeSession(s, anonshare.ReasonDeclined)
		return Result{}, ErrRefused{a.Message}
	}
	bye()
	return Result{a.Files, a.Bytes}, nil
}

// learnAddress has ln ask its relay for this device's public address
// (nfnet.Listener.LearnAddress); nothing on a local share. The receiver gets
// it only on its request, which it makes once its person accepted.
func learnAddress(ln listener) {
	if l, ok := ln.(interface{ LearnAddress() }); ok {
		l.LearnAddress()
	}
}

// serve serves the offer's one transfer (id) on ln until its verdict: the
// final answer of a session (OK, or a refusal). No session is served
// after it, and the listener closes: after an OK once this side's END went,
// serve not waiting for its drain. The receiver's CLOSE or the box's end
// (ch's read), ln's end or ctx's end the serving too. bye sends this
// side's CLOSE after a share that went well: serve calls it itself when
// the receiver waits for it (sayEnd), else its caller does.
func (o *Outgoing) serve(ctx context.Context, ch pair.Channel, ln listener, id []byte, sent func(int64), tr *travel, pulse *share.Pulse, bye func()) (xfer.Answer, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex // Serving's calls of all sessions, one at a time
	// What the sender shows is what the receiver holds, as its sessions
	// tell it (of their counts, the largest): the first is what its stage
	// held (a resume), which did not travel now.
	first, shown := int64(-1), int64(0)
	sv := xfer.Serving{
		Delivered: func(n int64) {
			mu.Lock()
			defer mu.Unlock()
			if first < 0 {
				first = n
				if n > 0 && o.OnHeld != nil {
					o.OnHeld(n)
				}
			}
			if n <= shown {
				return
			}
			d := n - shown
			shown = n
			tr.moved(shown - first)
			if shown >= o.Offer.Bytes { // the receiver holds every byte: what is left is its commit and the end's words
				o.pause.moving(pulse, false)
			}
			if sent != nil {
				sent(d)
			}
		},
		File: func(i int, n int64) {
			mu.Lock()
			defer mu.Unlock()
			if o.OnFile != nil {
				o.OnFile(i, n)
			}
		},
	}
	var ended atomic.Bool
	type final struct {
		a xfer.Answer
		c net.Conn // the session that took the verdict, its clean end not yet given
	}
	verdict := make(chan final, 1)
	// A file is not the offered one any more: no session can complete.
	// The share ends once the receiver was told which.
	changed := make(chan error, 1)
	var source atomic.Pointer[error]
	slots := make(chan struct{}, maxSessions)
	var wg, sessions sync.WaitGroup // sessions: every session served, until its own Close returned
	var admit sync.Mutex            // sessions' Add, and its end (served): none is added once serve waits for them
	served := false
	var owed atomic.Bool // a session's Close gave up on a peer that acknowledged nothing (settle), or the settled share reset it (left)
	var left openSessions
	var legs legMoves
	defer o.pause.during(func() { left.cut(); legs.forget() })()
	accepted := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				accepted <- err
				return
			}
			if !left.add(c) { // the settled share waits for no session any more
				continue
			}
			o.reached.Store(true)
			pulse.Note()      // the receiver proved the address's secret on it just now: it is there, whatever its other sessions still wait for (its asks, share.Pulse.Ask)
			if ended.Load() { // after the verdict: refused
				settle(c, &owed)
				left.done(c)
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				_ = c.Close()
				left.done(c)
				continue
			}
			admit.Lock()
			if served {
				admit.Unlock()
				<-slots
				settle(c, &owed)
				left.done(c)
				continue
			}
			sessions.Add(1)
			admit.Unlock()
			go func() {
				defer sessions.Done()
				defer left.done(c)
				defer func() { <-slots }()
				w := share.WatchPulse(legs.movable(c), pulse)
				a, ok, err := serveSession(sctx, w, id, o.src, sv, &ended, &owed)
				if errors.Is(err, xfer.ErrChanged) || errors.Is(err, xfer.ErrUnread) {
					source.Store(&err)
					if a.Changed != "" || a.Refused == xfer.RefusedUnread {
						select {
						case changed <- err:
						default:
						}
					}
				}
				if ok { // no session after it: ended, then serve ends it and closes ln
					verdict <- final{a, w}
				}
			}()
		}
	}()
	box := make(chan error, 1)
	kept := make(chan struct{}) // closed: the receiver said over the box that it has every file (recKept)
	bctx, unbox := context.WithCancel(ctx)
	defer unbox()
	wg.Add(1)
	go func() { // the receiver sends only its path's changes and that it is at work during the transfer: a read ends on its CLOSE or the box's end
		defer wg.Done()
		for {
			t, b, err := o.pause.recv(bctx, ch)
			if err == nil && t == recKept && o.pause.count() > 0 && !closedNow(kept) {
				close(kept)
				continue
			}
			if err == nil && t == recBusy && len(b) == 0 { // the receiver is at work on what it holds: as alive as a byte says
				pulse.Note()
				pulse.Work() // the sessions wait for its answer however long the work takes, a bound past its last word
				continue
			}
			if err == nil && t == recArrived && len(b) == 8 {
				o.arrived.Store(max(o.arrived.Load(), int64(min(binary.BigEndian.Uint64(b), uint64(o.Offer.Bytes))))) // #nosec G115 -- at most the offer's
				continue
			}
			if err == nil && t == recMoving { // for the relay (sayMoving)
				continue
			}
			if err == nil && t == recPath && len(b) >= 1 && len(b) <= 2 {
				path, why := "", ""
				switch b[0] {
				case pathDirect:
					path = ReasonDirectInternet
				case pathDirectLAN:
					path = ReasonDirectLAN
				case pathPunched:
					path = ReasonPunched
				}
				if len(b) == 2 && int(b[1]) < len(pathWhy) && path == "" {
					why = pathWhy[b[1]]
					if o.relayOnly { // this side's own choice, whatever the receiver names
						why = ReasonRelayOnly
					} else if why == ReasonRelayOnly { // the receiver's choice: this side's peer is relay only
						why = ReasonPeerRelayOnly
					}
				}
				tr.on(path, why)
				if o.OnPath != nil { // an accepted nf1 session knows only direct or relayed: the receiver says which direct path, and why relayed
					o.OnPath(path != "" && path != ReasonPunched, cmp.Or(path, why, ReasonDirectLost))
				}
				continue
			}
			if err == nil {
				err = anonshare.ErrRecord // a word the receiver does not send
			}
			box <- err
			return
		}
	}()
	var fin final
	var err error
	select {
	case fin = <-verdict:
	case err = <-changed:
	case err = <-box:
	case <-kept: // a pause cut the session its answer was on
		fin.a = o.keptAnswer()
	case err = <-accepted:
	case <-ctx.Done():
		err = ctx.Err()
	}
	settled := func() { // a verdict that is in stands, whatever else ended the serving
		if err != nil {
			select {
			case fin = <-verdict:
				err = nil
			default:
				if closedNow(kept) {
					fin.a, err = o.keptAnswer(), nil
				}
			}
		}
	}
	settled()
	cancel()
	closed := func() { // the listener closed, every goroutine of the serving returned
		unbox()
		_ = ln.Close()
		wg.Wait()
		sessions.Wait()
	}
	if err != nil {
		closed()
		settled()
		if why := source.Load(); err != nil && why != nil { // the receiver's CLOSE was its answer to that
			err = *why
		}
	}
	switch {
	case err != nil:
		if fin.c != nil {
			_ = fin.c.Close()
		}
		return fin.a, err
	case !fin.a.OK: // a refusal: its session's clean end, then the listener
		_ = fin.c.Close()
		closed()
		return fin.a, nil
	}
	if fin.c == nil { // kept: the receiver said it over the box, and waits there for this side's word
		bound, done := context.WithTimeout(context.WithoutCancel(ctx), endWordWait)
		_ = ch.Send(bound, recEnd, nil)
		done()
		closed()
		return fin.a, nil
	}
	err = o.sayEnd(ctx, ch, fin.c, &owed, bye, func() bool { return o.keptAfter(ctx, kept, box) })
	unbox()
	if err != nil {
		closed()
		return fin.a, err
	}
	// The share is settled. Every session's own Close has returned by
	// now: the peer took what the session wrote, or the session ended
	// (the receiver resets its sessions as it leaves). The listener's
	// Close then only resets what is left and drains, owing nobody a
	// byte: it goes on in the background, and neither Run nor the program
	// waits for it. Only a Close that gave up on a peer that acknowledged
	// nothing (owed) reset its session itself: that reset still has to
	// reach the peer, so the listener's Close, which waits a grace for
	// it, comes first (relay spec/AgentStop.tla ExitSettled, Settled,
	// ExitAfterEnd; mutant exit-inside-close).
	admit.Lock()
	served = true
	admit.Unlock()
	// A session whose far end stays up and neither acknowledges its end
	// nor resets it (an acknowledgement lost on the way, a receiver that
	// left it open) holds its Close for the link's idle bound (30 s), and
	// the share's end with it, past the relay's word that the receiver
	// left (20 s): this side's end report was then dropped. The share is
	// settled, so no session has a byte left that anyone waits for: past
	// settledWait each one still open is reset, as a Close that gave up
	// resets its own (owed: the listener's Close, and its grace, first;
	// TestShareEndResetsASilentSession).
	sweep := time.AfterFunc(settledWait, func() {
		if left.reset() {
			owed.Store(true)
		}
	})
	defer sweep.Stop()
	sessions.Wait()
	if owed.Load() {
		closed()
		return fin.a, nil
	}
	envOf(ctx).drains.Go(func() { _ = ln.Close() })
	wg.Wait()
	return fin.a, nil
}

// closeGaveUp tells a Close that failed because the session ended (the
// peer's reset, a cut path: at once) from one that gave up itself on a
// peer that acknowledged nothing and reset the session: nfnet's Close
// waits 15 s for the acknowledgement (relay/client/agent psCloseBound;
// TestShareEndWaitsForItsListenerWhenACloseGaveUp fails if that bound
// comes below this one).
const closeGaveUp = 10 * time.Second

// settledWait bounds a settled share's wait for its sessions' own Close:
// both words are exchanged, the receiver resets its sessions as it leaves,
// and a Close returns within a round trip of that. It is below closeGaveUp
// with room for the listener's Close after it: the share ends before a
// Close would give up, and before the relay tells this side the receiver
// left.
const settledWait = 3 * time.Second

// openSessions are the sessions a share's listener accepted whose Close
// has not returned, for the settled share's end.
type openSessions struct {
	mu   sync.Mutex
	open map[net.Conn]struct{}
	gone bool // reset ran: none is added
}

// add notes c, accepted; false once reset ran: c is reset, nothing serves it.
func (o *openSessions) add(c net.Conn) bool {
	o.mu.Lock()
	if !o.gone {
		if o.open == nil {
			o.open = map[net.Conn]struct{}{}
		}
		o.open[c] = struct{}{}
		o.mu.Unlock()
		return true
	}
	o.mu.Unlock()
	resetSession(c)
	return false
}

// done: c's Close returned.
func (o *openSessions) done(c net.Conn) {
	o.mu.Lock()
	delete(o.open, c)
	o.mu.Unlock()
}

// reset resets every session still open, whose Close then returns, and
// reports whether there was one.
func (o *openSessions) reset() bool {
	o.mu.Lock()
	o.gone = true
	open := o.open
	o.open = nil
	o.mu.Unlock()
	for c := range open {
		resetSession(c)
	}
	return len(open) > 0
}

// cut resets every session open now, for a pause; others are added after it.
func (o *openSessions) cut() {
	o.mu.Lock()
	open := slices.Collect(maps.Keys(o.open))
	o.mu.Unlock()
	for _, c := range open {
		resetSession(c)
	}
}

// resetSession cuts c, an accepted session: a Close of it under way
// returns (nfnet Conn.Reset).
func resetSession(c net.Conn) {
	if r, ok := c.(interface{ Reset() error }); ok {
		_ = r.Reset()
		return
	}
	_ = c.SetDeadline(time.Now())
}

// settle closes c, a session of a share's listener, and sets owed when the
// Close gave up (closeGaveUp): what c wrote may not have arrived, and its
// reset is still on its way.
func settle(c net.Conn, owed *atomic.Bool) {
	at := time.Now()
	if err := c.Close(); err != nil && time.Since(at) >= closeGaveUp {
		owed.Store(true)
	}
}

// sayEnd gives the sender's word once xfer's OK settled the share: the
// clean end of the final session c (on nf1), then END over the box,
// whatever ctx does by then. Both go before the listener closes: its drain
// waits for the receiver's end of c, which the receiver may hold until
// the END (each waited out its 5 s bound for the other;
// TestShareEndsAtItsLastByte).
//
// The share is sent only once the receiver answered on c that it kept
// what it committed (sessKept, behind its OK): this side's Close of c, its
// listener's close (a page's data channel) and the box's CLOSE each cut
// that answer while it is in flight. So c first gets a half close only,
// and sayEnd reads the answer: nothing closes before, however long the
// path takes to deliver. The answer in, the share is sent whether or not
// the END goes; when it does not, this side's CLOSE goes at once (bye: the
// receiver had no END to end on). When c ends without the answer (a
// reset, a dead path, a page's relayed session that ended, share.Watch's
// bound; ctx's end: the user gave up the wait) it can no longer come:
// the share is ErrUnconfirmed, whether or not the END went, since an END
// the relay took says nothing of the receiver (its network may be gone,
// it may have been cancelled before it kept). The receiver that committed
// keeps its files without this side's word (relaycore spec/ShareAddr.tla
// Answered, SendClose, DoneKept, CloseLosesNoWord; mutant end-says-sent;
// TestShareEndKeepsWhatLanded, TestShareEndWaitsOutABlip,
// TestShareEndUnconfirmedWithoutTheAnswer).
//
// c closes before the END goes: a receiver that has both words resets c
// at once, and a Close still waiting for its acknowledgement when that
// reset arrives waits out its bound (15 s, with the END sent first and no
// answer read: the 1 KiB cells of TestShareLossMatrix).
//
// A pause cuts c: the answer then comes over the box (kept waits for it).
func (o *Outgoing) sayEnd(ctx context.Context, ch pair.Channel, c net.Conn, owed *atomic.Bool, bye func(), keptOnBox func() bool) error {
	var noEnd error
	if h := envOf(ctx).endHook; h != nil {
		mb, _ := o.mb.(*anonshare.HTTPMailbox)
		noEnd = h(mb)
	}
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	giveUp := func() { _ = c.SetReadDeadline(time.Now()) }
	stop := context.AfterFunc(ctx, giveUp)
	uncut := o.pause.during(giveUp)
	var b [1]byte
	_, err := io.ReadFull(c, b[:])
	stop()
	uncut()
	kept := err == nil && b[0] == sessKept || o.pause.count() > 0 && keptOnBox()
	settle(c, owed)
	bound, done := context.WithTimeout(context.WithoutCancel(ctx), endWordWait)
	defer done()
	if err = noEnd; err == nil {
		err = ch.Send(bound, recEnd, nil)
	}
	if !kept {
		return ErrUnconfirmed
	}
	if err != nil {
		bye() // before this side's other sessions end
	}
	return nil
}

// keptAnswer is the verdict of a receiver that said over the box that it has
// every file.
func (o *Outgoing) keptAnswer() xfer.Answer {
	return xfer.Answer{OK: true, Files: o.Offer.Files, Bytes: o.Offer.Bytes}
}

// keptAfter waits, once a pause cut the session of the receiver's answer,
// until the receiver says over the box that it kept its files; false: the
// share ended without that word (box), or ctx did.
func (o *Outgoing) keptAfter(ctx context.Context, kept <-chan struct{}, box <-chan error) bool {
	select {
	case <-kept:
		return true
	case <-box:
		return closedNow(kept)
	case <-ctx.Done():
		return false
	}
}

// closedNow: c is closed.
func closedNow(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// serveSession serves one session c of the transfer id: it reads the
// session's transfer id and refuses another one (or any after the
// verdict); ok is a final answer, the transfer's verdict, which this
// session took first (ended): c is then left open for the sender's word
// on it (sayEnd), else closed. err is xfer's.
func serveSession(ctx context.Context, c net.Conn, id []byte, src *xfer.Source, sv xfer.Serving, ended *atomic.Bool, owed *atomic.Bool) (a xfer.Answer, ok bool, err error) {
	defer func() {
		if !ok {
			settle(c, owed)
		}
	}()
	got := make([]byte, len(id))
	if _, err := io.ReadFull(c, got); err != nil {
		return a, false, nil
	}
	if subtle.ConstantTimeCompare(got, id) != 1 || ended.Load() {
		_ = xfer.Refuse(c, errOtherTransfer.Error())
		return a, false, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	a, _, err = src.ServeContext(ctx, c, sv)
	if h := envOf(ctx).answerHook; h != nil {
		h()
	}
	if !stop() || err != nil || a.Part || !ended.CompareAndSwap(false, true) { // !stop(): ctx ended the serving and closed c
		return a, false, err
	}
	return a, true, nil
}

// closeSession sends the box session's CLOSE with reason, bounded.
func closeSession(s *anonshare.Session, reason string) {
	c, done := context.WithTimeout(context.Background(), 5*time.Second)
	_ = s.Close(c, reason)
	done()
}

// cancelWait bounds what a cancel (Ctrl-C) still does at the relay: its
// CLOSE and the relay's END after it, best effort, since a relay that
// does not answer must not hold the user's cancel (the normal end's
// waits, 5 s each, are not taken). A test makes it longer (env.cancelWait).
const cancelWait = 500 * time.Millisecond

// ErrUntold joins ctx.Err() when a cancel's CLOSE was not held by the
// relay within cancelWait: the other side may not have been told.
var ErrUntold = errors.New("the relay did not answer the cancel")

func untoldIf(untold bool, err error) error {
	if untold {
		return errors.Join(err, ErrUntold)
	}
	return err
}

// suspendWait is cancelWait for Suspend: nobody waits at a prompt, and iOS
// leaves an app about 5 s once its background time ends.
const suspendWait = 3 * time.Second

// cancelOn sends a cancel's CLOSE (send) and ends both streams of mb,
// all within cancelWait; told is whether the relay ended the session
// after it (so the other side learns of the cancel).
func cancelOn(e *env, mb box, send func(context.Context) error) (told bool) {
	wait := cancelWait
	if e != nil && e.cancelWait > 0 {
		wait = e.cancelWait
	}
	return cancelIn(wait, mb, send)
}

// cancelIn is cancelOn within wait.
func cancelIn(wait time.Duration, mb box, send func(context.Context) error) (told bool) {
	c, done := context.WithTimeout(context.Background(), wait)
	defer done()
	err := send(c)
	held := make(chan error, 1)
	go func() { held <- mb.CloseSend() }()
	select {
	case e := <-held:
		told = err == nil && e == nil
	case <-c.Done():
	}
	_ = mb.Close()
	return told
}

// endOn closes a paired share that broke and returns what to report:
// ctx.Err() after a cancel (the peer is told within cancelWait, else
// ErrUntold is joined); the peer's or the relay's end as is; gone when
// the peer left or its sessions stopped moving (share.ErrNoProgress; it
// is told this side cancelled); else err (the peer is told it failed).
func endOn(ctx context.Context, mb box, s *anonshare.Session, err, gone error) error {
	if ctx.Err() != nil {
		told := cancelOn(envOf(ctx), mb, func(c context.Context) error { return s.Close(c, anonshare.ReasonCancelled) })
		return untoldIf(!told, ctx.Err())
	}
	if errors.Is(err, share.ErrNoProgress) {
		err = goneBecause{gone, "its sessions moved nothing for a minute"}
	}
	err = forgotten(err, gone)
	ended := errors.Is(err, gone) || errors.Is(err, anonshare.ErrDeclined) || errors.Is(err, anonshare.ErrCancelled) || errors.Is(err, anonshare.ErrExpired) ||
		errors.Is(err, anonshare.ErrBudget) || errors.Is(err, anonshare.ErrPaused) || errors.Is(err, anonshare.ErrPeerFailed) || errors.Is(err, anonshare.ErrPeerSuspended) || errors.Is(err, anonshare.ErrPauseOver) || errors.Is(err, anonshare.ErrIncomplete)
	switch {
	case errors.As(err, new(ErrDirectOnly)): // the word every release has for a side that cannot go direct
		closeSession(s, anonshare.ReasonPaused)
	case errors.Is(err, gone): // a peer that hangs may wake: it reads that this side stopped
		closeSession(s, anonshare.ReasonCancelled)
	case !ended:
		closeSession(s, anonshare.ReasonFailed)
	}
	return err
}

// Target is a parsed code or link: parse it before claiming, since a claim
// uses the code up.
type Target struct {
	host   string // the relay to claim at instead of the listed one the code names ("": the list's)
	number string // the code's number, its channel then its relay (relaylist.List.Resolve at Claim)
	sec    anonshare.Secret
	// RelayOnly keeps the share on the relay: no address of this machine
	// is sent (set before Claim).
	RelayOnly bool
	local     bool // a code of the sender's own network: number is its address there (lan.Dial)
}

// Local: the code is one of the sender's own network.
func (t Target) Local() bool { return t.local }

// ParseTarget reads a code or a share link (the same code in an https
// fragment, link host ferry.nfltr.xyz only), as people type or paste it
// (anonshare.ParseCode). The code's number names its relay in the signed
// relay list (Claim); relay, when set, is claimed at instead (a lab).
func ParseTarget(relay, codeOrLink string) (Target, error) {
	return procEnv.parseTarget(relay, codeOrLink)
}

func (e *env) parseTarget(relay, codeOrLink string) (Target, error) {
	if n, pw, ok := lan.ParseCode(codeOrLink); ok && e.localNetwork() {
		return Target{local: true, number: n, sec: anonshare.Secret{Kind: anonshare.KindShare, Password: pw, Form: anonshare.FormWords}}, nil
	}
	n, pw, err := anonshare.ParseCode(codeOrLink)
	if errors.Is(err, anonshare.ErrUpdate) && lan.Form(codeOrLink) && e.localNetwork() {
		return Target{}, errors.New("not a code of a share on the local network: check it with the sender (like " + ExampleLocalCode + ")") // this program knows the form
	}
	if err != nil {
		return Target{}, err
	}
	return Target{host: relay, number: n, sec: anonshare.Secret{Kind: anonshare.KindShare, Password: pw, Form: anonshare.FormWords}}, nil
}

// Incoming is a claimed share whose offer waits for Accept or Decline.
// While it waits, one read watches the session: Gone is closed when the
// sender left or cancelled (Err says which).
type Incoming struct {
	Offer  Offer
	Landed Landed
	// Note, when set, is a line for the receiver's stderr: how the claim
	// went where the receiver did not ask (no chain at --relay).
	Note string
	// OnPath gets the path's changes (set before Accept; may be nil).
	OnPath PathFunc
	// OnNetwork gets the network's stalls and resumes while the transfer
	// runs (set before Accept; may be nil).
	OnNetwork NetFunc
	// OnManifest gets the offer's entries once accepted, and OnFile each
	// entry's progress (xfer.Receiving's Manifest and File; set before
	// Accept; may be nil).
	OnManifest func(xfer.Manifest)
	OnFile     func(index int, done, size int64)
	// OnHeld gets the bytes an earlier receive left here, when this one
	// resumes it, before the first count (set before Accept; may be nil).
	OnHeld func(held int64)
	// OnLanded is told once every file is checked and in its place; the end's
	// words with the sender follow.
	OnLanded func()
	// OnVerified gets each range of an entry once verified and written, and
	// the staged file to read it from (xfer.Receiving.Verified; set before
	// Accept; may be nil). It is never called while the relay list turns
	// relaylist.FeatureCopyBehind off.
	OnVerified func(index int, file string, from, to int64)
	behind     bool // OnVerified may be called: the list's word as the claim started
	relayOnly  bool
	claimed    time.Time // when its code was used
	passLink   bool      // AcceptPasses: a pass link is taken
	s          *anonshare.Session
	ch         pair.Channel // s's words
	target     nfnet.Target // the sender's nf1 address
	mb         box
	link       *carrier      // its carrier's state: a lost connection, not a gone sender
	first      chan recvd    // the watching read's result, once
	gone       chan struct{} // closed when that read ended the share
	err        error         // why, set before gone closes
	once       sync.Once
	untold     bool     // Close's CLOSE was not held by the relay within cancelWait
	e          *env     // its context's
	pause      *pausing // the claim's (Claiming)
	dialer     *shareDialer
}

// shareDialer opens a receive's nf1 sessions. It is made as the claim
// starts, so that the relay connection of the first session is up by the
// time the receiver accepts (ready): the pairing takes as many round trips
// through the relay as that connection's setup does. Nothing of the share
// goes on it before the code is proved and accepted (relay
// spec/FirstWords.tla QuietUnpaired). It is Accept's once Accept takes it,
// else whatever ends the share first closes it.
type shareDialer struct {
	sessionDialer
	relay  string                            // the claim's (nf1Config's host)
	events atomic.Pointer[func(nfnet.Event)] // Accept's
	left   atomic.Int64                      // the bytes still to receive: the path choice skips a share about to end
	taken  atomic.Bool
	paths  *agent.PathLog // its sessions' (PathFacts)
}

// newShareDialer is the dialer of a share claimed at host.
func newShareDialer(e *env, host string) (*shareDialer, error) {
	d := &shareDialer{relay: host, paths: &agent.PathLog{}}
	cfg := e.nf1Config(host)
	cfg.PathLog = d.paths
	cfg.Remaining = d.left.Load
	cfg.Events = func(ev nfnet.Event) {
		if on := d.events.Load(); on != nil {
			(*on)(ev)
		}
	}
	var err error
	d.sessionDialer, err = newSessionDialer(e, cfg)
	return d, err
}

// take is the dialer, once: false when the share ended first.
func (d *shareDialer) take() bool { return d.taken.CompareAndSwap(false, true) }

// PathFacts is what this side's sessions saw of their paths so far, without
// an address (nothing on a local share).
func (o *Outgoing) PathFacts() agent.PathFacts { return o.paths.Facts() }

// PathFacts is Outgoing.PathFacts at the receiver.
func (in *Incoming) PathFacts() agent.PathFacts {
	if in.dialer == nil {
		return agent.PathFacts{}
	}
	return in.dialer.paths.Facts()
}

// drop closes a dialer Accept did not take.
func (d *shareDialer) drop() {
	if d.take() { // no session of it
		_ = d.Close()
	}
}

// asks runs p's asks (share.Pulse.Ask) of the sender at t while relayed
// says the transfer is, until ctx ends and they did. An ask is one more
// session of the address, relayed and beside the receive's others, that ends
// as soon as the sender answered it: it names no transfer, so the sender
// serves nothing on it.
func (d *shareDialer) asks(ctx context.Context, p *share.Pulse, t nfnet.Target, relayed func() bool) {
	p.Ask(ctx, relayed, func(ctx context.Context, reached, alive func()) error {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { reached() }, GotFirstResponseByte: alive})
		c, _, err := d.dial(ctx, t, nfnet.DirectOff, true, nil)
		if err != nil {
			return err
		}
		_ = c.Reset() // it ends the whole session, and its error says nothing of the sender, who answered
		return nil
	})
}

// recvd is one word's read.
type recvd struct {
	t   pair.RecType
	b   []byte
	err error
}

// Claim claims the share, pairs, gets the sender's nf1 address and reads
// its offer. One mailbox serves the share from the claim to the end (its
// receive stream keeps this side attached at the relay while a person
// decides). An offer whose names are not plain file names, each once, is
// refused here (ErrBadOffer): every receiver joins them to a directory.
func Claim(ctx context.Context, t Target) (*Incoming, error) { return new(Claiming).Claim(ctx, t) }

// Claim is Claim with c's pauses, once.
func (c *Claiming) Claim(ctx context.Context, t Target) (_ *Incoming, err error) {
	if t.local {
		return c.claimLocal(ctx, t)
	}
	hops, err := resolveHops(ctx, t.number, t.host)
	if err != nil {
		return nil, err
	}
	dialer, err := newShareDialer(envOf(ctx), hops[0].host)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			dialer.drop()
		}
	}()
	own := -1 // --relay's id when listed: a code of another listed relay is claimed through it (chaining needs both listed)
	if t.host != "" {
		if a := namedAt(ctx, t.host); a.Relay != relaylist.Nines(a.Digits) {
			own = a.Relay
		}
	}
	home := hops[0].host // the sender's relay: its address names it
	if base, _, ok := chainedTo(ctx, hops[0], own); ok {
		home = strings.TrimPrefix(base, envOf(ctx).scheme())
	}
	dialer.ready(ctx, envOf(ctx).nf1Config(home).Relay, envOf(ctx).nf1Mode(t.RelayOnly))
	var note string
	id := anonshare.NewClaimID()
	link, host, mb, sid, err := claimAt(ctx, id, hops, own)
	if errors.Is(err, anonshare.ErrNoChain) { // not carried there, or its answer lost on the way: the same claim at the code's relay
		if hops, err = resolveHops(ctx, t.number, ""); err != nil {
			return nil, err
		}
		note = "nfltr: share relay " + t.host + " does not carry this code to its relay " + hops[0].host + "; claimed it there directly"
		link, host, mb, sid, err = claimAt(ctx, id, hops, -1)
	}
	if err != nil {
		return nil, openErr(ctx, host, err)
	}
	t.host = host
	t.sec.SID = sid
	if host != dialer.relay { // another of the code's relays had it
		dialer.drop()
		if dialer, err = newShareDialer(envOf(ctx), host); err != nil {
			endMailbox(mb, ctx)
			return nil, err
		}
	}
	return c.paired(ctx, t, mb, link, dialer, note, shareRelays(ctx, host, t.number))
}

// paired is Claim once mb holds the share: the pairing, the address (at one
// of relays) and the offer. An error leaves dialer to the caller.
func (c *Claiming) paired(ctx context.Context, t Target, mb box, link *carrier, dialer *shareDialer, note string, relays []string) (*Incoming, error) {
	behind := !envOf(ctx).relays.held().IsOff(relaylist.FeatureCopyBehind)
	p := &c.pause
	p.before(envOf(ctx), mb, true)
	p.listen(c.OnNetwork)
	s, target, err := share.Claim(ctx, mb, t.sec, relays...)
	if err != nil {
		err = p.over(err)
		if ctx.Err() != nil { // the sender reads who ended it, a paused one once it is back
			reason := anonshare.ReasonCancelled
			if errors.Is(context.Cause(ctx), ErrSuspended) {
				reason = anonshare.ReasonSuspended
			}
			told := cancelOn(envOf(ctx), mb, func(c context.Context) error {
				return mb.Send(c, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(reason)})
			})
			return nil, untoldIf(!told, ctx.Err())
		}
		if errors.Is(err, share.ErrNoProgress) {
			err = goneBecause{ErrSenderGone, "it paired and sent no address for a minute"}
		}
		endMailbox(mb, ctx)
		return nil, sessionErr(err, ErrSenderGone)
	}
	ch := s.Pair()
	p.allow(envOf(ctx), s, ch)
	octx, stop := s.Within(ctx, anonshare.HandshakeWait) // the offer follows the address: no person decides on the way, but its phone may pause it
	rt, body, err := p.recv(octx, ch)
	if err != nil && octx.Err() != nil && ctx.Err() == nil {
		err = goneBecause{ErrSenderGone, "it paired and sent no offer for a minute"}
	}
	stop()
	var of offer
	if err == nil && (rt != recOffer || json.Unmarshal(body, &of) != nil) {
		closeSession(s, anonshare.ReasonFailed)
		err = anonshare.ErrRecord
	}
	if err == nil {
		if err = of.checkNames(); err != nil {
			closeSession(s, anonshare.ReasonFailed)
			endMailbox(mb, ctx)
			return nil, err
		}
	}
	if err != nil {
		err = endOn(ctx, mb, s, err, ErrSenderGone)
		endMailbox(mb, ctx)
		return nil, err
	}
	if of.OnlyDirect() && t.RelayOnly { // refused before the person is asked: nothing could carry it
		closeSession(s, anonshare.ReasonPaused)
		endMailbox(mb, ctx)
		no := of.noDirect(false)
		no.Hidden = true
		return nil, no
	}
	in := &Incoming{e: envOf(ctx), claimed: time.Now(), behind: behind, Note: note, Offer: of, s: s, ch: ch, target: target, mb: mb, link: link, relayOnly: t.RelayOnly, pause: p, dialer: dialer, first: make(chan recvd, 1), gone: make(chan struct{})}
	go func() {
		// The sender sends nothing more until the transfer's end: what
		// arrives first is the share's end (the sender left or cancelled,
		// ctx), or, after Accept, the sender's END word.
		r := recvd{}
		r.t, r.b, r.err = in.pause.recv(ctx, ch)
		if r.err != nil {
			in.err = sessionErr(r.err, ErrSenderGone)
			close(in.gone)
			dialer.drop() // the share ended before its answer
		}
		in.first <- r
	}()
	return in, nil
}

// shareRelays are the nf1 relays a share claimed at host under number may
// be carried at (share.Claim): host's, and the one of the signed list the
// number names, which a relay the receiver chose chains the claim to.
func shareRelays(ctx context.Context, host, number string) []string {
	e := envOf(ctx)
	out := []string{e.nf1Config(host).Relay}
	for _, l := range []relaylist.List{e.relays.held(), builtinList} {
		for _, h := range l.Resolve(number) {
			out = append(out, e.nf1Config(h.Relay.Host()).Relay)
		}
	}
	return out
}

// claimAt claims the code at its first hop that has it (hops: the list's
// current suffix length, then, during a change, the previous). A hop
// whose split names another listed relay than own (own's id in the list;
// -1: none) is claimed through hop.host (anonshare.Client.ClaimVia); a
// code of no listed relay (99: the configured one) is claimed at
// hop.host as before. ErrNoChain: that relay does not carry it; claim it at
// the code's relay with the same id (anonshare.Client.ClaimID), which holds
// it for this claim if it got there. host is the relay claimed at (or the
// last tried).
func claimAt(ctx context.Context, id [16]byte, hops []hop, own int) (link *carrier, host string, mb *anonshare.HTTPMailbox, sid [16]byte, err error) {
	var older, lost error
	for _, h := range hops {
		link, host = &carrier{}, h.host
		c := link.client(ctx, h.host, envOf(ctx).dial())
		c.ClaimID = id
		c.At = h.at // a split that is not the share's spends nothing at the relay
		if base, pin, ok := chainedTo(ctx, h, own); ok {
			c.HomeBase, c.HomePin = base, pin
			mb, sid, err = c.ClaimVia(ctx, h.channel)
		} else {
			mb, sid, err = c.ClaimChannel(ctx, h.channel)
		}
		if errors.Is(err, anonshare.ErrClaimLost) { // it may have been this code's: said unless another hop has it
			lost = err
		}
		if errors.Is(err, anonshare.ErrUpdate) { // an older app's share there: maybe not this code's
			older = err
			continue
		}
		if !errors.Is(err, anonshare.ErrUsedOrWrong) {
			break
		}
	}
	if errors.Is(err, anonshare.ErrUsedOrWrong) && lost != nil {
		err = lost
	} else if errors.Is(err, anonshare.ErrUsedOrWrong) && older != nil {
		err = older
	}
	return link, host, mb, sid, err
}

// chainedTo is the listed relay (listedRelay) a claim at h's host is
// carried on to: another than own.
func chainedTo(ctx context.Context, h hop, own int) (base, pin string, ok bool) {
	if own < 0 || h.at.Relay == own {
		return "", "", false
	}
	return listedRelay(ctx, h.at)
}

// listedRelay is the address and the identity key pin of the relay a names
// in the held list (else the built-in one) at that list's digits: one a
// listed relay may chain to, and where a chained carrier moves
// (anonshare.Client.HomeBase): the list's word, not the chaining relay's.
func listedRelay(ctx context.Context, a anonshare.At) (base, pin string, ok bool) {
	for _, l := range []relaylist.List{envOf(ctx).relays.held(), builtinList} {
		if r, ok := l.Lookup(a.Relay); ok && l.CodeRelayDigits == a.Digits {
			return envOf(ctx).scheme() + r.Host(), listPin(envOf(ctx), r.Host()), true
		}
	}
	return "", "", false
}

// Gone is closed when the share ended while its offer waited (Err says
// why): the sender left, cancelled, or ctx ended.
func (in *Incoming) Gone() <-chan struct{} { return in.gone }

// Err is why Gone closed.
func (in *Incoming) Err() error {
	<-in.gone
	return in.link.lost(in.err)
}

// recv is the session's next word: the watching read's first.
func (in *Incoming) recv(ctx context.Context) (pair.RecType, []byte, error) {
	if in.first != nil {
		select {
		case r := <-in.first:
			in.first = nil
			return r.t, r.b, r.err
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}
	return in.pause.recv(ctx, in.ch)
}

// Close ends the share without an answer (a cancel): the sender is told,
// both streams end. Safe to call more than once, and from another
// goroutine than Accept's.
func (in *Incoming) Close() {
	in.once.Do(func() {
		in.dialer.drop()
		in.untold = !cancelOn(in.e, in.mb, func(c context.Context) error { return in.s.Close(c, anonshare.ReasonCancelled) })
	})
}

// Suspend is Close for an app its phone is about to suspend: the sender
// reads that (anonshare.ErrPeerSuspended). Call it before cancelling
// Accept's ctx with ErrSuspended.
func (in *Incoming) Suspend() {
	in.once.Do(func() {
		in.dialer.drop()
		in.untold = !cancelIn(suspendWait, in.mb, func(c context.Context) error { return in.s.Close(c, anonshare.ReasonSuspended) })
	})
}

// Tell sends the sender this side's CLOSE (a cancel) and ends nothing
// else: call it before cancelling Accept's ctx (then Close). It is
// Close's CLOSE (once): a later Close or Cancelled reports whether the
// relay held it.
func (in *Incoming) Tell() { in.Close() }

// Cancelled closes (Close) and returns ctx.Err(), joined with ErrUntold
// when the relay did not hold the cancel's CLOSE (the sender may not know).
func (in *Incoming) Cancelled(ctx context.Context) error {
	in.Close()
	return untoldIf(in.untold, ctx.Err())
}

// Decline tells the sender no; nothing is received.
func (in *Incoming) Decline(ctx context.Context) {
	in.dialer.drop()
	_ = in.ch.Send(ctx, recDecline, nil)
	in.once.Do(func() {
		closeSession(in.s, anonshare.ReasonDeclined)
		endMailbox(in.mb, context.Background())
	})
}

// ErrNotOffered is a transfer that differs from the offer the person
// accepted (names, counts or bytes): refused by its manifest before a byte
// is written. The sender is told.
var ErrNotOffered = errors.New("what the sender serves differs from what it offered; nothing was kept and the sender was told: ask the sender to share again")

// watchedSession is one nf1 session of the receive under the share's end
// bounds (share.Watch); Reset cuts the session under it.
type watchedSession struct {
	net.Conn // share.Watch(c)
	c        nf1Session
	direct   bool // opened on a direct path
	over     atomic.Bool
	end      *receiveEnd // its receive's (nil: none)
	ended    func()      // share.Opens' (nil: none)
	ending   atomic.Bool // its clean end began (Close)
	resetMu  sync.Mutex
	resetEnd chan struct{} // closed once the first Reset returned
	resetErr error
	carried  chan struct{} // its receive's (receiveSessions.carried); nil: none
	brought  bool          // its first bytes came
	done     atomic.Bool   // it was closed or reset
}

// freed: the session ended, and the receive's next may be its first.
func (s *watchedSession) freed() {
	s.done.Store(true)
	if s.ended != nil {
		s.ended()
	}
}

// receiveEnd is the end of a receive, shared by its sessions.
type receiveEnd struct {
	kept    chan struct{}  // closed once the receive kept its files (leave)
	closing sync.WaitGroup // the sessions' clean ends
}

// Close ends s cleanly; once s is over (leave) it is nothing. A session
// that ended before the final one (a Part answer) has nothing left to say
// once the receive kept its files: its end goes on in the background then,
// and the share does not wait for the sender's acknowledgement of it.
func (s *watchedSession) Close() error {
	if s.over.Load() {
		return nil
	}
	s.ending.Store(true)
	defer s.freed()
	if s.end == nil {
		return s.Conn.Close()
	}
	closed := make(chan error, 1)
	s.end.closing.Go(func() { closed <- s.Conn.Close() })
	select {
	case err := <-closed:
		return err
	case <-s.end.kept:
		return nil
	}
}

// leave ends the final session once both of the sender's words are in (or
// their bound passed): this side's answer that it kept went before them,
// and an end of ours waits for the other's acknowledgement (nfnet
// Conn.Close, Conn.Reset), which a sender that exited never sends. So the
// reset goes in the background and the share does not wait for it.
func (s *watchedSession) leave(e *env) {
	s.over.Store(true)
	if s.end != nil {
		close(s.end.kept) // once: a receive has one final session
	}
	e.drains.Go(func() { _ = s.Reset() })
}

// Reset cuts s once; a later call waits for the first and returns its
// error. The wait is on a channel, not a sync.Once: a reset is timed, and
// a bubble's clock stands still while a goroutine waits for a mutex.
func (s *watchedSession) Reset() error {
	s.resetMu.Lock()
	if end := s.resetEnd; end != nil {
		s.resetMu.Unlock()
		<-end
		return s.resetErr
	}
	s.resetEnd = make(chan struct{})
	s.resetMu.Unlock()
	defer close(s.resetEnd)
	defer s.freed()
	s.resetErr = s.c.Reset()
	_ = s.Conn.Close()
	return s.resetErr
}

// receiveSessions are the sessions a receive opened or is opening, for
// its end.
type receiveSessions struct {
	mu      sync.Mutex
	all     []*watchedSession
	left    bool
	opening sync.WaitGroup // the opens under way (begin to add or fail)
	end     *receiveEnd    // the receive's (nil: none)
	carried chan struct{}  // one slot: a new session on QUIC brought data (leaveTCP)
}

// begin starts an open; false once the receive left: nothing opens. Each
// begin is followed by one add or fail.
func (r *receiveSessions) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.left {
		return false
	}
	r.opening.Add(1)
	return true
}

// fail ends an open that gave no session.
func (r *receiveSessions) fail() { r.opening.Done() }

// add ends an open with s, the receive's from here on; false once the
// receive left (leave): s is reset.
func (r *receiveSessions) add(s *watchedSession) bool {
	defer r.opening.Done()
	r.mu.Lock()
	if !r.left {
		r.all = append(r.all, s)
		r.mu.Unlock()
		return true
	}
	r.mu.Unlock()
	_ = s.Reset()
	return false
}

// leave ends the receive's sessions and then its dialer d, in that order:
// each session's reset is out (the sender took it, or its bound passed),
// each open under way has ended (its session reset: add), and each clean
// end that went on in the background is over (watchedSession.Close: such
// a session is not reset, its end carries its last bytes), before d's
// Close ends the data connection they travel on. A session a receive
// opened as its transfer finished (a spare stripe), or was still opening,
// is up at the end; closing d first cut that session's connection with
// its reset unsent, and the sender's Close of the session then waited for
// a peer that said nothing until it took it as gone (15 s), its share's
// end with it, late enough for the relay to tell the sender the receiver
// had left (20 s) and drop its end report
// (TestReceiveLeaveResetsItsSessionsFirst).
func (r *receiveSessions) leave(d interface{ Close() error }) {
	r.mu.Lock()
	r.left = true
	all := r.all
	r.all = nil
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range all {
		if s.ending.Load() {
			continue
		}
		wg.Go(func() { _ = s.Reset() })
	}
	r.opening.Wait()
	wg.Wait() // every reset out, or its bound passed
	if r.end != nil {
		r.end.closing.Wait()
	}
	_ = d.Close()
}

// cut resets the receive's sessions for a pause; others open after it.
func (r *receiveSessions) cut() {
	r.mu.Lock()
	all := r.all
	r.all = nil
	r.mu.Unlock()
	for _, s := range all {
		go func() { _ = s.Reset() }()
	}
}

// senderEnd waits for the sender's clean end of the final session, its
// word that it read the answer (send's End.tla Exit).
func senderEnd(s io.Reader) error {
	_, err := io.Copy(io.Discard, s)
	return err
}

// Accept receives the offer into dir; received is called with the bytes
// received so far. An offered name already in dir declines (ErrExists),
// unless an earlier save of the same files put it there and stopped part way
// (ErrStoppedSave, or its process died): that save is finished, nothing sent
// again.
// It succeeds once xfer committed every file (each chunk and each file's
// BLAKE3 root checked); its manifest had to be the offer's, names, counts
// and bytes, before a byte was written. The files are then kept, whatever
// else other programs put in dir meanwhile, and Accept answers the sender
// that it kept them. Nothing after that removes them or fails the receive: not a
// sender's word that does not come (its clean end of the final nf1
// session, its END over the box, waited for endWordWait only to end both
// sides together), not a path lost, not a cancel (relaycore
// spec/ShareAddr.tla Keep, CommittedStays; mutant linger-removes). A
// sender that leaves before the commit is ErrSenderGone. On a failure the
// transfer's partial stage (xfer.StagePrefix) is removed from dir, and so
// are the offered names committed there when a cancel came before it kept
// them.
// A pass link is declined (ErrPassLink): AcceptPasses takes it.
func (in *Incoming) Accept(ctx context.Context, dir string, received func(n int64)) (res Result, err error) {
	defer endMailbox(in.mb, ctx)
	defer in.dialer.drop() // an end before its sessions
	defer func() { err = in.link.lost(err) }()
	select {
	case <-in.gone:
		if ctx.Err() != nil {
			in.Close()
			return Result{}, untoldIf(in.untold, ctx.Err())
		}
		return Result{}, endOn(ctx, in.mb, in.s, in.err, ErrSenderGone)
	default:
	}
	if in.Offer.IsPassLink() && !in.passLink {
		in.Decline(ctx)
		return Result{}, ErrPassLink
	}
	name, finishing := taken(dir, in.Offer.Names)
	if name != "" && !finishing {
		in.Decline(ctx)
		return Result{}, ErrExists{name, dir}
	}
	before, err := topNames(dir)
	if err != nil {
		in.Decline(ctx)
		return Result{}, err
	}
	landed := false // the transfer committed the offered names into dir
	keeps := false  // and they are the offer's: kept, whatever follows (set in o.End, read after the receive)
	var kept int64  // verified bytes the stage holds (a resume's next start)
	started := false
	defer func() {
		if err != nil {
			if landed {
				removeLanded(dir, in.Landed.Names, before)
			}
			switch {
			case errors.As(err, new(ErrStoppedSave)): // what is not saved is in the stage, for the next try
			case !started && keptBefore(ctx, err, before, in.Offer.Manifest):
				err = ErrKept{Err: err}
			case kept == 0 || landed || (ctx.Err() != nil && !Stopped(ctx)) || (ctx.Err() == nil && !resumable(err)): // a cancel keeps nothing; a stop (ErrStopped) keeps
				removeStage(dir, in.Offer.Manifest, before)
			default:
				err = ErrKept{Err: err, Bytes: kept}
			}
		}
	}()
	pulse := newPulse(in.OnNetwork, in.mb, in.dialer.relay == lan.Host)
	defer pulse.Stop()
	defer func() { err = networkDead(ctx, pulse, err) }() // before the stage's fate: a dead network keeps what came (resumable)
	id, err := manifestDigest(in.Offer.Manifest)
	if err != nil { // an older sender, refused before ACCEPT: its nfltr shows ReasonVersion as its update message
		closeSession(in.s, anonshare.ReasonVersion)
		return Result{}, err
	}
	end := func(err error) error {
		if ctx.Err() != nil { // a cancel's CLOSE goes once, by Close (Cancel may be sending it too)
			return in.Cancelled(ctx)
		}
		return endOn(ctx, in.mb, in.s, err, ErrSenderGone)
	}
	room := envOf(ctx).free(dir)
	if in.OnNetwork != nil {
		in.pause.listen(in.OnNetwork)
	}
	if err := in.ch.Send(ctx, recAccept, nil); err != nil {
		return Result{}, end(err)
	}
	if h := envOf(ctx).acceptHook; h != nil {
		h()
	}
	if received == nil {
		received = func(int64) {}
	}
	e := envOf(ctx)
	mode := e.nf1Mode(in.relayOnly)
	d := in.dialer
	d.left.Store(in.Offer.Bytes)
	tr := newTravel(in.relayOnly)
	defer tr.wait()
	var pathMu sync.Mutex
	var direct atomic.Bool           // wasPath is one: read without pathMu, which tell holds while its word waits for the box
	var wasPath, wasWhy string       // relayed, why not known
	tell := func(path, why string) { // the path's changes, to this side's app and to the sender (PATH over the box)
		pathMu.Lock()
		defer pathMu.Unlock()
		if path == wasPath && why == wasWhy {
			return
		}
		wasPath, wasWhy = path, why
		direct.Store(path != "")
		tr.on(path, why)
		if in.OnPath != nil {
			reason := path
			if path == "" {
				reason = cmp.Or(why, ReasonDirectLost)
			}
			in.OnPath(path != "" && path != ReasonPunched, reason)
		}
		b := byte(pathRelayed)
		switch path {
		case ReasonDirectInternet, ReasonDirectWebRTC:
			b = pathDirect
		case ReasonDirectLAN:
			b = pathDirectLAN
		case ReasonPunched:
			b = pathPunched
		}
		if !in.pause.quiet() { // no word goes during a pause; the sessions after it tell their path
			_ = in.ch.Send(ctx, recPath, []byte{b, whyByte(why)})
		}
	}
	var peer atomic.Pointer[netip.AddrPort] // the last direct path's
	onEvent := func(ev nfnet.Event) {
		if ev.Kind == "path" {
			if ev.Path == "direct" && ev.Reason == ReasonDirectWebRTC { // a page's data channel (pagedial.go)
				tell(ReasonDirectWebRTC, "")
				return
			}
			if ev.Path == agent.PathPunched {
				peer.Store(nil)
				tell(ReasonPunched, "")
				return
			}
			if ev.Path == "direct" {
				peer.Store(&ev.Peer)
				tell(directReason(ev.Peer), "")
				return
			}
			pathMu.Lock()
			why := cmp.Or(relayedWhy(ev.Reason), wasWhy) // a renewed relayed stream keeps the reason
			pathMu.Unlock()
			tell("", why)
		}
	}
	d.events.Store(&onEvent)
	if !d.take() { // the share ended meanwhile
		return Result{}, end(net.ErrClosed)
	}
	ends := &receiveEnd{kept: make(chan struct{})}
	sessions := receiveSessions{end: ends, carried: make(chan struct{}, 1)}
	defer func() {
		if err != nil {
			_ = d.Close()
			return
		}
		// A session's reset, a clean end still under way and its direct
		// path's end wait for a sender that may have exited.
		e.drains.Go(func() { sessions.leave(d) })
	}()
	// rctx ends the receive when the box says the sender left (the
	// watching read's end).
	rctx, stopRecv := context.WithCancelCause(ctx)
	defer stopRecv(nil)
	go func() {
		select {
		case <-in.gone:
			stopRecv(in.err)
		case <-rctx.Done():
		}
	}()
	var opens share.Opens  // a relay over its limit for this address: waited out, never an end
	var opened atomic.Bool // a session opened
	openNow := func(ctx context.Context) (xfer.Session, error) {
		if !sessions.begin() {
			return nil, net.ErrClosed
		}
		var c nf1Session
		var direct bool
		ended, err := opens.Open(ctx, func(ctx context.Context, extra bool) (err error) {
			bound, cancel := context.WithTimeout(ctx, openBound)
			defer cancel()
			c, direct, err = d.dial(bound, in.target, mode, extra, id) // id: the transfer this session is of
			return err
		})
		if errors.Is(err, nf1.ErrTooMany) { // no answer to this session: xfer's outage
			sessions.fail()
			return nil, err
		}
		if err != nil {
			sessions.fail()
			switch nfnet.CodeOf(err) {
			case nfnet.CodeUsage, nfnet.CodeAuth, nfnet.CodeRefused, nfnet.CodeE2EEPinMismatch, nfnet.CodeBalanceExhausted, nfnet.CodeE2EEClientRefused:
				err = answered{err}
			case nfnet.CodeDirectRequired:
				if !opened.Load() { // the relay lost the share before it began (why), or no direct path came
					err = answered{err}
				} else if in.Offer.OnlyDirect() { // it waits for one, receiveOutage at most
					tell("", ReasonDirectLost)
				}
			}
			return nil, err
		}
		s := &watchedSession{Conn: share.WatchPulse(c, pulse), c: c, direct: direct, end: ends, ended: ended, carried: sessions.carried}
		if !sessions.add(s) {
			return nil, net.ErrClosed
		}
		return s, nil
	}
	defer in.pause.during(sessions.cut)()
	open := func(ctx context.Context) (xfer.Session, error) { // none opens during a pause, and one it cut was no failure
		for {
			if err := in.pause.wait(ctx); err != nil {
				return nil, err
			}
			n := in.pause.count()
			octx, cancel := context.WithCancel(ctx)
			stop := in.pause.during(cancel)
			s, err := openNow(octx)
			stop()
			cancel()
			if in.pause.count() == n || ctx.Err() != nil {
				return s, err
			}
			if err == nil {
				_ = s.Reset()
			}
		}
	}
	in.pause.moving(pulse, true) // accepted: from here the transfer waits only for the network
	if d.beside() && !e.askless && sessions.begin() {
		// Behind the end, as every other drain: an ask that no relay answers
		// any more ends up to 15 s after rctx.
		e.drains.Go(func() {
			defer sessions.fail()
			d.asks(rctx, pulse, in.target, func() bool { return !direct.Load() })
		})
	}
	var mu sync.Mutex
	var held int64 // what the stage held verified at the start (a resume)
	var allIn atomic.Bool
	o := receiving(dir, func(w int64) {
		if w > 0 {
			d.firstLanded()
		}
		mu.Lock()
		kept = held + w
		all := kept >= in.Offer.Bytes
		d.left.Store(in.Offer.Bytes - kept)
		received(kept)
		mu.Unlock()
		tr.moved(w)
		if all { // what is left is this side's commit and the end's words
			allIn.Store(true)
			in.pause.moving(pulse, false)
		}
		if all { // every byte in: report before the OK, which the sender's CLOSE follows (never from xfer's callback itself)
			tr.goReport(ctx, in.mb, in.OnPath)
		}
	}, capRoom(before, room))
	o.Open, o.Outage, o.Sum = open, receiveOutage, in.Offer.Manifest
	o.Paused = in.pause.spent
	// xfer opens the first session too, and again when it is cut: the code
	// was used once and the person asked once before, on the box, which a
	// session has no part in (relaycore/spec ShareAddr.tla Again).
	o.Opened = func(s xfer.Session) (k int, spread bool) {
		opened.Store(true)
		direct := s.(*watchedSession).direct
		if direct {
			reason := ReasonPunched // no direct path event named its peer
			if p := peer.Load(); p != nil {
				reason = directReason(*p)
			}
			tell(reason, "")
		} else if in.relayOnly {
			tell("", ReasonRelayOnly) // the sender reports peer-relay-only
		}
		return d.sessions(rctx, in.target, direct)
	}
	// Where the receive's time went, on the debug log (VERBOSE=1; the apps'
	// SetDebugLog): a slow transfer names its stage.
	o.Stages = func(st xfer.Stages) { debugf("receive stages: %v", st) }
	o.End = func(s xfer.Session) error { // after the commit and its OK
		if e.savedHook != nil {
			e.savedHook()
		}
		tr.report(ctx, in.mb, in.OnPath) // once: a share with no bytes to wait for reports here
		// The files are the offer's: its manifest was checked before a byte
		// came, and the OK says each name is in place with its content. What
		// else is in dir is not this receive's: other programs write there.
		if err := ctx.Err(); err != nil && !finishing { // cancelled before it kept: a cancel keeps nothing
			return err
		}
		// What it committed it keeps, from here on and whatever the sender
		// still says, and it answers so on the session, behind the OK: the
		// sender says sent on this answer only (Outgoing.sayEnd).
		keeps = true
		if e.keepHook != nil {
			e.keepHook()
		}
		_, _ = s.Write([]byte{sessKept})
		// The rest only ends both sides together and changes nothing that
		// is kept. The sender's clean end of the session says it read the
		// OK: this side stays on the session until then, however long the
		// path takes (leaving cuts an OK still in flight, and the sender
		// would say the receiver left); the session's own bounds end the
		// wait (share.Watch). Then its END over the box (it read the
		// answer; its CLOSE ends the wait when the END cannot go), for
		// endWordWait at most.
		uncut := in.pause.during(func() { _ = s.Reset() })
		ended := senderEnd(s) == nil
		uncut()
		switch {
		case in.pause.count() > 0:
			in.sayKept(rctx)
		case ended:
			_ = in.endWord(rctx, endWordWait)
		}
		s.(*watchedSession).leave(e)
		return nil
	}
	o.Check = func(m xfer.Manifest) error { // before a byte is written: what the person accepted, no more
		if !in.Offer.of(m) {
			return ErrNotOffered
		}
		return nil
	}
	o.Committed = func(a *xfer.Answer, names []string) {
		if in.Landed = (Landed{names, a.Renamed}); in.OnLanded != nil {
			in.OnLanded()
		}
	}
	o.Manifest, o.File, o.Writing = in.OnManifest, in.OnFile, e.writeHook
	if in.Offer.Plus {
		o.File = in.sayArrived(rctx, &direct, func() bool { mu.Lock(); defer mu.Unlock(); return held > 0 })
	}
	if in.behind {
		o.Verified = in.OnVerified
	}
	o.Busy = (&busy{p: pulse, run: func(on bool) { in.pause.moving(pulse, on) }, all: &allIn, hook: e.busyHook, say: func() {
		if in.pause.quiet() {
			return
		}
		c, cancel := context.WithTimeout(rctx, busyEvery) // a box that takes no word: the next one says it as well
		defer cancel()
		_ = in.ch.Send(c, recBusy, nil)
	}}).set
	o.Start = func(_, h int64) {
		d.transferring()
		mu.Lock()
		defer mu.Unlock()
		started = true
		d.left.Store(in.Offer.Bytes - h)
		if held, kept = h, h; h > 0 { // a resume starts from what the stage holds
			if in.OnHeld != nil {
				in.OnHeld(h)
			}
			received(kept)
		}
	}
	moves := make(chan func(xfer.Session) bool)
	o.Moves = moves
	if d.beside() { // the page and the LAN have no other route to find
		var was time.Time // it was last direct
		o.Beside = func() bool {
			if direct.Load() {
				was = time.Now()
			}
			return time.Since(was) >= directRetry && !in.pause.quiet()
		}
	}
	mctx, stopMoves := context.WithCancel(rctx)
	var moving sync.WaitGroup
	if in.Offer.Moving {
		moving.Go(func() { in.sayMoving(mctx, &direct) })
	}
	moving.Go(func() { sessions.leaveTCP(mctx, d, in.target, moves, in.pause) })
	a, err := xfer.ReceiveFrom(rctx, nil, o)
	stopMoves()
	moving.Wait()
	landed = a.OK && !finishing // committed, whatever comes after
	why := sync.OnceValue(func() error {
		if no := in.directEnd(err, opened.Load()); errors.As(no, new(ErrDirectOnly)) && rctx.Err() == nil {
			return no
		}
		return in.why(rctx, err)
	})
	if !a.OK && a.Message != "" {
		if err != nil && ctx.Err() == nil && !errors.Is(err, xfer.ErrCancelled) {
			// what this side refused on: the sender's CLOSE answers it, and
			// may come before the engine returns
			why = func() error { return err }
		}
		in.refusalHeard(ctx)
	}
	if a.Stopped != nil { // the disk's or a file's, not the path's: said whether or not the sender heard it
		closeSession(in.s, anonshare.ReasonFailed)
		return Result{}, ErrStoppedSave{a.Stopped, dir}
	}
	if ex, ok := errors.AsType[*xfer.ExistsError](err); ok { // a stopped save's, of other files with that name, or one the offer's gets on this disk
		closeSession(in.s, anonshare.ReasonFailed)
		return Result{}, ErrExists{ex.Name, dir}
	}
	if no := xfer.CannotLand(err); no != nil { // no lost connection: said by its name
		closeSession(in.s, anonshare.ReasonFailed)
		return Result{}, no
	}
	if errors.Is(err, ErrNotOffered) {
		closeSession(in.s, anonshare.ReasonFailed)
		return Result{}, ErrNotOffered
	}
	if keeps {
		return Result{a.Files, a.Bytes}, nil
	}
	if err != nil {
		return Result{}, in.full(ctx, why(), end(why()), room)
	}
	if !a.OK {
		err := refusal(a.Message)
		if errors.Is(err, anonshare.ErrCancelled) {
			return Result{}, end(err)
		}
		closeSession(in.s, anonshare.ReasonFailed)
		return Result{}, err
	}
	// A committed transfer ran o.End: it kept (above) or failed there.
	closeSession(in.s, anonshare.ReasonFailed)
	return Result{}, ErrNotOffered
}

// refusal is what an answer that is not OK says. The sender's cancel comes on
// the transfer's session and as its CLOSE over the box, whichever is first.
func refusal(message string) error {
	if message == xfer.ErrCancelled.Error() {
		return anonshare.ErrCancelled
	}
	return ErrRefused{message}
}

// cause is err, or the box's word that ended ctx (the sender gone) when
// ctx ended with one.
func cause(ctx context.Context, err error) error {
	if c := context.Cause(ctx); c != nil && c != ctx.Err() {
		return c
	}
	return err
}

// why is cause, or the share's end that cut the transfer's sessions, which
// the box says: a receiver that claimed at another relay hears it there,
// seconds after its sessions end. Two cuts wait for that word:
//   - the relay treats the address as one with no account behind it: a
//     share's address is bound to its box before its code exists, so that
//     relay holds the box no more. No word within boxWordWait: it restarted
//     and lost the share.
//   - the sender's side reset the sessions: it heard first that the relay is
//     gone, or it left. The relay says so within anonshare.PeerLeftAfter;
//     else the path is what was lost (ErrConnLost), and what came is kept.
//
// The sender's word that a file changed says more than its CLOSE after it.
func (in *Incoming) why(ctx context.Context, err error) error {
	wait, silent := boxWordWait, error(ErrConnLost{ErrRelayGone})
	switch {
	case errors.Is(err, xfer.ErrChanged):
		return err
	case errors.Is(err, xfer.ErrCancelled): // its CLOSE follows over the box: hung up on, the sender would read that nobody was told
		in.refusalHeard(ctx)
		return anonshare.ErrCancelled
	case nfnet.CodeOf(err) == nfnet.CodeDirectRequired:
	case wasReset(err):
		wait, silent = anonshare.PeerLeftAfter, ErrConnLost{err}
	default:
		return cause(ctx, err)
	}
	select {
	case <-in.gone:
		return in.err
	case <-ctx.Done():
		return cause(ctx, err)
	case <-time.After(wait):
		return silent
	}
}

// refusalHeard waits, endWordWait at most, until the sender ended the share
// because it read this side's refusal on the transfer's session. The box is
// another path: a CLOSE there that overtakes the refusal ends the sender
// first, which then cannot say what was refused, or what is saved.
func (in *Incoming) refusalHeard(ctx context.Context) {
	bound, done := context.WithTimeout(ctx, endWordWait)
	defer done()
	select {
	case <-in.gone:
	case <-bound.Done():
	}
}

// wasReset: a session was reset after it opened, not refused; an error of
// this side's (its disk) is none.
func wasReset(err error) bool {
	if e, ok := errors.AsType[*nfnet.Error](err); ok {
		return e.Code == nfnet.CodeReset
	}
	return errors.Is(err, link.ErrReset) && !errors.Is(err, link.ErrOpenRefused)
}

// sayKept tells a sender over the box that this side has every file: a
// pause may have cut the session that says so. This side's own pause is
// waited for; a sender that is paused reads the word when it is back, from
// the relay, which holds it with this side's CLOSE.
func (in *Incoming) sayKept(ctx context.Context) {
	in.pause.mu.Lock()
	mine, run := in.pause.mine, in.pause.run
	in.pause.mu.Unlock()
	if mine {
		select {
		case <-run:
		case <-ctx.Done():
			return
		}
	}
	c, done := context.WithTimeout(ctx, endWordWait)
	defer done()
	_ = in.ch.Send(c, recKept, nil)
	if in.pause.quiet() || in.endWord(ctx, endWordWait) != nil {
		closeSession(in.s, anonshare.ReasonDone)
	}
}

// endWord waits up to d for the sender's END word over the box.
func (in *Incoming) endWord(ctx context.Context, d time.Duration) error {
	c, done := context.WithTimeout(ctx, d)
	defer done()
	t, _, err := in.recv(c)
	if err == nil && t != recEnd {
		err = anonshare.ErrRecord
	}
	return err
}

// ErrKept is a receive that failed with Bytes verified and kept in the
// receiving directory's stage: the same files shared again resume there.
// Bytes 0: it failed before it read the stage, which an earlier try left.
type ErrKept struct {
	Err   error
	Bytes int64
}

func (e ErrKept) Error() string { return e.Err.Error() + "; " + e.Note() }

// Note says what is kept and what continues from it.
func (e ErrKept) Note() string {
	return e.What() + " (the same files shared again continue from there)"
}

// What is what is kept.
func (e ErrKept) What() string {
	if e.Bytes == 0 {
		return "what an earlier try received is kept"
	}
	return "the " + size(e.Bytes) + " received are kept"
}

// ErrStopped is the cause (context.WithCancelCause) of a receive stopped
// to resume later: unlike a cancel, Accept keeps the verified bytes
// (ErrKept), so the same files shared again continue from there.
var ErrStopped = errors.New("the receive was stopped; what it verified is kept")

// ErrSuspended is the cause of a share ended because the phone suspends
// the app: a receive keeps its verified bytes, as with ErrStopped.
var ErrSuspended = fmt.Errorf("the phone paused the app in the background: %w", ErrStopped)

// Suspended: ctx was cancelled with ErrSuspended.
func Suspended(ctx context.Context) bool { return errors.Is(context.Cause(ctx), ErrSuspended) }

// Stopped: ctx was cancelled with ErrStopped (or ErrSuspended).
func Stopped(ctx context.Context) bool { return errors.Is(context.Cause(ctx), ErrStopped) }

// resumable: a receive that failed with err keeps its stage: the path or
// the other side went away, or a relay's limit cut it (anonshare.ErrBudget),
// which sharing the same files again outlives.
// A refusal, a cancel or a failure the sender reported (its file changed:
// anonshare.ErrPeerFailed, checked before ErrIncomplete) keeps nothing.
func resumable(err error) bool {
	var lost ErrConnLost
	if errors.Is(err, anonshare.ErrPeerFailed) {
		return false
	}
	return errors.As(err, &lost) || errors.As(err, new(ErrDirectOnly)) || errors.Is(err, ErrSenderGone) || errors.Is(err, anonshare.ErrPeerSuspended) || errors.Is(err, anonshare.ErrPauseOver) || errors.Is(err, anonshare.ErrIncomplete) ||
		errors.Is(err, anonshare.ErrExpired) || errors.Is(err, anonshare.ErrBudget) // a relay's limit cut it: the rest goes later, or direct
}
func (e ErrKept) Unwrap() error { return e.Err }

// keptBefore: a receive that failed with err before it read its stage left
// the one an earlier try of the offer (its manifest's digest) had kept. Not
// one that was cancelled, and not an err that sharing again meets again.
func keptBefore(ctx context.Context, err error, before map[string]bool, manifest string) bool {
	if len(manifest) < 16 || !before[xfer.StagePrefix+manifest[:16]] || (ctx.Err() != nil && !Stopped(ctx)) {
		return false
	}
	return !errors.As(err, new(ErrNoSpace)) && !errors.As(err, new(ErrRefused)) && !errors.Is(err, ErrNotOffered) && !errors.Is(err, anonshare.ErrPeerFailed)
}

// receiving is Accept's xfer options: an offer over room (the disk's free
// bytes; -1 unknown) is refused before a byte is written, the sender told.
func receiving(dir string, received func(int64), room int64) xfer.Receiving {
	o := xfer.Receiving{Dir: dir, Progress: received}
	if room >= 0 {
		o.MaxBytes = max(room, 1)
	}
	return o
}

// capRoom is the room Accept caps the offer at (-1: none): the free space
// when dir holds no stage, so the offer needs all its bytes; with a stage
// (perhaps this offer's, to resume) xfer's own check compares the free
// space with the bytes the stage does not hold yet.
func capRoom(before map[string]bool, room int64) int64 {
	for n := range before {
		if strings.HasPrefix(n, xfer.StagePrefix) {
			return -1
		}
	}
	return room
}

// full is failed (the receive's err after closeOn) as ErrNoSpace when err
// says the disk is full, unless the user cancelled.
func (in *Incoming) full(ctx context.Context, err, failed error, room int64) error {
	if ns := noSpace(err, in.Offer.Bytes, room); ns != nil && ctx.Err() == nil {
		return ns
	}
	return failed
}

// endMailbox ends both streams of mb once the relay holds every frame
// sent (the last ACK or CLOSE), waiting at most 5 s for its answer; after
// a cancel (ctx ended) it does not wait (cancelOn already waited, within
// cancelWait, for the CLOSE).
func endMailbox(mb box, ctx context.Context) {
	if ctx.Err() != nil {
		_ = mb.Close()
		return
	}
	done := make(chan struct{})
	go func() { _ = mb.CloseSend(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	_ = mb.Close()
}

// taken is the first of names that dir holds ("": none); finishing: dir's
// names are those of a save that stopped part way, so xfer decides: it
// finishes the save when the offer is of the same files, else it refuses
// (xfer.ErrExists).
func taken(dir string, names []string) (name string, finishing bool) {
	var stopped map[string][]string
	for _, n := range names {
		n = filepath.Base(n)
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			continue
		}
		if name == "" {
			name, stopped = n, xfer.StoppedCommits(dir)
		}
		finishing = false
		for _, tops := range stopped {
			finishing = finishing || slices.Contains(tops, n)
		}
		if !finishing {
			return n, false
		}
	}
	return name, finishing
}

// removeStage removes the stage of the offer whose manifest digest is sum
// if it is new in dir since before: a failed receive leaves no partial
// files. One whose save stopped part way stays (xfer.RemoveStage): it holds
// what is not saved yet.
func removeStage(dir, sum string, before map[string]bool) {
	if len(sum) >= 16 && !before[xfer.StagePrefix+sum[:16]] {
		_ = xfer.RemoveStage(dir, sum)
	}
}

// removeLanded removes the names it landed under that are new in dir since before:
// a commit that was cancelled before it was kept. Only after the transfer committed them
// (a name made meanwhile by another hand fails the commit, is kept), and
// only names dir lists (an offered ".." is none).
func removeLanded(dir string, names []string, before map[string]bool) {
	after, _ := topNames(dir)
	for _, n := range names {
		if n = filepath.Base(n); after[n] && !before[n] {
			_ = os.RemoveAll(filepath.Join(dir, n))
		}
	}
}

// topNames lists dir's entries.
func topNames(dir string) (map[string]bool, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(es))
	for _, e := range es {
		m[e.Name()] = true
	}
	return m, nil
}
