// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"container/heap"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"golang.org/x/time/rate"
)

// Limits is the nf1anon budget class of relayed anonymous sessions
// (design "Limits"). A source is an IPv4 address or an IPv6 /64. A later
// class (a signed pass's higher caps) is another Limits keyed by the pass.
type Limits struct {
	Cap      int64 // REC bytes relayed per session (one share)
	DayBytes int64 // REC bytes relayed a day per source (a token bucket: refills DayBytes in 24 h)
	PerHour  int   // OPENs an hour per source
	Channels int   // the code channel pool to start with: 1..Channels; it grows a digit past half full
	Sources  int   // sources remembered; past it the least recently seen is forgotten
	Sessions int   // sessions the relay holds at once, every source together
	Held     int   // senders one source has waiting for a receiver at once, a Plus pass's too, and at most a quarter of Sessions; its live shares, received ones too, are at most a third (0: neither cap). A receiver is never refused by it
	Queued   int64 // frame bytes the relay queues at once, every session together
	Rate     int64 // bytes a second relayed, every share together, split equally between the shares moving bytes now (pace; 0: no cap)
	// FailedClaims is the CLAIMs an hour per source that did not pair: no such
	// code, or one whose sender never confirmed the words. One that paired
	// is free. Past it every claim of the source is refused before its code
	// is looked up (0: no cap).
	FailedClaims int
	// AppSessions is how many of Sessions the boxes that apps open without an
	// account hold at once (OpenApp; 0: a quarter), and AppDayBytes the bytes
	// they relay a UTC day, all together (0: no total). apps.go.
	AppSessions int
	AppDayBytes int64
	AppLife     time.Duration // how long such a box lives from its claim, moving or not (0: no end of its own)
	Stalled     int           // stalled connections the relay holds at once: a stalled share counts each stream attached to its held ends (v1: one; a striped share up to its stripes), and at least once per v1 record it holds (a stalled 1 MiB record: 16); past it the share holding the oldest stalled connection is closed (0: no cap)
}

// DefaultLimits are the design's numbers ("Limits"): 5 GB a share, 10 GB
// a day, 30 shares opened and 30 failed claims an hour per source, a three-digit pool to start
// with, 100k sources remembered (about 20 MB), and for every source
// together 400 sessions and 512 MiB queued (a session queues at most
// Window records each way). Sessions is the admission cap: a relay on a
// host of one core and 1 GiB died at 1200 concurrent shares (out of
// memory: ~0.38 MiB of RSS a share and the kernel's TCP buffers); past
// the cap a new open gets ErrBusy and the client tries another relay.
// The day budget is per relay process (finding F2,
// TestFreeDayBudgetIsPerRelay): a source gets 10 GB a day per reachable
// relay, a restart resets it, and 5 GB a share always holds; by design
// the relay stores no IP address and shares no state with another relay.
var DefaultLimits = Limits{Cap: 5_000_000_000, DayBytes: 10_000_000_000, PerHour: 30, FailedClaims: failedClaims, Channels: 999, Sources: 100_000, Sessions: 400, Held: sourceHeld, Queued: 512 << 20, Stalled: 100, AppLife: time.Hour}

// ErrPass is the relay's refusal of a Plus pass (errors.Is; the text is
// pluspass's reason and the next step): nothing was opened and the pass is
// not spent unless it was already. The client drops the pass and opens
// with its next one, or without one at the free cap.
var ErrPass = errors.New("the relay refused the Plus pass")

type passError struct{ err error }

func (e passError) Error() string        { return e.err.Error() }
func (e passError) Is(target error) bool { return target == ErrPass }
func (e passError) Unwrap() error        { return e.err }

func passErr(err error) error { return passError{err} }

// ErrNotHere is a relay that does not take this share here, though
// another listed relay may (notice 19): it does not carry the
// Plus pass's tier (pluspass.ErrNotHere, nf1.anon.plus_tiers). Unlike
// ErrPass the pass is good and kept; unlike ErrBusy (no free session or
// code) waiting does not help. Nothing was opened or spent; the client
// opens on the next listed relay. A relay at its month's budget (Month) refuses with the same notice.
var ErrNotHere = errors.New("this relay does not carry this share (not this Plus tier), or it relayed its bytes for this month; nothing was opened or spent: share again (the app opens on the next listed relay)")

// ErrIssuerDown is an open with a Plus pass whose spend the issuer did not
// answer (notice 20; spec/PlusPass.tla Timeout): the relay fails closed,
// nothing opened; the spend is idempotent per pass and share, so the
// client keeps the pass and retries the same share (pluspass.ErrIssuerDown).
var ErrIssuerDown = pluspass.ErrIssuerDown

// ErrHeld is an open with a Plus pass whose share another relay holds
// under its live lease (notice 20 with this text; spec/PlusPass.tla Serve
// "held"; pluspass.ErrHeld): nothing opened or spent; the client keeps
// the pass and retries the same share (a relay that went away holds it
// until its lease runs out).
var ErrHeld = pluspass.ErrHeld

// errLeaseLost ends a share opened with a Plus pass whose lease this
// relay lost (spec/PlusPass.tla Renew refused, Lapse): it stops carrying it.
var errLeaseLost = errors.New("the relay stopped carrying this share: the Plus pass issuer no longer holds it for this relay; share again")

// ErrPaused ends a share opened without a Plus pass while the free relay
// is paused (notice 21, "signalling only, relay data refused";
// nf1.anon.free_relay_paused, nf1.anon.runtime_file):
// the relay carries such a share's signalling only (SignalBytes, refilled
// at SignalRate), so its files go direct or not at all, for as long as they
// take. Bytes past that are refused with it, as is the share of a client
// that cannot go direct. The client does not try the next listed relay.
var ErrPaused = errors.New("Free relay transfers are paused: connect both devices to the same network or allow direct, or use Plus")

// ErrPausedMonth is ErrPaused of a relay that relayed its month's bytes for
// free shares (Month.Free): it relays them again from the 1st.
var ErrPausedMonth error = pausedMonth{}

type pausedMonth struct{}

func (pausedMonth) Error() string {
	return "Free relay transfers are paused until the 1st of next month (UTC): connect both devices to the same network or allow direct, or use Plus"
}
func (pausedMonth) Is(target error) bool { return target == ErrPaused }

// The signalling a paused relay carries for a free share (ErrPaused), its
// frames and its nf1 legs together: the rendezvous, the PAKE, and each
// session's opening, which finds its direct path. SignalBytes at once, and
// SignalRate bytes a second more while the share lives (spec/RelayBudget.tla
// SignalForward).
const (
	SignalBytes = 1 << 20
	SignalRate  = 256
)

// errReplaced ends a share whose sender opened it again with the same Plus
// pass at this relay (passTurn).
var errReplaced = errors.New("this share was opened again with its Plus pass; use the new code")

// errPassCarried ends a share whose Plus pass carried all it may, its
// tries together (pluspass.Key.Bound).
var errPassCarried = budgetErr("this share's Plus pass carried all that one pass may, its earlier tries included; it stopped: share again (the app uses its next pass, and what arrived is kept)")

var errNoPasses = errors.New("this relay takes no Plus passes; share again (the app opens without a pass, at the free cap)")

// The relay's refusals. Every budget refusal is ErrBudget (errors.Is) with
// its own text: what stopped and the one next step.
var (
	ErrBudget = errors.New("over the relay's budget for shares without an account")
	ErrBusy   = errors.New("the relay has no free share code right now; try again in a minute")
	errClosed = errors.New("the share is closed; ask the sender to share again")
	// The relay's own closes before the deadline (AnonShare.tla
	// AbandonRelay, StallRelay) and a frame the protocol never sends.
	// ErrPeerGone: the other side had no stream for a minute (it left); the
	// relay closed the share (notice 4, "peer gone").
	ErrPeerGone = errors.New("the other side left (it was gone for a minute), so the relay closed the share; ask them to share again")
	// ErrUpdate: the client's record version is not the relay's (notice 8).
	ErrUpdate = errors.New("this app does not speak the relay's share version; update the app (or nfltr) and share again")
	// ErrPeerUpdate: the other side's app speaks only older share versions
	// than this one (notice 18); the relay ended that side's share with
	// ErrUpdate (spec/WireVersion.tla).
	ErrPeerUpdate = errors.New("the other side's app is older than this one and cannot share with it; ask them to update the app (or nfltr), then share a new code")
	errStalled    = errors.New("the other side did not finish connecting within 45 seconds, so the relay closed the share; share again")
	errFrame      = errors.New("the relay refused a frame a share never sends and closed the share; update nfltr on both sides, then share again")
	// errEvicted: a record waited StallAfter for the other side to read it,
	// and the relay holds Limits.Stalled stalled transfers that stalled
	// later (a budget: notice 3 carries this text, no new notice).
	errEvicted = budgetErr("the other side stopped reading, and the relay needed the room for other shares, so it closed the share; share again when they are ready")
	// errNoProgress: a record waited a minute for the other side to read it.
	errNoProgress = errors.New("the other side stopped reading for a minute, so the relay closed the share; share again")
)

// The mailbox's bounds (AnonShare.tla Window, Abandon, HsLimit). The relay
// is a pipe:
// one record each way, counted until its write to the receive stream
// returned, so the route reads a sender's next frame only then; TCP's own
// windows carry the rest.
const (
	Window    = 1                // frames held each way, the one being written included; the sender waits for room
	Abandon   = time.Minute      // an end with no stream attached, or a held frame not written, this long closes the session
	Handshake = 45 * time.Second // from the claim to both confirmations through the relay
	// Quarantine is how long a freed channel goes to no new share
	// (AnonShare.tla Quarantine): a stale code typed within it is refused,
	// not handed to (and burning) someone else's share.
	Quarantine = 10 * time.Minute
	sweepTick  = time.Second // the sweep timer's period
	// StallAfter: a confirmed session whose held record waited this long
	// for its write to the receiver is a stalled transfer (Limits.Stalled;
	// AnonShare.tla EvictRelay). A flowing one writes a record far sooner:
	// 64 KiB at 100 KB/s is under a second.
	StallAfter = 5 * time.Second
	// relief: once the queued total falls from a peak of at least this to
	// a quarter of it, the sweep gives the freed heap back to the OS
	// (debug.FreeOSMemory, at most once a minute); else the process keeps
	// its peak until the runtime's 2 min forced GC and its scavenger.
	relief = 64 << 20
)

// maxBody is the largest body of each frame kind the relay forwards
// (session.go: PAKE is the version byte, the sender's range, a point and
// up to maxAD bytes of associated data, CONFIRM an HMAC-SHA512 tag,
// CLOSE a reason, ADDRESS and WORD sealed control frames
// (control.go), never parsed, BIND a carriage set of one nf1-bind token:
// the rid and its registration proof, an Ed25519 key's 126 bytes, with
// room); any other kind is refused.
var maxBody = map[FrameKind]int{FramePAKE: pakeLen + maxAD, FrameConfirm: 64, FrameClose: 16,
	FrameAddress: maxAddressFrame, FrameWord: maxWordFrame, FrameBind: 256, FrameReport: maxReport, FramePark: maxParkFrame, FrameBack: maxParkFrame}

// budgetErr is a budget refusal's text; it is ErrBudget.
type budgetErr string

func (e budgetErr) Error() string        { return string(e) }
func (e budgetErr) Is(target error) bool { return target == ErrBudget }

// A refused open's next step.
const nextOpen = "share again"

func (l Limits) rateErr(wait time.Duration) error {
	return budgetErr(fmt.Sprintf("this network started %d shares in the last hour, the most without an account; wait %s, then %s", l.PerHour, about(wait), nextOpen))
}

// claimErr refuses a claim before its code is looked up: it burns nothing,
// and says nothing of the code.
func (l Limits) claimErr(n int, wait time.Duration) error {
	return budgetErr(fmt.Sprintf("this network entered too many share codes that did not work in the last hour (at most %d); wait %s, then enter the code again", n, about(wait)))
}

// waitingErr and openedErr begin as rateErr does ("this network"): the apps
// say them as the network's limit. Only an open is refused with them.
func (l Limits) waitingErr(n int) error {
	return budgetErr(fmt.Sprintf("this network has too many shares waiting for a receiver (at most %d, counting each device); end one, then %s", n, nextOpen))
}

func (l Limits) openedErr(n int) error {
	return budgetErr(fmt.Sprintf("this network has too many shares open at once (at most %d, counting each device); end one, then %s", n, nextOpen))
}

func (l Limits) capErr(declared int64) error {
	return budgetErr(fmt.Sprintf("a share without an account carries at most %s through the relay, and this one is %s; nothing was sent: send it in parts of at most %s", Size(l.Cap), Size(Over(declared, l.Cap)), Size(l.Cap)))
}

func (l Limits) cutErr() error {
	return budgetErr(fmt.Sprintf("this share reached %s, the most one share without an account carries through the relay; it stopped: send the rest in parts of at most %s", Size(l.Cap), Size(l.Cap)))
}

// A share opened with a pass: its tier's cap (pluspass.Key.Cap).
func passCapErr(k pluspass.Key, declared int64) error {
	return budgetErr(fmt.Sprintf("a %s share carries at most %s through the relay, and this one is %s; nothing was sent and the pass is kept: send it in parts of at most %s", k.Tier, Size(k.Cap), Size(Over(declared, k.Cap)), Size(k.Cap)))
}

func passCutErr(tier string, c int64) error {
	return budgetErr(fmt.Sprintf("this share reached %s, the most one %s share carries through the relay; it stopped: send the rest in parts of at most %s", Size(c), tier, Size(c)))
}

func (l Limits) dayErr(wait time.Duration) error {
	return budgetErr(fmt.Sprintf("this network relayed its %s a day for shares without an account; wait %s, then share again", Size(l.DayBytes), about(wait)))
}

// Size is n bytes in decimal units, as a refusal names them.
func Size(n int64) string {
	switch {
	case n >= 1e9:
		return trim(float64(n)/1e9) + " GB"
	case n >= 1e6:
		return trim(float64(n)/1e6) + " MB"
	case n >= 1e3:
		return trim(float64(n)/1e3) + " kB"
	}
	return fmt.Sprintf("%d bytes", n)
}

// Over is n as a count of bytes to print beside limit: a size over it never reads
// as the limit itself, so 5.05 GB beside 5 GB is 5.1 GB. Any other n is as it is.
func Over(n, limit int64) int64 {
	step := int64(1)
	for _, unit := range []int64{1e9, 1e6, 1e3} {
		if n >= unit {
			if step = unit / 10; n >= 100*unit {
				step = unit
			}
			break
		}
	}
	said := func(n int64) string { return strings.Replace(Size(n), ".0 ", " ", 1) }
	for n > limit && said(n) == said(limit) {
		n = n/step*step + step
	}
	return n
}

func trim(f float64) string {
	if f == math.Trunc(f) || f >= 100 {
		return fmt.Sprintf("%.0f", f)
	}
	return fmt.Sprintf("%.1f", f)
}

// about is a wait rounded up to whole minutes, or hours past two.
func about(d time.Duration) string {
	if m := int(math.Ceil(d.Minutes())); m <= 120 {
		if m <= 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", m)
	}
	return fmt.Sprintf("%d hours", int(math.Ceil(d.Hours())))
}

// source is one source's budgets.
type source struct {
	opens  *rate.Limiter // OPENs
	failed *rate.Limiter // CLAIMs that did not pair; nil: no cap (startClaim)
	claims int           // CLAIMs not known to have paired or failed yet
	bytes  *rate.Limiter // relayed frame bytes
	site   *source       // an IPv6 source's site, of which only failed and claims count; nil: none
}

// wait is how long until lim holds n tokens.
func wait(lim *rate.Limiter, now time.Time, n float64) time.Duration {
	short := n - lim.TokensAt(now)
	if short <= 0 {
		return 0
	}
	return time.Duration(short / float64(lim.Limit()) * float64(time.Second))
}

type state int

const (
	stOpen state = iota
	stClaimed
	stClosed
)

// box is one session at the relay (AnonShare.tla rs): open, claimed once,
// closed. Its queues hold at most Window frames each way (and the CLOSE);
// it ends at its deadline, when an end stays detached for Abandon, or when
// a claim is not confirmed within Handshake; ending it drops the queues and
// forgets its sid, channel and tokens at once (Free).
type box struct {
	kind    Kind
	sid     [16]byte
	channel int
	at      At // a share's code placement, as its open named it (ClaimChannel)
	st      state
	reason  string
	dl      time.Time // the ceiling: Unclaimed, or claimedLife after the claim
	claimed time.Time // zero before the claim
	claimID [16]byte  // the claim's id (Claim.ID; zero: a claim with none), which asks for the end again
	moved   time.Time // the last progress: the claim, or movedUnit body bytes written to the ends since the last (AnonShare.tla mv)
	movedN  int64     // body bytes written to the ends since moved
	bytes   int64
	cap     int64            // the share's cap: Limits.Cap, or its pass's tier's
	app     bool             // an app's, held to the apps' part of the relay (apps.go)
	sigOnly error            // opened while the free relay is paused: signalling only, and what ends it past that (ErrPaused, ErrPausedMonth)
	signals *rate.Limiter    // sigOnly's: SignalBytes, refilled at SignalRate
	tier    string           // its pass's tier, "" without one (no day budget with one: the pass paid)
	err     error            // the refusal that ended it, if one did
	wire    Wire             // the opener's wire range (WireVersion.tla orng)
	src     *source          // the opener's budgets (the sender's)
	claimer *source          // the claimer's, until its claim is known to have paired or failed (settle); nil: another relay's to charge
	want    int64            // the bytes the sender declared at OPEN (0: none)
	q       [2][]Frame       // q[0] to the sender, q[1] to the receiver
	out     [2]int           // frames being written to end i (ServeCarrier: one a carrier)
	outN    [2]int64         // their body bytes
	prog    [2]time.Time     // end i's last progress: a frame for it written, or one held while none was
	stall   [2]*list.Element // end i in Rendezvous.stalls while a frame is held for it
	seen    [2]int           // per sender end: 0, PAKE, CONFIRM passed
	att     [2]int           // streams attached per end
	attGen  [2]uint64        // end i's attaches from none (spec/ShareGone.tla ag): the other end is told each (peerTell)
	idle    [2]time.Time
	tok     [2]string
	gone    [2]bool                     // the end sent CLOSE: its stream no longer counts
	hops    [2]atomic.Pointer[relayHop] // end i's hop (bind): hopJam reads both
	wake    chan struct{}               // closed and replaced on every change
	freed   bool
	key     time.Time // when the box is due (heap order)
	idx     int       // index in the heap, -1 when out
	paid    time.Time // the bytes it was let carry are paid for until then, at its part of Limits.Rate (pace)
	flowed  int64     // the last second it moved bytes in
	// A share opened with a Plus pass (spec/PlusPass.tla), until its end
	// went to the issuer (endPass; pass nil): the verifier that spent it,
	// its pass, share id and tenure at the issuer, the end of this relay's
	// lease (from the send of the call the issuer answered ok) and the next
	// renewal; the bytes it may carry in the tenure and those booked for it
	// (Book), and, while a renewal is on its way, what is closed after it;
	// used: the sender said the transfer used the pass up (Report.Used).
	v       *pluspass.Verifier
	pass    []byte
	share   [16]byte
	gen     uint64
	lease   time.Time
	renewAt time.Time
	may     int64
	booked  int64
	renewed chan struct{}
	used    bool
	// The sender's BIND (W2): rid is in Rendezvous.byRID while bound,
	// until the box ends.
	bound bool
	rid   [agentservices.RIDSize]byte
	// relayed is the bytes its relayed nf1 legs carried (Take), relaying
	// once they reached RelayedFrom (OnRelayed).
	relayed  int64
	relaying bool
	pause    parking // the paused ends (park.go)
	// reported is each end's REPORT taken (one an end); peers the
	// public sources of the share's nf1 peers (BoundShare.Peers), read
	// only for a REPORT's same_net.
	reported [2]bool
	reports  [2]int       // each end's REPORTs, counted or not (maxReports)
	from     netip.Prefix // the opener's source, which b is counted to (hold)
	site     netip.Prefix // and its site (siteKey); not valid: none
	waits    bool         // b counts as waiting for a receiver there (received)
	peers    [2]netip.Addr
}

// RelayedFrom is the bytes a share's relayed nf1 legs carry before it
// counts as relayed (OnRelayed): a share that went direct carries its
// sessions' signalling only, well under it.
const RelayedFrom = 1 << 20

// quietAt is when a claimed box with no progress since moved ends
// (AnonShare.tla QuietDue): the later of its join life and claimedQuiet
// past its last progress; zero before the claim and while an end is paused
// (the clock starts again at its BACK).
func (b *box) quietAt() time.Time {
	if b.claimed.IsZero() || b.anyParked() || b.app { // an app's: Limits.AppLife alone, in b.dl
		return time.Time{}
	}
	return latest(b.claimed.Add(Claimed), b.moved.Add(claimedQuiet))
}

// progressed: a unit's worth moved; a party's small frames on their own
// timers are no progress, but for a share whose files the relay does not
// carry, which has nothing else to show it.
func (b *box) progressed() bool {
	return b.movedN >= movedUnit || b.sigOnly != nil && b.movedN > 0
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// due is the first of the box's timers: the ceiling, the quiet bound past
// the join life, the handshake's deadline while unconfirmed, an end's
// abandon while it is detached.
func (b *box) due() time.Time {
	if b.pause.kept() { // ended: only a paused end's token is left
		return b.pause.keptUntil()
	}
	d := b.dl
	if q := b.quietAt(); !q.IsZero() {
		d = earliest(d, q)
	}
	if h, ok := b.handshakeBy(); ok {
		d = earliest(d, h)
	}
	for i := range 2 {
		if b.parked(i) { // its bounds are the park's
			d = earliest(d, b.pause.until[i])
			continue
		}
		if b.known(i) && b.att[i] == 0 {
			d = earliest(d, b.idle[i].Add(Abandon))
		}
		if b.held(i) {
			d = earliest(d, b.prog[i].Add(Abandon))
		}
	}
	if b.pass != nil {
		d = earliest(d, earliest(b.lease, b.renewAt))
	}
	return d
}

// detachedFor: end i has had no stream attached for Abandon.
func (b *box) detachedFor(now time.Time, i int) bool {
	return b.known(i) && !b.parked(i) && b.att[i] == 0 && now.After(b.idle[i].Add(Abandon))
}

// held: a frame for end i waits in its queue or is being written to it.
func (b *box) held(i int) bool { return len(b.q[i]) > 0 || b.out[i] > 0 }

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (b *box) known(i int) bool { return !b.gone[i] && (i == 0 || !b.claimed.IsZero()) }
func (b *box) confirmed() bool  { return b.seen[0] >= 2 && b.seen[1] >= 2 }
func (b *box) paired() bool     { return b.seen[0] >= 2 } // the sender's CONFIRM: it checked the receiver's words first (Sender.Exchange)
func (b *box) signal()          { close(b.wake); b.wake = make(chan struct{}) }

// full: no room for a word of me's. Words for a paused end wait beside each
// other (parkWords), so that none holds back the PARK or CLOSE behind it.
func (b *box) full(me int) bool {
	if b.parked(1 - me) {
		return len(b.q[1-me])+b.out[1-me] >= parkWords
	}
	return len(b.q[1-me])+b.out[1-me] >= Window
}
func (b *box) live() bool { return b.st != stClosed }

func btoi(v bool) int {
	if v {
		return 1
	}
	return 0
}

// boxes is the deadline heap (container/heap): the next due box first.
type boxes []*box

func (h boxes) Len() int           { return len(h) }
func (h boxes) Less(i, j int) bool { return h[i].key.Before(h[j].key) }
func (h boxes) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].idx = i; h[j].idx = j }
func (h *boxes) Push(x any)        { b := x.(*box); b.idx = len(*h); *h = append(*h, b) }
func (h *boxes) Pop() any {
	old := *h
	b := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	b.idx = -1
	return b
}

// Rendezvous is the relay's mailbox: it holds ciphertext only, admits one
// receiver per session ever (RelayOneClaim, BurnedStays) and forgets a
// session when it ends (FreedAtEnd).
type Rendezvous struct {
	// QUICPort is the UDP port the relay serves the share carriers over
	// QUIC on, said in open's and claim's answers ("quic") where it is not
	// the HTTPS port's number (0: the HTTPS port's, nothing said). Set
	// before the first request.
	QUICPort int
	// Drain says "drain" in open's and claim's answers: the relay drains
	// carriers itself (RaceHeader, DrainHeader), so the parties decide a
	// race at the answer and take a TCP carrier over with a spare QUIC
	// session. Off (the default): nothing said, no party takes a carrier
	// over and a race is decided at the connection. Set before the first
	// request.
	Drain bool
	// QUIC is the relay's QUIC carriers now (nil, or nil returned: none
	// yet). A carrier the relay measured bad is told NoticeMigrate only
	// while their pool holds one more leg (QUICCarriers.Room; spec/
	// QUICBudget.tla Notice), and a resumed TCP carrier's keep is charged
	// to that pool (spec/QUICBudget.tla TKeep). Set before the first
	// request.
	QUIC func() *QUICCarriers
	// Passes checks the Plus passes of opens (nil: the relay takes none,
	// every share has the free cap). Set before the first request.
	Passes *pluspass.Verifier
	// Month is the relay's monthly relayed-byte budget (nil: none): at or
	// over it a new share is ErrNotHere before anything is spent, and
	// every relayed frame is counted (spec/RelayBudget.tla). Set before
	// the first request.
	Month *Month
	// NF1Hosts are the relay's nf1 host names (nf1.hosts): a BIND's
	// registration proof must hold for one of them (W2; none: every BIND
	// ends its box). Set before the first request.
	NF1Hosts []string
	// OnUnbind, if set, is called once with a bound rid when its box ends,
	// for any reason (W5: a bound rid never outlives its box). It runs
	// with the rendezvous' lock held: it must not block or call r. Set
	// before the first request.
	OnUnbind func(rid [agentservices.RIDSize]byte)
	// OnBind, if set, is called with a rid as a box binds it, as OnUnbind is:
	// one whose box ended may be bound to the next (send/peer, whose session
	// outlives a box on a direct path).
	OnBind func(rid [agentservices.RIDSize]byte)
	// OnRelayed, if set, counts the shares whose relayed nf1 legs
	// (BoundShare.Take, all the share's streams together) carried
	// RelayedFrom bytes or more: n is the bytes they carried now (at the
	// Take that reached RelayedFrom all of the share's so far, with first
	// true; after it each Take's), and once more when such a share's box
	// ends, with ended true and n 0. A share that went direct (its legs
	// carried signalling only) is never told. It runs with the
	// rendezvous' lock held: it must not block or call r. Set before the
	// first request.
	OnRelayed func(kind Kind, n int64, first, ended bool)
	// OnReport, if set, counts a party's end-of-share REPORT (one per end
	// of a claimed box, its values inside the enums): it is never
	// forwarded or kept. It runs with the rendezvous' lock held: it must
	// not block or call r. Set before the first request.
	OnReport func(Counted)
	// MinWire is the lowest wire version an app's range may top out at
	// (0: any); an open or claim below it is ErrUpdate before anything
	// opens or is claimed: the relay list's min_app_wire.
	MinWire int

	// paused opens a share without a Plus pass for signalling only
	// (ErrPaused; its open answer says "signal"), as Month.Free does; passes and pairs are untouched
	// (nf1.anon.free_relay_paused). Safe to flip at any time: see
	// SetFreeRelayPaused.
	paused atomic.Bool
	tune   *tune // a test's own (nil: none)

	lim      Limits
	now      func() time.Time
	mu       sync.Mutex
	bySID    map[[16]byte]*box
	byCh     map[int]*box
	byTok    map[string]*RelayEnd
	turns    map[[32]byte]*passTurn // by the sha256 of a Plus pass: its share here
	due      boxes                  // the sessions by their first timer, then the quarantined channels
	held     int                    // quarantined channels in due
	queued   int64                  // frame bytes queued, every session
	room     chan struct{}          // closed and replaced when queued bytes drop and starved
	starved  bool                   // a sender waits for the relay's total
	timer    *time.Timer            // the sweep's, while the relay holds a session
	peak     int64                  // the queued total's peak since the last relief
	relieved time.Time
	freeOS   func() // debug.FreeOSMemory
	srcs     *simplelru.LRU[netip.Prefix, *source]
	heldBy   map[netip.Prefix]sourceShares // the live shares each source and each site opened (limits.go)
	stalls   *list.List                    // heldEnd: every end a frame is held for, the oldest progress first (evict)
	cjt      codeJoinTrace                 // spec/CodeJoin.tla's recorder (-tags relaytrace), under mu

	byRID map[[agentservices.RIDSize]byte]*box // the bound boxes by their rid (W2)
	apps  appPool                              // what the apps' boxes hold and relayed today (apps.go)

	// Limits.Rate's state (pace): what all shares were let carry is paid
	// for until paid; flows[0] shares moved bytes in the second flowing,
	// flows[1] in the one before.
	paid    time.Time
	flowing int64
	flows   [2]int
}

// heldEnd is end i of b, a frame held for it.
type heldEnd struct {
	b *box
	i int
}

// NewRendezvous makes the mailbox with lim; now is the clock (nil: time.Now).
func NewRendezvous(lim Limits, now func() time.Time) *Rendezvous {
	if now == nil {
		now = time.Now
	}
	srcs, _ := simplelru.NewLRU[netip.Prefix, *source](max(lim.Sources, 1), nil) // errors only on a size < 1
	return &Rendezvous{lim: lim, now: now, bySID: map[[16]byte]*box{}, byCh: map[int]*box{}, byTok: map[string]*RelayEnd{}, turns: map[[32]byte]*passTurn{}, byRID: map[[agentservices.RIDSize]byte]*box{}, room: make(chan struct{}), srcs: srcs, heldBy: map[netip.Prefix]sourceShares{}, freeOS: debug.FreeOSMemory, stalls: list.New()}
}

// SetFreeRelayPaused pauses (true) or resumes (false) shares opened
// without a Plus pass (nf1.anon.free_relay_paused). Safe to call at any
// time, concurrently with requests: it applies to opens from then on;
// sessions already open keep what they opened as (signalling only or
// not).
func (r *Rendezvous) SetFreeRelayPaused(p bool) { r.paused.Store(p) }

// FreeRelayPausedNow reports what SetFreeRelayPaused set.
func (r *Rendezvous) FreeRelayPausedNow() bool { return r.paused.Load() }

// Sources is the number of sources the relay remembers.
func (r *Rendezvous) Sources() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srcs.Len()
}

// Opened is OPEN's answer.
type Opened struct {
	SID     [16]byte
	Channel int // 0 for a pair session (QR only)
	Expires time.Time
	Mailbox Mailbox // the sender's end (an *RelayEnd at the relay)
	Token   string  // the sender end's bearer token (Rendezvous.End)
	Signal  bool    // the relay carries the share's signalling only: Paused is not nil
	Paused  error   // why: ErrPaused, ErrPausedMonth
	Life    int64   // an app's: seconds it lives from its claim (0: no end of its own)
}

// sourceKey is the source ip counts to: an IPv4 address, an IPv6 /64 (one
// host's usual share, as platform/connlimit.SourceKey counts it).
func sourceKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked()
	}
	return netip.PrefixFrom(ip, ip.BitLen())
}

// siteKey is the site ip is in: an IPv6 /48, what one customer usually gets
// (RFC 6177), 65,536 sources; ok false for IPv4, where a source is all.
func siteKey(ip netip.Addr) (site netip.Prefix, ok bool) {
	if ip = ip.Unmap(); !ip.Is6() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, 48).Masked(), true
}

// sourceOf is the budgets of ip's source, its site's with them.
func (r *Rendezvous) sourceOf(ip netip.Addr) *source {
	s := r.budgets(sourceKey(ip), r.lim.FailedClaims)
	if k, ok := siteKey(ip); ok { // after s, so a site is forgotten after its sources
		s.site = r.budgets(k, siteClaims*r.lim.FailedClaims)
	}
	return s
}

// budgets are k's, with n failed claims an hour.
func (r *Rendezvous) budgets(k netip.Prefix, n int) *source {
	s, ok := r.srcs.Get(k)
	if !ok {
		s = &source{
			opens: rate.NewLimiter(rate.Every(time.Hour/time.Duration(max(r.lim.PerHour, 1))), r.lim.PerHour),
			bytes: rate.NewLimiter(rate.Limit(float64(r.lim.DayBytes)/(24*time.Hour).Seconds()), int(min(r.lim.DayBytes, math.MaxInt))),
		}
		if n > 0 {
			s.failed = rate.NewLimiter(rate.Every(time.Hour/time.Duration(n)), n)
		}
		r.srcs.Add(k, s)
	}
	return s
}

// allow takes one of s's opens an hour, or says how long to wait.
func (r *Rendezvous) allow(s *source, now time.Time) error {
	if !s.opens.AllowN(now, 1) {
		return r.lim.rateErr(wait(s.opens, now, 1))
	}
	return nil
}

// pool is the channel range a new code draws from: Channels to start
// with, a digit more each time the codes in use pass half of it.
func (r *Rendezvous) pool() int {
	n := max(r.lim.Channels, 9)
	for len(r.byCh) >= n/2 && n < math.MaxInt32/10 {
		n = n*10 + 9
	}
	return n
}

// Open allocates a session (and a code channel for a share) for a sender at
// ip; want is the bytes the sender means to relay (0: it does not say). A
// want over the cap, or over what the source has left today, is refused
// before anything is spent; so is a session past the relay's total.
func (r *Rendezvous) Open(kind Kind, ip netip.Addr, want int64) (Opened, error) {
	return r.OpenPass(kind, ip, want, nil, [16]byte{}, At{})
}

// OpenPass is Open with a Plus pass for share (spec/PlusPass.tla Ask;
// none: Open): the share's cap is the pass's tier's and the source's day
// budget does not count it.
func (r *Rendezvous) OpenPass(kind Kind, ip netip.Addr, want int64, pass []byte, share [16]byte, at At) (Opened, error) {
	return r.OpenWire(context.Background(), kind, ip, want, pass, share, at, ThisWire)
}

// OpenWire is OpenPass for an opener of wire range w (spec/WireVersion.tla
// Open): kept with the session for the claim; a range below MinWire is
// ErrUpdate before anything opens or is spent. With a pass
// (spec/PlusPass.tla): the relay's own checks first (the pass's key,
// signature, expiry and tier: ErrNotHere, nothing spent; the tier's cap,
// busy), then the issuer spends it for share, outside the relay's lock;
// no answer is ErrIssuerDown and nothing opens (fail closed); a refused
// pass is ErrPass; another relay's live lease is ErrHeld. The share opens
// on the issuer's ok only, this relay its holder under a lease
// (pluspass.RelayLease from the call's send) it renews every
// pluspass.RenewEvery while the share lives, and ends at the issuer when
// the share ends. An open that fails after the ok (busy,
// or the month's budget, since) releases the share: the client's retry at
// the next listed relay takes it over. The relay holds one share of a pass
// at a time.
func (r *Rendezvous) OpenWire(ctx context.Context, kind Kind, ip netip.Addr, want int64, pass []byte, share [16]byte, at At, w Wire) (Opened, error) {
	if len(pass) == 0 {
		r.mu.Lock()
		defer r.mu.Unlock()
		now, err := r.admit(kind, w)
		if err != nil {
			return Opened{}, err
		}
		return r.openFree(kind, ip, want, now, at, w)
	}
	if r.Passes == nil {
		return Opened{}, passErr(errNoPasses)
	}
	k, err := r.ask(kind, ip, want, pass, w)
	if err != nil {
		return Opened{}, err
	}
	key := sha256.Sum256(pass)
	if err := r.passTurn(ctx, key, share); err != nil {
		return Opened{}, err
	}
	sent, v := r.now(), r.Passes
	gen, may, err := v.Spend(ctx, pass, share) // PlusPass.tla Serve, Timeout
	if err != nil {
		r.mu.Lock()
		r.turnOver(key)
		r.mu.Unlock()
	}
	switch {
	case errors.Is(err, pluspass.ErrIssuerDown):
		return Opened{}, ErrIssuerDown
	case errors.Is(err, pluspass.ErrHeld):
		return Opened{}, ErrHeld
	case err != nil:
		return Opened{}, passErr(err)
	}
	r.mu.Lock() // PlusPass.tla Deliver: the ok
	defer r.mu.Unlock()
	now, err := r.admit(kind, w)
	var o Opened
	if err == nil {
		o, err = r.open(kind, ip, want, now, k.Cap, k.Tier, at, w)
	}
	if err != nil { // released (PlusPass.tla EndShare, ServeEnd)
		r.endPass(&box{v: v, pass: pass, share: share, gen: gen})
		return Opened{}, err
	}
	b := r.bySID[o.SID]
	b.v, b.pass, b.share, b.gen, b.may, b.booked = v, pass, share, gen, may, min(may, pluspass.Reserve)
	t := r.turns[key]
	close(t.busy)
	t.b, t.busy = b, nil
	b.lease, b.renewAt = sent.Add(pluspass.RelayLease), sent.Add(pluspass.RenewEvery)
	r.fix(b)
	return o, nil
}

// openFree is an admitted open without a pass. r.mu held.
func (r *Rendezvous) openFree(kind Kind, ip netip.Addr, want int64, now time.Time, at At, w Wire) (Opened, error) {
	if why := r.freePaused(now); kind == KindShare && why != nil { // signalling only: the files go direct, so no declared size is refused
		o, err := r.open(kind, ip, 0, now, r.lim.Cap, "", at, w)
		if err == nil {
			b := r.bySID[o.SID]
			b.sigOnly, b.signals = why, rate.NewLimiter(SignalRate, SignalBytes)
			o.Signal, o.Paused = true, why
		}
		return o, err
	}
	return r.open(kind, ip, want, now, r.lim.Cap, "", at, w)
}

// freePaused is why the relay carries only the signalling of a share opened
// now without a pass (nil: it carries the share). A switch says no date, so
// it goes first.
func (r *Rendezvous) freePaused(now time.Time) error {
	switch {
	case r.paused.Load():
		return ErrPaused
	case r.Month != nil && r.Month.FreeOver(now):
		return ErrPausedMonth
	}
	return nil
}

// signalling takes n bytes of b's out of what the relay carries for a
// signalling-only share, or ends it: false. r.mu held.
func (r *Rendezvous) signalling(b *box, now time.Time, n int) bool {
	if b.sigOnly == nil || b.signals.AllowN(now, n) {
		return true
	}
	r.free(b, "paused", b.sigOnly)
	return false
}

// passTurn is one Plus pass at this relay: the share opened with it, or
// a call to the issuer on its way (busy, closed after it) that spends or
// ends one.
type passTurn struct {
	b    *box
	busy chan struct{}
}

// passTurn waits until no call for the pass key is on its way, and takes
// the turn for one (turnOver, or an opened share's end, gives it back). A
// share of it that is here ends first: its sender opened it again.
func (r *Rendezvous) passTurn(ctx context.Context, key [32]byte, share [16]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		t := r.turns[key]
		if t == nil {
			r.turns[key] = &passTurn{busy: make(chan struct{})}
			return nil
		}
		if t.b != nil {
			if t.b.share != share {
				return passErr(pluspass.ErrSpent) // as the issuer says
			}
			r.free(t.b, "replaced", errReplaced)
		}
		busy := t.busy
		r.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
		}
		r.mu.Lock()
		if ctx.Err() != nil {
			return ErrIssuerDown
		}
	}
}

// turnOver ends the turn of key's call. r.mu held.
func (r *Rendezvous) turnOver(key [32]byte) {
	close(r.turns[key].busy)
	delete(r.turns, key)
}

// startRenew renews b's lease at the issuer, unless a renewal is on its
// way (spec/PlusPass.tla Renew), and books Reserve bytes past those b
// carried once half of what is booked is left (Book). r.mu held.
func (r *Rendezvous) startRenew(b *box, now time.Time) {
	if b.renewed != nil {
		return
	}
	b.renewed = make(chan struct{})
	carry := b.booked
	if b.low() {
		carry = max(carry, min(b.may, b.bytes+pluspass.Reserve))
	}
	go r.renew(b, now, b.pass, carry)
}

// low: b carries under a pass, and is to book more.
func (b *box) low() bool {
	return b.pass != nil && b.booked < b.may && b.bytes > b.booked-pluspass.Reserve/2
}

// booking waits until n more bytes of b's are booked (spec/PlusPass.tla
// Send): nothing waits without a pass, or past what the pass may carry
// (charge refuses it). r.mu held, not while it waits.
func (r *Rendezvous) booking(ctx context.Context, b *box, n int) {
	for b.pass != nil && b.bytes+int64(n) > b.booked && b.booked < b.may && ctx.Err() == nil {
		r.startRenew(b, r.now())
		done := b.renewed
		r.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		}
		r.mu.Lock()
		r.sweep(r.now())
	}
}

// renew is startRenew's call, sent at sent: an ok extends the lease to
// RelayLease from sent, and carry is booked; a refusal ends the share; no
// answer is asked again in RenewRetry, or a second later when bytes wait
// for their booking, until the lease lapses (timeout).
func (r *Rendezvous) renew(b *box, sent time.Time, pass []byte, carry int64) {
	err := b.v.Renew(context.Background(), pass, b.share, b.gen, [32]byte{}, carry)
	back := r.now()
	if errors.Is(err, pluspass.ErrIssuerDown) {
		time.Sleep(time.Second)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	close(b.renewed)
	b.renewed = nil
	switch {
	case b.pass == nil:
	case err == nil:
		b.booked = carry
		if l := sent.Add(pluspass.RelayLease); l.After(b.lease) {
			b.lease = l
			r.fix(b)
		}
	case !errors.Is(err, pluspass.ErrIssuerDown):
		r.free(b, "lease", errLeaseLost)
	default: // so an issuer away for RelayLease - RenewEvery - RenewRetry - SpendTimeout (30 s) ends no share
		b.renewAt = back.Add(pluspass.RenewRetry)
		r.fix(b)
	}
}

// endPass tells the issuer, once, that b's share ended here, with the bytes
// it carried and whether its sender said that they used the pass up
// (spec/PlusPass.tla EndShare); unanswered, what is booked counts as
// carried once the issuer's lease ran out, or the pass is spent here again.
// The pass's turn is the call's. r.mu held.
func (r *Rendezvous) endPass(b *box) {
	if b.pass == nil {
		return
	}
	key, pass := sha256.Sum256(b.pass), b.pass
	b.pass = nil
	t := r.turns[key]
	if t.b != nil {
		t.b, t.busy = nil, make(chan struct{})
	}
	go func(carried int64, used bool) {
		_ = b.v.End(context.Background(), pass, b.share, b.gen, carried, used)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.turnOver(key)
	}(b.bytes, b.used)
}

// admit is an open's checks before its own: the wire range, the month's
// budget (RelayBudget.tla Open: before the pass). Under r.mu.
func (r *Rendezvous) admit(kind Kind, w Wire) (time.Time, error) {
	if w.Hi < r.MinWire { // WireVersion.tla Open
		return time.Time{}, ErrUpdate
	}
	now := r.now()
	r.sweep(now)
	if kind == KindShare && r.Month != nil {
		if err := r.Month.admit(now); err != nil {
			return time.Time{}, err
		}
	}
	return now, nil
}

// ask is the relay's look at a pass before the issuer is asked
// (PlusPass.tla Ask): admit, the pass (Verifier.Check), the tier's cap and
// a free session, so a share that cannot open spends nothing.
func (r *Rendezvous) ask(kind Kind, ip netip.Addr, want int64, pass []byte, w Wire) (pluspass.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.admit(kind, w); err != nil {
		return pluspass.Key{}, err
	}
	k, err := r.Passes.Check(pass)
	switch {
	case errors.Is(err, pluspass.ErrNotHere):
		return k, ErrNotHere
	case err != nil:
		return k, passErr(err)
	case want > k.Cap:
		return k, passCapErr(k, want)
	case len(r.due)-r.held >= r.lim.Sessions:
		return k, ErrBusy
	}
	return k, r.holds(ip)
}

func (r *Rendezvous) open(kind Kind, ip netip.Addr, want int64, now time.Time, capB int64, tier string, at At, w Wire) (Opened, error) {
	if want > capB {
		return Opened{}, r.lim.capErr(want)
	}
	if len(r.due)-r.held >= r.lim.Sessions {
		return Opened{}, ErrBusy
	}
	if err := r.holds(ip); err != nil {
		return Opened{}, err
	}
	src := r.sourceOf(ip)
	if tier == "" {
		if w := wait(src.bytes, now, float64(want)); w > 0 {
			return Opened{}, r.lim.dayErr(w)
		}
	}
	if err := r.allow(src, now); err != nil {
		return Opened{}, err
	}
	b := &box{kind: kind, dl: now.Add(Unclaimed), wake: make(chan struct{}), src: src, want: want, idx: -1, cap: capB, tier: tier, at: at, wire: w}
	b.idle[0] = now
	r.hold(b, ip)
	if kind == KindShare {
		n := r.pool()
		for {
			c, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
			if ch := int(c.Int64()) + 1; r.byCh[ch] == nil {
				b.channel = ch
				break
			}
		}
		r.byCh[b.channel] = b
		r.cjt.open(b.channel, at)
	}
	b.sid = NewSecret()
	r.bySID[b.sid] = b
	e := r.bind(b, 0)
	r.fix(b)
	o := Opened{SID: b.sid, Channel: b.channel, Expires: b.dl, Mailbox: e, Token: e.tok}
	return o, nil
}

// bind makes the box's end me and its bearer token.
func (r *Rendezvous) bind(b *box, me int) *RelayEnd {
	var t [32]byte
	_, _ = rand.Read(t[:]) // crypto/rand.Read never returns an error
	e := &RelayEnd{r: r, b: b, me: me, tok: base64.RawURLEncoding.EncodeToString(t[:]), hop: &relayHop{}}
	b.tok[me] = e.tok
	b.hops[me].Store(e.hop)
	r.byTok[e.tok] = e
	return e
}

// End is the end a bearer token names, nil once its session is forgotten.
func (r *Rendezvous) End(token string) *RelayEnd {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byTok[token]
}

// ClaimSID claims a pair session by its id (the QR). A share is claimed
// by its code's channel only (ClaimChannel): its sid is no way in.
func (r *Rendezvous) ClaimSID(sid [16]byte, ip netip.Addr) (*RelayEnd, error) {
	return r.ClaimSIDWire(sid, ip, ThisWire)
}

// ClaimSIDWire is ClaimSID for a claimer of wire range w (ClaimWire).
func (r *Rendezvous) ClaimSIDWire(sid [16]byte, ip netip.Addr, w Wire) (*RelayEnd, error) {
	e, _, err := r.claimPair(sid, ip, w, [16]byte{})
	return e, err
}

func (r *Rendezvous) claimPair(sid [16]byte, ip netip.Addr, w Wire, id [16]byte) (e *RelayEnd, again bool, err error) {
	return r.claim(ip, w, true, id, func() *box {
		if b := r.bySID[sid]; b != nil && b.kind == KindPair {
			return b
		}
		return nil
	}, func(*box) {})
}

// ClaimChannel claims a share by its code's channel and the placement
// (At) the claimant split its code with. The first claim naming the
// share's own At burns the code: every later claim, right words or not,
// is refused (and names no session). A claim naming another At is refused
// the same way and spends nothing (spec/CodeJoin.tla OnlyMatchingSpends).
func (r *Rendezvous) ClaimChannel(channel int, at At, ip netip.Addr) (*RelayEnd, [16]byte, error) {
	return r.ClaimChannelWire(channel, at, ip, ThisWire)
}

// ClaimChannelWire is ClaimChannel for a claimer of wire range w: a range
// that misses the opener's or MinWire is refused before the session
// changes (spec/WireVersion.tla Claim): ErrUpdate when the claimer is the
// older side (the code stays claimable), ErrPeerUpdate when the opener is
// (its share ends with ErrUpdate, which it shows). The end's OpenerWire
// is the opener's range, for the claimer's pick.
func (r *Rendezvous) ClaimChannelWire(channel int, at At, ip netip.Addr, w Wire) (*RelayEnd, [16]byte, error) {
	e, _, err := r.claimChannel(channel, at, ip, w, true, [16]byte{})
	if err != nil {
		return nil, [16]byte{}, err
	}
	return e, e.b.sid, nil
}

func (r *Rendezvous) claimChannel(channel int, at At, ip netip.Addr, w Wire, charge bool, id [16]byte) (e *RelayEnd, again bool, err error) {
	return r.claim(ip, w, charge, id, func() *box {
		if b := r.byCh[channel]; b != nil && b.at == at {
			return b
		}
		return nil
	}, func(b *box) { r.cjt.join(channel, at, b != nil && b.st == stOpen) }) // claim spends exactly this box
}

// ChainAdmit refuses a claim this relay would carry to another (core/
// relaychain) at or over its month's relayed-byte budget, or at its free
// relay's limit of it (whether the share has a pass, only the code's relay
// knows), before anything is forwarded or spent (spec/RelayBudget.tla Open,
// at each hop): the party claims at the code's relay itself.
func (r *Rendezvous) ChainAdmit() error {
	if r.Month == nil {
		return nil
	}
	now := r.now()
	if r.Month.FreeOver(now) {
		return ErrPausedMonth
	}
	return r.Month.admit(now)
}

// ChainCount counts n bytes this relay carried on a chained carrier
// against its month's budget (spec/RelayBudget.tla Forward, at each hop;
// home counts its own in its box); an error: the budget's file failed,
// the carrier ends.
func (r *Rendezvous) ChainCount(n int) error {
	if r.Month == nil || n == 0 {
		return nil
	}
	return r.Month.count(r.now(), int64(n))
}

// AllowClaim starts a claim of ip's that this relay forwards to the code's
// relay (core/relaychain), or says how long to wait: ip's failed claims an
// hour are spent (Limits.FailedClaims). done, called once, says whether the
// claim failed; until then it counts as one that did.
func (r *Rendezvous) AllowClaim(ip netip.Addr) (done func(failed bool), err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sourceOf(ip)
	if err := r.startClaim(s, r.now()); err != nil {
		return nil, err
	}
	return func(failed bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		s.settle(r.now(), failed)
	}, nil
}

// ClaimForwarded is ClaimChannelWire for a claim another relay forwarded
// (core/relaychain): that relay charged the claim's source (AllowClaim),
// so no source here pays for it; the code burns as ClaimEnd's, for the
// claim's id.
func (r *Rendezvous) ClaimForwarded(c *Claim) (e *RelayEnd, again bool, err error) {
	return r.claimChannel(c.Channel, c.At, netip.Addr{}, *c.W, false, c.id())
}

// claim is a claim charged to ip's source (charge) of a claimer of wire
// range w: the session find names, claimed for id, or its end again when id
// (zero: none) had claimed it and its claimer sent no frame yet (one that did
// has the token: a request that comes late takes nothing from it). tried is told the session looked up.
func (r *Rendezvous) claim(ip netip.Addr, w Wire, charge bool, id [16]byte, find func() *box, tried func(*box)) (e *RelayEnd, again bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w.Hi < r.MinWire { // WireVersion.tla Claim
		return nil, false, ErrUpdate
	}
	now := r.now()
	r.sweep(now)
	b := find()
	if b != nil && b.st == stClaimed && id != ([16]byte{}) && hmac.Equal(b.claimID[:], id[:]) { // before the budget: only the claim that paid knows the id
		if b.seen[1] != 0 {
			return nil, false, ErrUsedOrWrong
		}
		return r.byTok[b.tok[1]], true, nil
	}
	var src *source
	if charge {
		src = r.sourceOf(ip)
		if err := r.startClaim(src, now); err != nil { // before b is looked at: a guess past the budget learns nothing
			return nil, false, err
		}
	}
	tried(b)
	if b == nil || b.st != stOpen {
		src.settle(now, true)
		return nil, false, ErrUsedOrWrong
	}
	if err := wireMiss(w, b.wire, r.MinWire); err != nil {
		src.settle(now, true)              // it told a live channel from a free one
		if errors.Is(err, ErrPeerUpdate) { // the opener is the older side: tell it
			r.closeUpdate(b, now)
		}
		return nil, false, err
	}
	b.st, b.claimID = stClaimed, id
	b.dl = now.Add(claimedLife)
	if b.app {
		b.dl = now.Add(r.lim.appLife())
	}
	b.claimed, b.idle[1], b.moved = now, now, now
	b.claimer = src
	r.received(b)
	e = r.bind(b, 1)
	r.fix(b)
	return e, false, nil
}

// closeUpdate ends b, whose opener is older than a claimer, with
// ErrUpdate (END update): closed at once, so no claim takes it, but its
// opener's token is kept until it reads the END (a carrier that attaches
// later reads it too) or Abandon passes (spec/WireVersion.tla Claim).
func (r *Rendezvous) closeUpdate(b *box, now time.Time) {
	b.st, b.reason, b.err = stClosed, "update", ErrUpdate
	b.dl = minTime(b.dl, now.Add(Abandon))
	r.fix(b)
	b.signal()
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Sweep ends every session that is due; a 1 s timer calls it while the
// relay holds a session, and OPEN, CLAIM and each frame call it too. It pops the deadline heap: no
// walk over the sessions that are not due.
func (r *Rendezvous) Sweep() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.sweep(now)
	r.evict(now)
}

// track puts end i of b at the back of r.stalls (its progress is now)
// while a frame is held for it, and takes it out when none is: the list
// stays in the order of prog.
func (r *Rendezvous) track(b *box, i int) {
	if b.stall[i] != nil {
		r.stalls.Remove(b.stall[i])
		b.stall[i] = nil
	}
	if b.held(i) && !b.freed && !b.parked(i) && !b.pause.kept() {
		b.stall[i] = r.stalls.PushBack(heldEnd{b, i})
	}
}

// evict closes the oldest stalled transfers past Limits.Stalled
// (AnonShare.tla EvictRelay: only a stalled one, never a flowing one): a
// confirmed session whose held record waited StallAfter or longer. A
// stalled transfer holds about the window its throughput needs in the
// kernel (~2 MiB) and ~350 KiB of Go heap at the relay until Abandon;
// the cap bounds their sum. The cap counts connections, each holding its
// socket buffers in the kernel: a stalled share counts every stream
// attached to its held ends (a share striped over several connections
// counts each), and at least once per v1 record its held frames fill
// (stallUnits), so larger records never raise the stalled transfers'
// memory past the cap's. Closing the share holding the oldest stalled
// connection reclaims that connection and its others. It walks the
// stalled ends only (r.stalls, oldest first), never every session.
func (r *Rendezvous) evict(now time.Time) {
	if r.lim.Stalled <= 0 {
		return
	}
	var st []*box
	n := 0
	seen := map[*box]bool{}
	for el := r.stalls.Front(); el != nil; el = el.Next() {
		h := el.Value.(heldEnd)
		if now.Sub(h.b.prog[h.i]) < StallAfter {
			break
		}
		if h.b.confirmed() && !seen[h.b] {
			seen[h.b] = true
			st = append(st, h.b)
			n += h.b.stallCount()
		}
	}
	if n <= r.lim.Stalled {
		return
	}
	for _, b := range st {
		n -= b.stallCount()
		r.free(b, "evicted", errEvicted)
		if n <= r.lim.Stalled {
			return
		}
	}
}

// stallCount is how many of Limits.Stalled stalled b counts for: its
// stalled connections (the streams attached to each end a frame is held
// for, at least one an end), at least its stallUnits.
func (b *box) stallCount() int {
	conns := 0
	for i := range 2 {
		if !b.held(i) {
			continue
		}
		conns += max(1, b.att[i])
	}
	return max(conns, b.stallUnits())
}

// stallUnits is how many of Limits.Stalled b counts for: its held
// frames' bytes in MaxFrame units, at least 1.
func (b *box) stallUnits() int {
	var n int64
	for i := range 2 {
		n += b.outN[i]
		for _, f := range b.q[i] {
			n += int64(len(f.Body))
		}
	}
	const unit = MaxFrame
	return max(1, int((n+unit-1)/unit))
}

// arm sweeps after sweepTick while the relay holds a session
// (time.AfterFunc: no goroutine while it holds none).
func (r *Rendezvous) arm() {
	if r.timer == nil && len(r.due) > 0 {
		r.timer = time.AfterFunc(sweepTick, r.tick)
	}
}

func (r *Rendezvous) tick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timer = nil
	now := r.now()
	r.sweep(now)
	r.evict(now)
	if r.peak >= relief && r.queued <= r.peak/4 && now.Sub(r.relieved) >= time.Minute {
		r.peak, r.relieved = r.queued, now
		go r.freeOS()
	}
	r.arm()
}

func (r *Rendezvous) sweep(now time.Time) {
	for len(r.due) > 0 && now.After(r.due[0].key) {
		r.timeout(r.due[0], now)
	}
}

// timeout ends b at its first timer: the ceiling, the handshake or an
// abandoned end; or frees an ended b's quarantined channel.
func (r *Rendezvous) timeout(b *box, now time.Time) {
	pair, unpaired := b.handshakeBy()
	switch {
	case b.freed:
		delete(r.byCh, b.channel)
		heap.Remove(&r.due, b.idx)
		r.held--
	case b.pause.kept():
		r.free(b, b.reason, nil)
	case now.After(b.dl):
		r.free(b, "expired", nil)
	case b.parkOver(now):
		r.free(b, "pause", ErrPauseOver)
	case b.st == stClaimed && !b.app && !b.anyParked() && now.After(b.quietAt()): // past the join life, no progress for claimedQuiet (AnonShare.tla QuietDue)
		r.free(b, "expired", nil)
	case unpaired && now.After(pair):
		r.free(b, "stalled", errStalled)
	case b.detachedFor(now, 0) || b.detachedFor(now, 1):
		r.free(b, "abandoned", ErrPeerGone)
	case b.pass != nil && now.After(b.lease): // PlusPass.tla Lapse
		r.free(b, "lease", errLeaseLost)
	case b.pass != nil && now.After(b.renewAt): // PlusPass.tla Renew
		b.renewAt = now.Add(pluspass.RenewEvery)
		r.fix(b)
		r.startRenew(b, now)
	default: // a held frame not written for Abandon
		r.free(b, "abandoned", errNoProgress)
	}
}

// fix puts b where its timers say in the heap.
func (r *Rendezvous) fix(b *box) {
	if b.freed {
		return
	}
	b.key = b.due()
	if b.idx < 0 {
		heap.Push(&r.due, b)
		r.arm()
	} else {
		heap.Fix(&r.due, b.idx)
	}
}

// unlink forgets b's sid: no claim reaches it again (a CLOSE does this at
// once). Its channel stays b's, refusing claims, until Quarantine after
// the end (free).
func (r *Rendezvous) unlink(b *box) {
	if r.bySID[b.sid] == b {
		delete(r.bySID, b.sid)
	}
}

// drop empties queue i, giving its bytes back; its buffers go to the GC,
// not the pool (a burst of abandoned sessions would park its peak there).
func (r *Rendezvous) drop(b *box, i int) {
	for _, f := range b.q[i] {
		r.queued -= int64(len(f.Body))
	}
	r.queued -= b.outN[i] // the route's write still holds the buffer; it gives it back
	b.q[i], b.out[i], b.outN[i] = nil, 0, 0
	r.track(b, i)
	r.signalRoom()
}

// signalRoom wakes the senders waiting for the relay's total, if any.
// quicNow is QUIC's answer (nil without one).
func (r *Rendezvous) quicNow() *QUICCarriers {
	if r.QUIC == nil {
		return nil
	}
	return r.QUIC()
}

// quicRoom: the QUIC pool holds one more leg (true without QUIC carriers).
func (r *Rendezvous) quicRoom() bool {
	q := r.quicNow()
	return q == nil || q.Room()
}

func (r *Rendezvous) signalRoom() {
	if r.starved {
		r.starved = false
		close(r.room)
		r.room = make(chan struct{})
	}
}

// free ends b (AnonShare.tla Free): the queues dropped, its sid, tokens
// and timers forgotten in the same step; its channel is quarantined
// (Reuse): b stays in byCh, refusing claims, and in the heap until
// Quarantine from now.
func (r *Rendezvous) free(b *box, reason string, err error) {
	if b.freed {
		return
	}
	if b.st != stClosed {
		b.st, b.reason = stClosed, reason
		if b.err == nil {
			b.err = err
		}
		r.endPass(b)         // it carries no more
		if r.keepParked(b) { // a paused end reads the end when it is back
			r.drop(b, 0)
			r.drop(b, 1)
			return
		}
	}
	b.freed = true
	r.endPark(b, 0)
	r.endPark(b, 1)
	r.unhold(b)
	if b.app { // AppPool.tla Free
		r.apps.open--
	}
	r.claimEnds(b, true)
	r.unbind(b)
	if b.relaying && r.OnRelayed != nil {
		r.OnRelayed(b.kind, 0, false, true)
	}
	r.endPass(b)
	r.unlink(b)
	r.drop(b, 0)
	r.drop(b, 1)
	for i, t := range b.tok {
		delete(r.byTok, t)
		b.hops[i].Store(nil) // the frames it kept: no carrier resumes, and b may stay for Quarantine
	}
	if b.idx >= 0 {
		heap.Remove(&r.due, b.idx)
	}
	if b.channel != 0 && r.byCh[b.channel] == b {
		b.key = r.now().Add(Quarantine)
		heap.Push(&r.due, b)
		r.held++
		r.arm()
	}
	b.signal()
}

// Len is the number of sessions the relay holds (each until it ends, or
// a closed one until its peer has read the CLOSE).
func (r *Rendezvous) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.due) - r.held
}

// Queued is the frame bytes the relay holds, every session together.
func (r *Rendezvous) Queued() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queued
}

// RelayEnd is one party's end of a session: the Mailbox the route serves.
type RelayEnd struct {
	r   *Rendezvous
	b   *box
	me  int
	tok string
	cur *carrierHold // the carrier serving this end (ServeCarrier); r.mu
	hop *relayHop    // the hop's resume (resume.go); a pointer: RelayEnd stays comparable
}

// errWake: take was woken for an ACK (serveDown).
var errWake = errors.New("anonshare: woken")

// errPeerNotice: take returned a notice of the other end's carriers
// (peerTell), not a frame of the box.
var errPeerNotice = errors.New("anonshare: peer notice")

// lose ends the session: a resumed carrier's FROM named frames the
// relay never read (errHopGap).
func (e *RelayEnd) lose() {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	e.r.free(e.b, "lost", errHopGap)
}

// carrier makes h the end's current carrier and returns the one before
// (nil: none).
func (e *RelayEnd) carrier(h *carrierHold) *carrierHold {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	old := e.cur
	e.cur = h
	return old
}

// claim is serveCarrier's first step for h: the end's current carrier,
// which h then replaces; with takeover h does not replace it yet (handoff,
// then carrier). lost: h's race was won by the current carrier.
func (e *RelayEnd) claim(h *carrierHold, takeover bool) (old *carrierHold, lost bool) {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	cur := e.cur
	if h.race != "" && cur != nil && cur.race == h.race {
		return nil, true
	}
	if takeover && cur != nil {
		return cur, false
	}
	e.cur = h
	return cur, false
}

// carrierDone forgets h unless a newer carrier took its place.
func (e *RelayEnd) carrierDone(h *carrierHold) {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	if e.cur == h {
		e.cur = nil
	}
}

// SID is the session's id.
func (e *RelayEnd) SID() [16]byte { return e.b.sid }

// Token is the end's bearer token; it dies with the session.
func (e *RelayEnd) Token() string { return e.tok }

// Paired waits until the end's claim is known to have paired (the sender
// confirmed the receiver's words) or failed: false when the share ended, or
// ctx did, before the sender's confirmation.
func (e *RelayEnd) Paired(ctx context.Context) bool {
	for {
		e.r.mu.Lock()
		paired, live, wake := e.b.paired(), e.b.live(), e.b.wake
		e.r.mu.Unlock()
		if paired || !live {
			return paired
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return false
		}
	}
}

// OpenerWire is the wire range the session's opener speaks (fixed at open).
func (e *RelayEnd) OpenerWire() Wire { return e.b.wire }

// Parks is whether the relay holds the share while the claimer's phone
// suspends the app (park.go): its claim answer says "park".
func (e *RelayEnd) Parks() bool { return e.b.parks() }

// Signal is whether the relay carries the session's signalling only
// (ErrPaused): its claim answer says "signal".
func (e *RelayEnd) Signal() bool { return e.b.sigOnly != nil }

// Attach marks a stream of this end as attached until the returned func
// runs (the route: a request with the end's token). An end with no stream
// for Abandon closes the session. Send and Recv attach on their own.
func (e *RelayEnd) Attach() (detach func()) {
	r, b := e.r, e.b
	r.mu.Lock()
	b.att[e.me]++
	if b.att[e.me] == 1 { // attached again: the other end is told (spec/ShareGone.tla Reattach)
		b.attGen[e.me]++
		b.signal()
	}
	r.fix(b)
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			b.att[e.me]--
			if b.att[e.me] == 0 {
				b.idle[e.me] = r.now()
				b.signal() // detached: the other end is told (Detach)
			}
			r.fix(b)
			r.mu.Unlock()
		})
	}
}

// peerTold is what a carrier of this end was told of the other end's
// carriers (spec/ShareGone.tla told): nothing yet, or attached or
// detached at the other end's attach generation.
type peerTold struct {
	on    *carrierHold // the carrier itself (nil: a Recv, on none)
	bind  bool         // NoticeBound was told (the sender's carriers, W2)
	park  uint64       // the PARK this carrier told the answer of (park.go)
	pause uint64       // the other end's pause it told of before the pairing (pauseTell)
	said  bool
	det   bool
	gen   uint64
}

// peerTell is the notice a carrier of this end owes about the other
// end's carriers (spec/ShareGone.tla Tell), or none (ok false): the
// state first on a carrier, then each change; a re-attach since the
// last notice is told even when the other end is detached again (a
// quick break never hides one: attached, then detached). Only once the
// share is claimed, the other end has attached a carrier once (one still
// dialling its first has not left: Abandon covers one that never comes;
// spec/ShareGone.tla NeverLeftUnattached), and while it has not closed.
// r.mu held.
func (e *RelayEnd) peerTell(t *peerTold) (Frame, bool) {
	b, p := e.b, 1-e.me
	if b.claimed.IsZero() || b.attGen[p] == 0 || b.gone[p] {
		return Frame{}, false
	}
	det, gen := b.att[p] == 0, b.attGen[p]
	if t.said && t.det == det && t.gen == gen {
		return Frame{}, false
	}
	if t.said && t.gen != gen && det {
		det = false // the re-attach first; the detach at the next look
	}
	t.said, t.det, t.gen = true, det, gen
	n := NoticePeerAttached
	if det {
		n = NoticePeerDetached
	}
	return Frame{Kind: FrameNotice, Body: []byte{byte(n)}}, true
}

// ended is the error a party gets from an ended session.
func (b *box) ended() error {
	if b.err != nil { // set before the end: both ends get the same sentence
		return b.err
	}
	return endErr(b.reason)
}

// Room waits until a record from this end would be queued without
// waiting (the route reads the sender's next body only then), the session
// ends (its error) or ctx does.
func (e *RelayEnd) Room(ctx context.Context) error {
	r, b := e.r, e.b
	for {
		r.mu.Lock()
		r.sweep(r.now())
		if !b.live() {
			r.mu.Unlock()
			return b.ended()
		}
		if !b.full(e.me) && r.queued < r.lim.Queued {
			r.mu.Unlock()
			return nil
		}
		r.starved = r.starved || r.queued >= r.lim.Queued
		wake, room := b.wake, r.room
		r.mu.Unlock()
		select {
		case <-wake:
		case <-room:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Send queues f for the peer, keeping f.Body (the caller does not reuse
// it): an allowed kind, in the protocol's order
// (PAKE, CONFIRM, then REC; CLOSE any time), within its size; every byte
// counts toward the share's cap and the source's day. It waits while the
// peer's queue holds Window frames or, for a REC, the relay's total is
// reached.
func (e *RelayEnd) Send(ctx context.Context, f Frame) error { return e.send(ctx, f, false) }

// send is Send; hop: for a resumed carrier's reader (serveUp), whose wait
// for room counts as holding the party's stream (relayHop.held, hopJam).
func (e *RelayEnd) send(ctx context.Context, f Frame, hop bool) error {
	detach := e.Attach()
	defer detach()
	r, b := e.r, e.b
	var month monthTake
	if f.Kind != FrameBind && f.Kind != FrameReport { // no relayed bytes (check)
		month = r.takeMonth(len(f.Body))
		defer month.giveBack()
	}
	r.mu.Lock()
	now := r.now()
	r.sweep(now)
	if !b.live() {
		if f.Kind == FrameReport && b.gone[1-e.me] && len(f.Body) <= maxReport && b.reports[e.me] < maxReports {
			r.report(b, e.me, f.Body) // the peer's CLOSE came first: see reportAfterClose
		}
		if f.Kind == FrameBack && b.pause.kept() { // back on the carrier that said PARK: it now reads why the share ended
			b.pause.on[e.me] = nil
			b.signal()
			r.mu.Unlock()
			return nil
		}
		r.mu.Unlock()
		return b.ended()
	}
	if f.Kind != FrameBind && f.Kind != FrameReport && f.Kind != FrameClose {
		if r.booking(ctx, b, len(f.Body)); !b.live() || ctx.Err() != nil {
			r.mu.Unlock()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return b.ended()
		}
		now = r.now()
	}
	wait, err := r.check(b, e.me, f, now, &month)
	if err != nil {
		r.mu.Unlock()
		return err
	}
	if f.Kind == FrameReport { // the relay's own, best effort: never forwarded
		r.report(b, e.me, f.Body)
		r.mu.Unlock()
		return nil
	}
	if f.Kind == FrameBind { // the relay's own: never forwarded
		err := r.bindRID(b, f.Body)
		r.mu.Unlock()
		return err
	}
	if b.early(e.me, f) {
		r.parkEarly(b, e.me, f)
		r.mu.Unlock()
		return nil
	}
	if parkFrame(f.Kind) {
		r.park(b, e.me, f)
		r.mu.Unlock()
		return nil
	}
	if f.Kind == FrameWord && wait > 0 { // the handshake's frames, ADDRESS and CLOSE are a few bytes each: never held
		r.mu.Unlock()
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		r.mu.Lock()
		r.sweep(r.now())
		if !b.live() {
			r.mu.Unlock()
			return b.ended()
		}
	}
	for {
		// the relay's total holds WORDs only: the handshake's frames,
		// ADDRESS and CLOSE are a few bytes each, bounded by the window
		if f.Kind == FrameClose || !b.full(e.me) && (f.Kind != FrameWord || r.queued+int64(len(f.Body)) <= r.lim.Queued) {
			r.queue(b, e.me, f)
			r.mu.Unlock()
			return nil
		}
		r.starved = r.starved || !b.full(e.me)
		wake, room := b.wake, r.room
		r.mu.Unlock()
		if hop {
			e.hop.held.Add(1)
			b.hopJam()
		}
		select {
		case <-wake:
		case <-room:
		case <-ctx.Done():
		}
		if hop {
			e.hop.held.Add(-1)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.mu.Lock()
		r.sweep(r.now())
		if !b.live() {
			r.mu.Unlock()
			return b.ended()
		}
	}
}

// check refuses (and ends the session for) a frame the protocol never
// sends, and counts f's bytes toward the budgets: how long to hold it
// (charge).
func (r *Rendezvous) check(b *box, me int, f Frame, now time.Time, month *monthTake) (time.Duration, error) {
	n, ok := maxBody[f.Kind]
	order := f.Kind == FrameClose ||
		f.Kind == FramePAKE && b.seen[me] == 0 ||
		f.Kind == FrameConfirm && b.seen[me] == 1 ||
		(f.Kind == FrameAddress || f.Kind == FrameWord) && b.seen[me] == 2 ||
		b.early(me, f) ||
		f.Kind == FramePark && b.confirmed() && b.parks() && !b.parked(me) && !b.pause.refused[me] ||
		f.Kind == FrameBack && (b.parked(me) || b.pause.refused[me]) ||
		f.Kind == FrameReport && b.reports[me] < maxReports ||
		f.Kind == FrameBind && me == 0 && !b.claimed.IsZero() && !b.bound // the sender's, once claimed, once (W2)
	if !ok || len(f.Body) > n || !order {
		r.free(b, "frame", errFrame)
		return 0, errFrame
	}
	if f.Kind == FrameBind || f.Kind == FrameReport { // the relay's own frames: no relayed bytes
		return 0, nil
	}
	if f.Kind != FrameClose && !r.signalling(b, now, len(f.Body)) {
		return 0, b.err
	}
	return r.charge(b, now, len(f.Body), month)
}

// monthTake is a frame's bytes in the month's count (RelayBudget.tla
// Forward), taken before r.mu is: the count may wait for the disk, and r.mu
// is every share's. Bytes charge did not keep are given back.
type monthTake struct {
	m     *Month
	month string
	n     int64
	err   error // the budget's file failed: the share ends
}

func (r *Rendezvous) takeMonth(n int) monthTake {
	if n == 0 || r.Month == nil {
		return monthTake{}
	}
	month, err := r.Month.take(r.now(), int64(n))
	if err != nil {
		return monthTake{err: err}
	}
	return monthTake{m: r.Month, month: month, n: int64(n)}
}

func (t *monthTake) giveBack() {
	if t.n > 0 {
		t.m.giveBack(t.month, t.n)
	}
}

// charge counts n relayed bytes toward b's cap and its source's day, and
// keeps them in the relay's month, ending b past one: how long the caller
// waits before it carries them (pace). r.mu held.
func (r *Rendezvous) charge(b *box, now time.Time, n int, month *monthTake) (time.Duration, error) {
	if b.bytes+int64(n) > b.cap+b.cap/100 { // the cap counts content: 1% for AEAD tags and framing
		if b.tier != "" {
			r.free(b, "cap", passCutErr(b.tier, b.cap))
		} else {
			r.free(b, "cap", r.lim.cutErr())
		}
		return 0, b.err
	}
	if b.pass != nil && b.bytes+int64(n) > b.may { // CarriedBound
		b.bytes = b.may // used up: no share opens for a rest that holds no frame
		r.free(b, "cap", errPassCarried)
		return 0, b.err
	}
	if b.tier == "" && !b.src.bytes.AllowN(now, n) {
		// The wait is for the rest the sender declared, else a full share.
		rest := r.lim.Cap
		if b.want > b.bytes {
			rest = b.want - b.bytes
		}
		r.free(b, "day", r.lim.dayErr(wait(b.src.bytes, now, float64(min(rest, r.lim.DayBytes)))))
		return 0, b.err
	}
	if b.app && !r.apps.take(r.lim.AppDayBytes, now, int64(n)) { // AppPool.tla Cut
		r.free(b, "apps", ErrAppsFull)
		return 0, b.err
	}
	if month.err != nil { // RelayBudget.tla ReserveFail
		r.free(b, "month", month.err)
		return 0, b.err
	}
	month.n = 0 // kept
	b.bytes += int64(n)
	if b.low() {
		r.startRenew(b, now) // PlusPass.tla Book
	}
	return r.pace(b, now, n), nil
}

// pace books n bytes of b's at Limits.Rate and says how long the caller
// waits before it carries them: all shares together carry at most Rate,
// each at most Rate over the shares that moved bytes in this second or the
// one before, on all its streams and both ways. A caller that waits reads
// nothing more, so flow control holds the sender. r.mu held.
func (r *Rendezvous) pace(b *box, now time.Time, n int) time.Duration {
	if r.lim.Rate <= 0 {
		return 0
	}
	if s := now.Unix(); s != r.flowing {
		if s != r.flowing+1 {
			r.flows[0] = 0
		}
		r.flowing, r.flows = s, [2]int{0, r.flows[0]}
	}
	if b.flowed != r.flowing {
		b.flowed = r.flowing
		r.flows[0]++
	}
	at := latest(now, latest(r.paid, b.paid))
	took := time.Duration(float64(n) / float64(r.lim.Rate) * float64(time.Second))
	r.paid = latest(r.paid, now).Add(took)
	b.paid = at.Add(took * time.Duration(max(r.flows[0], r.flows[1])))
	return at.Sub(now)
}

// queue puts f on the peer's queue (its body as given: the sender's
// buffer); a CLOSE forgets the session's sid and channel at once and drops
// what the closer has not read: the session ends when the peer reads it.
func (r *Rendezvous) queue(b *box, me int, f Frame) {
	if !b.held(1 - me) {
		b.prog[1-me] = r.now()
		defer r.track(b, 1-me)
	}
	b.q[1-me] = append(b.q[1-me], f)
	r.queued += int64(len(f.Body))
	r.peak = max(r.peak, r.queued)
	switch f.Kind {
	case FrameWord, FramePark, FrameBack:
		b.pause.words[me]++ // here, not as it was read: one that waited for room may have died with its carrier
	case FramePAKE, FrameConfirm:
		b.seen[me]++
		if b.paired() {
			r.claimEnds(b, false)
		}
	case FrameClose:
		b.st, b.reason, b.gone[me] = stClosed, "closed", true
		r.endPass(b)     // it carries no more
		r.endPark(b, me) // the closer reads nothing more
		r.keepParked(b)  // the other end, paused, reads the CLOSE when it is back
		r.unbind(b)
		r.unlink(b)
		r.drop(b, me)
		if !b.known(1 - me) { // no peer to read it
			r.free(b, "closed", nil)
			return
		}
	}
	r.fix(b)
	b.signal()
}

// Recv takes the next frame for this end; after the peer's CLOSE, the
// frames before it, then the CLOSE, then the session's end.
func (e *RelayEnd) Recv(ctx context.Context) (Frame, error) {
	f, err := e.take(ctx, nil, nil)
	if err == nil {
		e.written(int64(len(f.Body)))
	}
	return f, err
}

// take is Recv for the route's receive stream: the frame stays held (it
// counts toward Window and the relay's total) until written says its
// write returned, so the sender's next frame is read only then (PIPE).
// With told
// (a carrier's), a notice of the other end's carriers it owes comes
// first, as errPeerNotice with the notice; nothing is held for it. A carrier
// that a newer one replaced takes nothing more: its party has left it, and
// what it wrote there would be lost (spec/SharePark.tla Attach).
func (e *RelayEnd) take(ctx context.Context, wake <-chan struct{}, told *peerTold) (Frame, error) {
	detach := e.Attach()
	defer detach()
	r, b := e.r, e.b
	for {
		r.mu.Lock()
		r.sweep(r.now())
		if told != nil && b.live() {
			if e.me == 0 && b.bound && !told.bind { // W2: the BIND holds
				told.bind = true
				r.mu.Unlock()
				return Frame{Kind: FrameNotice, Body: []byte{byte(NoticeBound)}}, errPeerNotice
			}
			if f, ok := e.parkTell(told); ok {
				r.mu.Unlock()
				return f, errPeerNotice
			}
			if f, ok := e.pauseTell(told); ok { // before the detachment it explains
				r.mu.Unlock()
				return f, errPeerNotice
			}
			if f, ok := e.peerTell(told); ok {
				r.mu.Unlock()
				return f, errPeerNotice
			}
		}
		hold := e.holds() || told != nil && told.on != e.cur
		if len(b.q[e.me]) > 0 && !hold {
			f := b.q[e.me][0]
			b.q[e.me][0] = Frame{}
			b.q[e.me] = b.q[e.me][1:]
			b.out[e.me]++
			b.outN[e.me] += int64(len(f.Body))
			if f.Kind == FrameClose {
				r.free(b, b.reason, nil)
			}
			b.signal()
			r.mu.Unlock()
			return f, nil
		}
		if b.st == stClosed && !hold { // nothing queued: the peer's CLOSE was read, or this end closed
			r.mu.Unlock()
			return Frame{}, b.ended()
		}
		bw := b.wake
		r.mu.Unlock()
		select {
		case <-bw:
		case <-wake: // nil: never
			return Frame{}, errWake
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		}
	}
}

// written ends the hold of a frame take returned, n its body bytes: its
// write returned (or failed: the stream is gone, and so is the frame).
// The end made progress; the sender's next frame may be read.
func (e *RelayEnd) written(n int64) {
	r, b := e.r, e.b
	r.mu.Lock()
	defer r.mu.Unlock()
	if b.out[e.me] == 0 { // the session's end released it (free)
		return
	}
	r.queued -= n
	b.out[e.me]--
	b.outN[e.me] -= n
	b.movedN += n
	if b.progressed() {
		b.moved, b.movedN = r.now(), 0
	}
	b.prog[e.me] = r.now()
	r.track(b, e.me)
	r.signalRoom()
	r.fix(b)
	b.signal()
}

func endErr(reason string) error {
	switch reason {
	case "expired":
		return ErrExpired
	case "bind":
		return errBind
	default:
		return errClosed
	}
}

// errBind ends a box whose BIND did not hold (W2): its set malformed,
// its proof not for this relay, or its rid bound to another box.
var errBind = errors.New("the relay refused the share's nf1 address (its bind did not hold); share again")

// bindRID is the sender's BIND (W2, ShareAddr.tla Bind): its carriage set
// holds one nf1-bind token, rid ‖ registration proof for one of the
// relay's nf1 hosts (agentservices.CheckRegistration). It binds rid to b until
// b ends; one that does not hold ends b (reason "bind"). r.mu held.
func (r *Rendezvous) bindRID(b *box, body []byte) error {
	ts, err := carriage.Decode(body, carriage.NF1Bind)
	v := carriage.Find(ts, carriage.NF1Bind)
	if err != nil || len(v) <= agentservices.RIDSize {
		r.free(b, "bind", nil)
		return b.ended()
	}
	rid := [agentservices.RIDSize]byte(v[:agentservices.RIDSize])
	held := false
	for _, h := range r.NF1Hosts {
		held = held || agentservices.CheckRegistration(h, rid, v[agentservices.RIDSize:]) == nil
	}
	if _, taken := r.byRID[rid]; !held || taken {
		r.free(b, "bind", nil)
		return b.ended()
	}
	b.bound, b.rid = true, rid
	r.byRID[rid] = b
	if r.OnBind != nil {
		r.OnBind(rid)
	}
	b.signal()
	return nil
}

// countRelayed counts n bytes b's relayed nf1 legs carry (OnRelayed).
// r.mu held.
func (r *Rendezvous) countRelayed(b *box, n int64) {
	b.relayed += n
	switch {
	case r.OnRelayed == nil:
	case b.relaying:
		r.OnRelayed(b.kind, n, false, false)
	case b.relayed >= RelayedFrom:
		b.relaying = true
		r.OnRelayed(b.kind, b.relayed, true, false)
	}
}

// unbind drops b's bound rid, telling OnUnbind once (W5). r.mu held.
func (r *Rendezvous) unbind(b *box) {
	if !b.bound {
		return
	}
	b.bound = false
	delete(r.byRID, b.rid)
	if r.OnUnbind != nil {
		r.OnUnbind(b.rid)
	}
}

// BoundShare is a bound rid's box as the nf1 relay sees it (W5): its
// relayed legs are budgeted as the share's.
type BoundShare struct {
	r *Rendezvous
	b *box
}

// Bound is the box rid is bound to, while it is (W2).
func (r *Rendezvous) Bound(rid [agentservices.RIDSize]byte) (BoundShare, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byRID[rid]
	return BoundShare{r, b}, ok
}

// Take counts n bytes a relayed nf1 leg of the share is about to carry
// as the share's (W5): its cap (the free cap or its Plus pass's tier),
// its source's day unless a pass paid, the relay's month, and progress
// for its quiet bound. One that is signalling only carries no more than
// that (SignalBytes). A refusal ends the box, which unbinds its rid; the error is its END's.
// The leg carries the bytes only after the wait it returns (Limits.Rate).
func (s BoundShare) Take(n int) (time.Duration, error) {
	r, b := s.r, s.b
	month := r.takeMonth(n)
	defer month.giveBack()
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.sweep(now)
	r.booking(context.Background(), b, n)
	if !b.live() || !b.bound {
		return 0, b.ended()
	}
	if !r.signalling(b, now, n) {
		return 0, b.err
	}
	wait, err := r.charge(b, now, n, &month)
	if err != nil {
		return 0, err
	}
	r.countRelayed(b, int64(n))
	if b.movedN += int64(n); b.progressed() {
		b.moved, b.movedN = now, 0
		r.fix(b)
	}
	return wait, nil
}
