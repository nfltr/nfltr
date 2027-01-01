// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2" // nosemgrep: math-random-used -- a retry's jitter, not a secret
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Session is one session of a transfer, the receiver's end. Reset cuts
// it (a slow one closed, the receive stopped); every session a receive
// takes ends in its Close or Reset. Its Read and its Write run at the
// same time (the receive echoes its count while it reads), one of each
// at once, as a net.Conn's.
type Session interface {
	io.ReadWriter
	Close() error
	Reset() error
}

// Opener opens one more session of the transfer: its own connection, for
// a core of its own at both ends. A call still running when ReceiveFrom
// returns has its ctx cancelled, and ReceiveFrom waits for it to return.
type Opener func(ctx context.Context) (Session, error)

// Receiving is a receive's settings.
type Receiving struct {
	Dir string
	// K is the sessions at once (0: 1). A transfer of fewer than K runs
	// of stripeRun chunks takes one per run.
	K int
	// Spread: each session's connection is bounded by its own losses (TCP
	// on a lossy path), so the transfer moves at the sum of them. Its
	// pieces are short, so a small transfer fills K sessions too, and a
	// session that would hold the end up is closed for new ones sooner
	// (spreadRun, overdue).
	Spread bool
	// Open opens the sessions after the first, and the first when
	// ReceiveFrom is given none; nil: the first only.
	Open Opener
	// Opened gets each session Open opened as the receive's first, before
	// the offer is read from it: its K and Spread from there on, for what
	// they depend on the path that was found. nil: as set.
	Opened func(Session) (k int, spread bool)
	// Moves, when set, asks for sessions to be ended because new ones would
	// ride a better path (the caller made sure that they do): each session
	// the func says yes of, those with the most left of their sets asked
	// first, is closed and what it did not write goes to a new session
	// (Open). It counts as no failure, and no transfer commits on it. nil:
	// none.
	Moves <-chan func(Session) bool
	// Beside, when set, lets a receive that crawls try one more session, on a
	// connection of its own, beside those it has, and leave the ones that it
	// is clearly faster than (beside.go). Asked at each look: whether a new
	// connection may find a better route now; the time it may not is not
	// counted as slow. nil: none.
	Beside func() bool
	// Waiting, when set, gets a func for each session of the transfer that
	// came while no Open waited for it: whether it waits still. A sender that
	// dials (nfltr cp) opens one for a session it lost, which this end may
	// hold for long yet (a relayed one up to 30 s). So while one waits, the
	// session that read nothing for lostAfter, the longest, is closed and
	// what it did not write goes to the one that waits. It counts as no
	// failure, as Moves. nil: none.
	Waiting <-chan func() bool
	// Outage is how long the receive goes on opening while no session is
	// open and Open fails (a relay that restarts, a network that went
	// away); then it ends in an *OutageError, its stage kept. With it a
	// failed Open counts against K only when it is an ErrRefused or an
	// ErrProtocol (an answer, no outage), and K 1 allows 2 failures. 0, for
	// an Open that waits or a caller that receives again itself: each
	// failed Open counts.
	Outage time.Duration
	// Paused, when set, says whether the transfer is paused now (its
	// caller ended the sessions, and its Open waits), and how long its
	// pauses took together: a session that ends during one is no failure,
	// and no pause is part of an Outage. Calls may overlap.
	Paused   func() (now bool, all time.Duration)
	Progress Progress
	// Start gets the offer's file bytes and those the stage already
	// holds verified (a resume), before the first chunk is written; nil:
	// none.
	Start func(total, held int64)
	// File gets, after each chunk written, its entry's index in the
	// manifest (Manifest), the entry's bytes verified (held at the start
	// and written since) and its size; nil: none. Calls do not overlap.
	File func(index int, done, size int64)
	// Verified gets each range [from, to) of an entry's bytes once it is
	// verified and written, and the staged file that holds it: those bytes
	// can be read there, no others. Ranges come in any order; a resume
	// starts with what the stage held. from and to 0: the sender sends the
	// file from its start again, and every range told of it is void. What
	// is told is no commit: until ReceiveFrom returns an OK the transfer
	// may still fail. A file of no bytes is never told; nil: none. Calls do
	// not overlap, nor with File's.
	Verified func(index int, file string, from, to int64)
	// Manifest gets the offer once it is accepted, before Start, each
	// entry's Path where it lands (Answer.Renamed); of a commit that stopped
	// part way, once it is finished. nil: none.
	Manifest func(Manifest)
	// Busy gets true when the receive starts work on what it holds, which
	// moves nothing on any session however long it takes (the check of
	// what the stage holds, before the want; the verify and commit, after
	// the last chunk), and false when that work ended; nil: none. Calls
	// come in turn, from ReceiveFrom's goroutine.
	Busy func(on bool)
	// End runs on the final answer's session after an OK answer (the
	// sender's clean end: cmd's senderEnd); its error is returned with
	// the answer, wrapped in ErrUnconfirmed. nil: none.
	End func(Session) error
	// Committed runs once the offer's files are in place, before the answer
	// goes: names are its top-level names. What the caller keeps about a
	// transfer it keeps here, not when ReceiveFrom returns: that waits for
	// the sender to confirm the end, 15 s and more when its process has gone
	// (spec CopyEnd.tla List). It may set a.Link and a.Receipt, and nothing
	// else of a. nil: none.
	Committed func(a *Answer, names []string)
	// Landing runs once every file is whole and on stable storage, right
	// before the first of them is put in place, and again when a commit that
	// stopped part way is finished: its error refuses the offer, the sender
	// told, and nothing (more) is put in place; the stage stays (spec
	// InboxGrant.tla Land). done, when it returned no error, runs once the
	// files are in place and Committed returned, or the commit failed;
	// before the answer goes. nil: none.
	Landing func() (done func(), err error)
	// Private: the files land readable by this user alone and are never
	// executable, whatever the sender says; their directories likewise.
	Private bool
	// MaxEntries, MaxBytes and MaxManifest bound what one offer may ask
	// this receiver to hold: its entries, its files' bytes, its manifest's
	// bytes (held in memory). An offer over one is refused, the sender
	// told, before a stage is opened. 0: the default (1,048,576 entries,
	// 1 TiB, 256 MiB).
	MaxEntries  int
	MaxBytes    int64
	MaxManifest int64
	// Check, when set, may refuse the offer: its error is the refusal, the
	// sender told, before a stage is opened or a byte is written.
	Check func(Manifest) error
	// Sum, when set, is the offer's manifest SHA-256 (Source.Sum) as the
	// transport authenticated it: a first session whose manifest differs
	// is refused (ErrProtocol), before a stage is opened.
	Sum string
	// Claim is sent with each session's want when the offer is for one
	// receiver (Manifest.Once): this end's own secret, the same at each try of
	// the same offer, or its first try locks the next ones out (spec
	// InboxLink.tla new-key). It is asked for once, for such an offer alone,
	// before a stage is opened; its error ends the receive. nil: none.
	Claim func() (string, error)
	// Stages gets where the receive's time went, once, when it ends
	// (after a stage was opened); nil: none.
	Stages func(Stages)
	// Writing, when set, runs before each write into the stage, a chunk's
	// (name its file, n its bytes) and the intent record's (n 0): its error
	// stands for the write's (a test's full or failing disk).
	Writing func(name string, n int) error
	// Objects, when set, is where the offer's files go in place of Dir: each
	// an object, Into and a slash before its name. Dir then holds what is on
	// its way there, and what was put there, for StageLife after its last
	// use: the same files offered again meanwhile are answered from it while
	// their objects are there. Into names a new transfer's folder, which no
	// other has; one that goes on keeps its own. Private changes nothing, and
	// File, Verified and the Streamer are not told or asked.
	Objects Objects
	Into    string
	// Note is kept with a transfer whose objects are being made, for
	// TendObjects.
	Note string
	// Stored gets what is in Objects, and its folder, right before Committed;
	// more than once for one folder when the process ended in between.
	Stored func(into string, files []Stored)
	// part, when set, replaces partBase (a test's small parts).
	part int64
	// run and tail, when set, replace stripeRun and tailRuns for this
	// receive (a test's short runs).
	run, tail int64
	// slowWrite and slowSync: receiver.slowWrite, .slowSync (a test's slow disk).
	slowWrite func(n int)
	slowSync  func()
	// streamed, when set, replaces the Port's Streamed (a test's).
	streamed func(name string) (int64, bool)
}

// or is v, or d when v is 0.
func or[T int | int64](v, d T) T {
	if v == 0 {
		return d
	}
	return v
}

// bound refuses m when it is over o's bytes (its entries: parseOffer), or
// o.Check does.
func (o Receiving) bound(m Manifest) error {
	limit, total := or(o.MaxBytes, maxBytes), int64(0)
	for _, e := range m.Entries {
		if e.Size > limit-total {
			return fmt.Errorf("the offer's files are more than this receiver takes (%d bytes)", limit)
		}
		total += max(e.Size, 0)
	}
	if o.Check != nil {
		return o.Check(m)
	}
	return nil
}

// Refusal, as the cause of a receive's ctx, ends it with an answer in place
// of a cut: every open session is told Message, the sender reads it as a
// refusal, and the stage stays for the next receive to resume from. A
// receive that commits already goes on to its own answer (spec CopyEnd.tla
// Off). ReceiveFrom returns that answer and an ErrRefused that wraps it.
// Receiving.Check's and Landing's error may be one too: Word is then the
// answer's Refused.
type Refusal struct{ Message, Word string }

func (e *Refusal) Error() string { return e.Message }

// errGiven ends a session at the end of its own part, once a session beside
// it took the rest of its set (split).
var errGiven = errors.New("the rest of the session's set is another's")

// ErrMoved is a session that ended because its path went away (the
// transport moved on): what it did not write goes back to the pool for a
// new session, and up to 4 such ends per session at once count as no
// failure.
var ErrMoved = errors.New("the session's path went away")

// ErrUnconfirmed: a committed receive whose final session ended before
// Receiving.End saw the sender's clean end.
var ErrUnconfirmed = errors.New("committed; the sender did not confirm the end")

// OutageError is a receive that ended because no session could be opened
// for Receiving.Outage. What it wrote is kept in the stage.
type OutageError struct {
	For time.Duration // how long none was open
	Err error         // the last open's
}

func (e *OutageError) Error() string {
	return fmt.Sprintf("no session could be opened for %v (%v); once the relay answers, start the same transfer again to resume from what is kept", e.For.Round(time.Second), e.Err)
}
func (e *OutageError) Unwrap() error { return e.Err }

// The wait before a receive opens again after a failure: reopenBase, twice
// as long after each further one with no chunk written, reopenMax at most
// (a receive is back within about that of a relay's return), less up to
// half of it in jitter.
const (
	reopenBase = 250 * time.Millisecond
	reopenMax  = 2 * time.Second
)

// reopenWait is the wait after the nth failure in a row (1: the first).
func reopenWait(n int) time.Duration {
	d := reopenBase
	for ; n > 1 && d < reopenMax; n-- {
		d *= 2
	}
	d = min(d, reopenMax)
	return d - rand.N(d/2+1) // #nosec G404 -- a retry's jitter, not a secret
}

// stripeRun is a set's run, in chunks (64 MiB): session k takes runs k,
// k+K, ..., so each reads and writes long runs.
const stripeRun int64 = 256

// spreadRuns is about how many pieces Receiving.Spread cuts the pool into:
// single chunks up to 1 GiB, longer runs past it, so that a want (a set's
// complement, run by run) stays a few hundred runs however large the
// offer.
const spreadRuns int64 = 4096

// spreadRun is a spread receive's run for a pool of n chunks.
func spreadRun(n int64) int64 { return min(max(n/spreadRuns, 1), stripeRun) }

// piece is a run of entry i's chunks, [r[0], r[1]), at most stripeRun.
type piece struct {
	i int
	r [2]int64
}

// sess is one session of a receive: its set (pieces in order), the
// chunks of it written so far (a prefix: chunks are written in order).
type sess struct {
	s       Session
	c       *conn
	slot    int // 1..K, the trace's session
	set     []piece
	have    map[int][][2]int64 // the want: per file, the runs not in the set
	done    atomic.Int64
	taken   int64         // the set's chunks its reader took (r.mu)
	given   bool          // a session beside it took the rest of what its sender sends (r.mu)
	closing bool          // cut by the receiver (the slow tail, Moves), not a failure
	moved   bool          // closing for Moves: none of the slow tail's closes
	born    int           // the failures counted when it was opened (stripe's counted)
	began   time.Time     // it got its set
	reading chan struct{} // closed: readSet's frame reader ended
	heard   heard         // since when its read waits
	tr      sessTrace
}

// ReceiveFrom takes one transfer into o.Dir over first (nil: one that
// o.Open opens, tried again as the later ones are: firstSession) and up to
// o.K-1 more sessions at once (spec/Stripe.tla): the chunks not yet on disk
// (verified there: a resume) are the pool; each session's want names a
// set taken out of it, which the sender sends in order and the receiver
// writes in place as it verifies; a session that ends before its set is
// in puts what it did not write back into the pool, for another. A
// session that fails (a cut one, or one whose opening exchange broke) is
// opened again, after a wait (reopenWait), until max(o.K, 1) failed in a
// row with no chunk written between them, those cut together one failure;
// opens that fail end it once no session was open for o.Outage (spec
// Reopen.tla): then the receive ends. The
// offer is committed once, after the last session ended, the pool empty
// and every file verified from disk, on that session's answer; the others
// get Answer.Part. An error before the final answer leaves the stage for
// the next receive to resume from; a committed transfer returns no error
// (but ErrUnconfirmed), whether or not its answer reached the sender.
func ReceiveFrom(ctx context.Context, first Session, o Receiving) (Answer, error) {
	p := newReopens(o)
	var c *conn
	var frames [][]byte
	var sum string
	var err error
	if first != nil {
		c = newConn(first)
		stop := context.AfterFunc(ctx, func() { _ = first.Reset() }) // stripe watches ctx from here on
		frames, sum, err = manifest(c, or(o.MaxManifest, maxManifest))
		stop()
	} else {
		openCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if first, c, frames, sum, err = firstSession(openCtx, cancel, p, &o); err == nil {
			stop := context.AfterFunc(ctx, func() { _ = first.Reset() })
			defer stop()
		}
	}
	var m Manifest
	var over error // the offer is over a limit: refused, the sender told
	if err == nil {
		n := or(o.MaxEntries, maxEntries)
		if m, err = parseOffer(frames, n); errors.Is(err, errEntries) {
			over, err = fmt.Errorf("the offer has more entries than this receiver takes (%d)", n), nil
		}
	}
	if err == nil && o.Sum != "" && sum != o.Sum {
		err = fmt.Errorf("%w: the first session's manifest is not the offer's", ErrProtocol)
	}
	if err != nil {
		if first != nil {
			_ = first.Close()
		}
		var rf refused
		if errors.As(err, &rf) {
			return rf.a, err
		}
		return Answer{}, err
	}
	if err = over; err == nil {
		err = o.bound(m)
	}
	var claim string
	if err == nil && m.Once && o.Claim != nil {
		if claim, err = o.Claim(); err != nil {
			_ = first.Close()
			return Answer{}, err
		}
	}
	var r *receiver
	if err == nil {
		if o.Objects != nil {
			r, err = newObjects(ctx, o, m, frames, sum)
		} else {
			r, err = newReceiver(o.Dir, m, frames, sum)
		}
	}
	if err != nil {
		err = fullDisk(err, o.Dir, countBytes(m)) // no room for the stage itself
		a := refusal(err, o.Dir)
		_ = c.writeJSON(frameAnswer, a)
		_ = c.flush()
		_ = first.Close()
		return a, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	defer func() { r.keep.shut() }()
	r.claim = claim
	if o.Stages != nil {
		defer func() { o.Stages(r.st.get()) }()
	}
	r.landing, r.private = o.Landing, o.Private
	r.progress, r.slowWrite, r.slowSync, r.writing = o.Progress, o.slowWrite, o.slowSync, o.Writing
	if r.busy = o.Busy; r.busy == nil {
		r.busy = func(bool) {}
	}
	if r.finishing { // a commit stopped part way: finish it, nothing is sent
		a := Answer{Files: countFiles(m), Bytes: countBytes(m), OK: true}
		r.work(true)
		err := r.keep.commit()
		r.work(false)
		if errors.Is(err, errAgain) {
			r.letGo()
			_ = first.Close()
			return Answer{}, err
		}
		if err != nil {
			a = refusal(err, o.Dir)
		} else {
			a.Renamed = renamed(r.sent, r.m)
			if o.Manifest != nil {
				o.Manifest(r.m)
			}
			if o.Committed != nil {
				o.Committed(&a, r.tops)
			}
			r.keep.noted()
		}
		r.letGo()
		return r.answer(&sess{s: first, c: c}, a, o.End)
	}
	if r.streamed = o.streamed; r.streamed == nil {
		r.streamed = streamed()
	}
	r.work(true) // the stage's check: a resume's verified bytes are read back before anything is asked for
	parts, err := r.keep.parts()
	r.work(false)
	if err != nil {
		_ = first.Close()
		return Answer{}, err
	}
	r.run, r.tail = or(o.run, stripeRun), or(o.tail, tailRuns)
	if o.Spread {
		r.tail = or(o.tail, 1)
	}
	if o.Spread && o.run == 0 {
		var n int64
		for _, p := range r.pool(parts) {
			n += p.r[1] - p.r[0]
		}
		r.run = spreadRun(n)
	}
	pool := r.pool(parts)
	total := countBytes(m)
	r.held, r.total = total, total
	r.done = map[int]int64{}
	for i, e := range m.Entries {
		r.done[i] = e.Size
	}
	for _, p := range pool {
		n := min(p.r[1]*maxData, m.Entries[p.i].Size) - p.r[0]*maxData
		r.held -= n
		r.done[p.i] -= n
	}
	if need, free, full := r.keep.room(total - r.held); full {
		err := &NoSpaceError{Dir: o.Dir, Need: need, Free: free}
		a := refusal(err, o.Dir)
		_ = c.writeJSON(frameAnswer, a)
		_ = c.flush()
		_ = first.Close()
		return a, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	r.file, r.verified = o.File, o.Verified
	if o.Manifest != nil {
		o.Manifest(r.m)
	}
	if o.Start != nil {
		o.Start(total, r.held)
	}
	r.heldRanges(parts)
	return r.stripe(ctx, &sess{s: first, c: c, born: p.counted}, pool, p, o)
}

// work tells Receiving.Busy that the receive's work on what it holds
// began (on) or ended, once each.
func (r *receiver) work(on bool) {
	if r.working != on {
		r.working = on
		r.busy(on)
	}
}

// answer sends a on s, runs end on it after an OK one, and ends s.
func (r *receiver) answer(s *sess, a Answer, end func(Session) error) (Answer, error) {
	a, err := answer(s.c, a)
	if err == nil && a.OK && end != nil {
		if eerr := end(s.s); eerr != nil {
			err = fmt.Errorf("%w: %w", ErrUnconfirmed, eerr)
		}
	}
	_ = s.s.Close()
	return a, err
}

// refuse answers a on s, whose sender is still sending, and ends s once the
// sender ended it (it stops at the answer) or refusedWait passed: what it
// sends until then is taken and dropped, so that no write of its holds it
// from the answer.
func (r *receiver) refuse(ctx context.Context, s *sess, a Answer) {
	cut := context.AfterFunc(ctx, func() { _ = s.s.Reset() })
	defer cut()
	late := time.AfterFunc(refusedWait, func() { _ = s.s.Reset() })
	defer late.Stop()
	if s.c.refuse(a) == nil { // in its turn: the echo's writer may still write
		<-s.reading // one reader at a time: the set's takes the frame it waits for
		_, _ = io.Copy(io.Discard, s.s)
	}
	_ = s.s.Close()
}

// refusedWait bounds refuse: an older sender does not stop at the answer.
const refusedWait = 10 * time.Second

// stripe runs the sessions until the pool is empty and every session
// ended, then verifies, commits and answers on the last.
func (r *receiver) stripe(ctx context.Context, first *sess, pool []piece, p *reopens, o Receiving) (Answer, error) {
	k := max(1, min(o.K, len(pool)))
	if o.Open == nil {
		k = 1
	}
	r.trPool(pool, k, o.Beside != nil)
	defer r.trCutPending()
	type ended struct {
		s   *sess
		err error
	}
	type opened struct {
		s      *sess
		err    error
		missed bool // Open failed, and not on an answer: an outage
		beside bool // opened beside the others (Beside)
		born   int
		took   time.Duration // the open and its opening exchange
	}
	var (
		ends    = make(chan ended)
		opens   = make(chan opened)
		active  = map[*sess]bool{}
		slots   = make([]bool, k+1+besideMost) // from 1; the last for sessions beside them (Beside)
		opening int
		mark    int64 // r.written at the last failure
		closes  int
		moves   int
		took    time.Duration // the slowest open so far (Spread)
		pace    time.Duration // the last session that ended with its set in: its time a chunk (Spread)
		full    *NoSpaceError
		store   *StorageError
		bg      sync.WaitGroup // Part answers and closes
		openers sync.WaitGroup // the o.Open calls
		late    []func() bool  // the sessions that wait for an Open (Waiting)
		beside  besides        // Beside
	)
	defer bg.Wait()
	// An Open still waiting when the receive returns (its last session
	// committed: spec Finish needs no open one) is cancelled, and a
	// session it got is reset: nothing reads opens any more. The receive
	// returns once every Open returned: no call of the caller's Opener
	// outlives it.
	openCtx, cancelOpens := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { cancelOpens(); close(done); openers.Wait() }()
	send := func(op opened) {
		select {
		case opens <- op:
		case <-done:
			if op.s != nil {
				_ = op.s.s.Reset()
			}
		}
	}
	run := func(s *sess, set []piece) { // s has its slot; its set is its own
		s.set = set
		s.have = r.haves(s.set)
		active[s] = true
		s.began = time.Now()
		s.heard.r, s.c.r, s.heard.all = s.c.r, &s.heard, &r.came
		go func() {
			err := s.c.exclusive(func() error {
				if err := writeWant(s.c, want{Version: Version, Parts: wantParts(s.have), Held: r.held, Claim: r.claim}); err != nil {
					return err
				}
				return s.c.flush()
			})
			if err == nil {
				err = r.read(s)
			}
			ends <- ended{s, err}
		}()
	}
	slot := func(s *sess) {
		s.slot = slices.Index(slots[1:], false) + 1
		slots[s.slot] = true
	}
	start := func(s *sess) {
		slot(s)
		var set []piece
		set, pool = take(pool, max(k+beside.more()-len(active), 1))
		r.trSet(s, set)
		run(s, set)
	}
	leave := func(ss []*sess) { // closed for new ones to take their rest: no failure, and no commit on them
		for _, s := range ss {
			s.closing, s.moved = true, true
			bg.Go(func() { _ = s.s.Reset() }) // it may wait for a slow line; the new session does not
		}
	}
	part := func(s *sess) { // a session of the transfer that is not the last: its own end
		bg.Go(func() {
			_, _ = answer(s.c, Answer{Part: true})
			_ = s.s.Close()
		})
	}
	open := func(beside bool) {
		opening++
		openers.Add(1)
		born, t0 := p.counted, time.Now()
		_, p0 := p.paused()
		go func() {
			s, err := o.Open(openCtx)
			openers.Done()
			if err != nil {
				send(opened{err: err, missed: !answers(err), beside: beside, born: born})
				return
			}
			c := newConn(s)
			_, sum, err := manifest(c, or(o.MaxManifest, maxManifest))
			if err == nil && sum != r.sum {
				err = fmt.Errorf("%w: a session of another offer", ErrProtocol)
			}
			if err != nil {
				_ = s.Reset()
				send(opened{err: err, beside: beside, born: born})
				return
			}
			_, p1 := p.paused()
			send(opened{s: &sess{s: s, c: c, born: born}, beside: beside, took: time.Since(t0) - (p1 - p0)})
		}()
	}
	// abort cuts every session and waits for them, its opens cancelled:
	// nothing writes into the stage once the receive returns.
	abort := func(err error) (Answer, error) {
		cancelOpens()
		r.keep.halt()
		for s := range active {
			_ = s.s.Reset()
		}
		for len(active) > 0 || opening > 0 {
			select {
			case e := <-ends:
				delete(active, e.s)
				_ = e.s.s.Reset()
			case op := <-opens:
				opening--
				if op.s != nil {
					_ = op.s.s.Reset()
				}
			}
		}
		return Answer{}, err
	}
	// refuseAll is abort with a word for the sender: a on every session.
	// Each then ends at its sender's end (which stops at the answer), or
	// once refusedWait passed.
	refuseAll := func(a Answer, err error) (Answer, error) {
		cancelOpens()
		r.keep.halt()
		told := map[*sess]chan struct{}{}
		var lates []*time.Timer
		tell := func(s *sess) {
			done := make(chan struct{})
			told[s] = done
			lates = append(lates, time.AfterFunc(refusedWait, func() { _ = s.s.Reset() }))
			go func() { defer close(done); _ = s.c.refuse(a) }()
		}
		defer func() {
			for _, t := range lates {
				t.Stop()
			}
		}()
		for s := range active {
			tell(s)
		}
		for len(active) > 0 || opening > 0 {
			select {
			case e := <-ends:
				delete(active, e.s)
				<-told[e.s]
				_ = e.s.s.Close()
			case op := <-opens:
				opening--
				if op.s != nil {
					tell(op.s)
					<-told[op.s]
					_ = op.s.s.Close()
				}
			}
		}
		return a, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	// moved starts the budget again when a chunk was written since the
	// last failure, by any session: the transfer moves on (a path that
	// died, not a peer failing every session), bounded by the chunks left.
	moved := func() {
		r.mu.Lock()
		w := r.written
		r.mu.Unlock()
		if w != mark {
			p.failures, mark = 0, w
			p.tries, p.next = 0, time.Time{}
		}
	}
	// cut is a session that opened and failed.
	cut := func(born int) {
		moved()
		p.cut(born)
	}
	start(first)
	for {
		moved()
		// more sessions for the pool, or one to commit on when the last
		// ended without its answer (a closed one that had its set in)
		wait := time.Until(p.next)
		now := time.Now()
		if paused, _ := p.paused(); paused || len(active) == 0 || o.Beside != nil && !o.Beside() {
			beside.again(now, r.came.Load())
		}
		if beside.fresh != nil && !now.Before(beside.judge) {
			leave(beside.slower(now, r.came.Load(), active))
		}
		if o.Beside != nil && o.Open != nil && opening == 0 && !p.down && len(active) > 0 && len(active) <= k+beside.more() && beside.try(now, r.came.Load()) {
			beside.opening = true
			open(true)
		}
		for wait <= 0 && (len(pool) > 0 || len(active) == 0) && len(active)+opening < k+beside.more() && p.failures+opening < p.budget && o.Open != nil && (!p.down || opening == 0) &&
			(!o.Spread || opening < max(len(pool), 1)) { // Spread: no more opens than pieces for them
			open(false)
		}
		if len(active) == 0 && opening == 0 && (p.failures >= p.budget || o.Open == nil) {
			return abort(p.lastErr)
		}
		if len(active) == 0 && o.Outage > 0 {
			left := p.left()
			if left <= 0 { // spec GiveUp, Overdue
				return abort(p.over())
			}
			if wait <= 0 || left < wait {
				wait = left
			}
		}
		if o.Spread && len(pool) == 0 && len(active) > 0 && len(active) < k && closes < 4*k {
			// idle slots and nothing to give them: the session that holds
			// the end up, now or once it is overdue
			if s := overdue(active, k-len(active), r.tail, took, pace); s != nil {
				closes++
				s.closing = true
				_ = s.s.Reset()
			}
			if look := max(took, spreadLook); wait <= 0 || look < wait {
				wait = look
			}
		}
		if late = slices.DeleteFunc(late, func(waits func() bool) bool { return !waits() }); len(late) > 0 && opening == 0 {
			if s, quiet := quietest(active); s != nil {
				if left := lostAfter - quiet; left > 0 {
					if wait <= 0 || left < wait {
						wait = left
					}
				} else {
					s.closing, s.moved = true, true
					bg.Go(func() { _ = s.s.Reset() })
				}
			}
		}
		if o.Beside != nil && len(active) > 0 && beside.lost < besideMost && (wait <= 0 || besideLook < wait) {
			wait = besideLook
		}
		var wake <-chan time.Time // the next open is due, or Outage is over
		if wait > 0 {
			wake = time.After(wait)
		}
		select {
		case <-ctx.Done():
			if why, ok := errors.AsType[*Refusal](context.Cause(ctx)); ok {
				return refuseAll(Answer{Message: why.Message, Refused: why.Word}, why)
			}
			return abort(ctx.Err())
		case <-wake:
		case waits := <-o.Waiting:
			late = append(late, waits)
		case on := <-o.Moves:
			leave(movers(active, on))
		case op := <-opens:
			opening--
			switch {
			case op.beside && op.err != nil: // the others go on: no failure of theirs
				beside.failed(time.Now(), r.came.Load())
			case op.beside && len(pool) == 0 && len(active) > 0:
				slot(op.s)
				if set := r.split(active, op.s); set != nil {
					run(op.s, set)
					beside.began(time.Now(), op.s, active)
				} else {
					slots[op.s.slot] = false
					beside.failed(time.Now(), r.came.Load())
					part(op.s)
				}
			case op.err != nil:
				if op.missed {
					moved()
					p.missed(op.err)
				} else { // it opened
					if p.down = false; len(active) == 0 {
						p.alone()
					}
					cut(op.born)
				}
				p.keep(op.err)
			case len(pool) == 0 && len(active) > 0:
				p.down = false
				part(op.s) // nothing left for it
			default:
				p.down = false
				took = max(took, op.took)
				start(op.s) // with the pool empty and no other session: it commits
				if op.beside {
					beside.began(time.Now(), op.s, active)
				}
			}
		case e := <-ends:
			s := e.s
			delete(active, s)
			p.alone()
			slots[s.slot] = false
			pool = putBack(pool, rest(s.set, s.done.Load()))
			r.trDone(s, e.err)
			if s == beside.fresh { // its half is in, or it was cut
				if e.err == nil {
					leave(beside.slower(time.Now(), r.came.Load(), active))
				} else {
					beside.failed(time.Now(), r.came.Load())
				}
			}
			switch {
			case e.err == nil && !s.closing && len(pool) == 0 && len(active) == 0:
				return r.final(s, o)
			case e.err == nil && !s.closing:
				pace = time.Since(s.began) / time.Duration(max(s.done.Load(), 1))
				part(s)
			case errors.Is(e.err, ErrProtocol) || errors.Is(e.err, ErrRefused):
				_ = s.s.Reset()
				return abort(e.err)
			case errors.As(r.full(e.err), &full): // another session's writes would find it as full: the sender is told on this one
				a := refusal(full, o.Dir)
				r.refuse(ctx, s, a)
				_, err := abort(fmt.Errorf("%w: %w", ErrRefused, full))
				return a, err
			case errors.As(e.err, &store): // as a full disk
				a := refusal(store, o.Dir)
				r.refuse(ctx, s, a)
				_, err := abort(fmt.Errorf("%w: %w", ErrRefused, store))
				return a, err
			case errors.Is(e.err, errAgain):
				_ = s.s.Reset()
				return abort(e.err)
			case errors.Is(e.err, errGiven): // its own part is in, and its sender sends on what another session has
				bg.Go(func() { _ = s.s.Reset() })
			case s.closing: // its set in or not: a session reset carries no answer (TestStripedReceiveNeverCommitsOnASessionItClosed)
				if !o.Spread && !s.moved { // overdue's is counted as it is closed
					closes++
				}
				if !s.moved { // its reset is under way
					_ = s.s.Reset()
				}
			case errors.Is(e.err, ErrMoved) && moves < 4*k:
				moves++
				_ = s.s.Reset()
			default:
				cut(s.born)
				p.lastErr = e.err
				var bad unverified
				if errors.As(e.err, &bad) && len(active) == 0 && opening == 0 && (p.failures >= p.budget || o.Open == nil) { // the last try: the sender is told which file
					a := Answer{Message: fmt.Sprintf("%q did not arrive as it was offered, share it again", bad.path)}
					r.refuse(ctx, s, a)
					_, err := abort(e.err)
					return a, err
				}
				_ = s.s.Reset()
			}
			if !o.Spread && len(pool) == 0 && closes < 4*k {
				tail(active, r.tail*r.run)
			}
		}
	}
}

// lostAfter is how long a session has read nothing when it is closed for
// one that waits (Receiving.Waiting): well over a loss repaired in time, and
// short for a person who waits.
const lostAfter = 3 * time.Second

// heard is a session's bytes, and since when its Read waits for the next (0:
// it does not: the receive is busy with what it has).
type heard struct {
	r     io.Reader
	since atomic.Int64  // UnixNano
	n     atomic.Int64  // bytes read
	all   *atomic.Int64 // and the receive's, every session's
}

func (h *heard) Read(p []byte) (int, error) {
	h.since.Store(time.Now().UnixNano())
	n, err := h.r.Read(p)
	h.since.Store(0)
	h.n.Add(int64(n))
	h.all.Add(int64(n))
	return n, err
}

// quietest is the session of active whose read has waited the longest, and
// how long; nil: one is closing already, or there is none.
func quietest(active map[*sess]bool) (quiet *sess, d time.Duration) {
	for s := range active {
		if s.closing {
			return nil, 0
		}
		var w time.Duration
		if at := s.heard.since.Load(); at != 0 {
			w = time.Since(time.Unix(0, at))
		}
		if quiet == nil || w > d {
			quiet, d = s, w
		}
	}
	return quiet, d
}

// tailRuns: a session is closed for the slow tail when at least this many
// runs of its set are left.
const tailRuns int64 = 4

// tail closes the session with the most left of its set, when that is at
// least least chunks (tailRuns runs) and no session is closing already: its
// rest goes to the sessions that finished (spec Stripe.tla Close, the slow tail).
func tail(active map[*sess]bool, least int64) {
	var slow *sess
	for s := range active {
		if s.closing {
			return
		}
		if left := setLen(s.set) - s.done.Load(); left >= least && (slow == nil || left > setLen(slow.set)-slow.done.Load()) {
			slow = s
		}
	}
	if slow != nil {
		slow.closing = true
		_ = slow.s.Reset()
	}
}

// movers are the sessions of active that on says yes of, for the caller to
// close and new ones to take their rest
// (Receiving.Moves; spec Stripe.tla Close); one closing already is not asked
// of.
func movers(active map[*sess]bool, on func(Session) bool) (out []*sess) {
	left := func(s *sess) int64 { return setLen(s.set) - s.done.Load() }
	all := make([]*sess, 0, len(active))
	for s := range active {
		if !s.closing {
			all = append(all, s)
		}
	}
	slices.SortFunc(all, func(a, b *sess) int { return cmp.Compare(left(b), left(a)) })
	for _, s := range all {
		if on(s.s) {
			out = append(out, s)
		}
	}
	return out
}

// spreadLook is how often at most a spread receive with idle slots looks
// for an overdue session.
const spreadLook = 250 * time.Millisecond

// overdue is the session to close for the slow tail of a spread receive
// (spec Stripe.tla Close): the one that would end last at its own pace, when
// new sessions on the idle slots would have its rest in under half that
// time: their open (took, the slowest so far) and their share of the rest at
// the pace of the last session that got its set in. Half, for what a closed
// one had in flight is sent again. nil: none, or one is closing already.
// Without the time compared, every end closed another session, new ones too,
// and a transfer without loss took twice as long.
func overdue(active map[*sess]bool, idle int, least int64, took, pace time.Duration) *sess {
	var slow *sess
	var last time.Duration
	for s := range active {
		if s.closing {
			return nil
		}
		done := s.done.Load()
		left := setLen(s.set) - done
		if left < least {
			continue
		}
		// Its first took says nothing of its pace: a connection's start is
		// round trips, as its open was.
		ends := max(time.Since(s.began)-took, 0) * time.Duration(left) / time.Duration(max(done, 1))
		again := took + pace*time.Duration((left+int64(idle)-1)/int64(idle))
		if ends > 2*again && ends > last {
			slow, last = s, ends
		}
	}
	return slow
}

// final verifies from disk every file this receive did not verify and
// write whole (spec Finish, Trusted), commits and answers on s, the
// transfer's last session.
func (r *receiver) final(s *sess, o Receiving) (Answer, error) {
	var a Answer
	t0, sync0 := time.Now(), r.st.sync.Load()
	finished := func() { r.st.finish.Add(int64(time.Since(t0)) - (r.st.sync.Load() - sync0)) }
	r.work(true) // the verify and the commit: nothing moves until the answer
	defer r.work(false)
	for i, e := range r.m.Entries {
		if e.Dir {
			continue
		}
		err := r.keep.check(i)
		r.trVerified(i, err == nil)
		if err != nil {
			_ = s.s.Close()
			return Answer{}, err
		}
		if afterVerify != nil {
			afterVerify(filepath.Join(r.root.Name(), r.stage, e.Path))
		}
		a.Files++
		a.Bytes += e.Size
	}
	err := r.keep.commit()
	finished()
	r.work(false)
	if errors.Is(err, errAgain) {
		r.letGo()
		_ = s.s.Close()
		return Answer{}, err
	}
	if err != nil { // verified: the stage stays for the next session
		r.letGo() // before the answer, which waits for the sender
		err = r.full(err)
		a, werr := r.answer(s, refusal(err, r.root.Name()), o.End)
		if errors.As(err, new(*NoSpaceError)) || errors.As(err, new(*StorageError)) {
			return a, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		return a, werr
	}
	r.trFinish()
	a.OK, a.Renamed = true, renamed(r.sent, r.m)
	if o.Committed != nil {
		o.Committed(&a, r.tops)
	}
	r.keep.noted()
	r.letGo()
	return r.answer(s, a, o.End)
}

// afterVerify, when set, runs after each file verified (a test writes one).
var afterVerify func(name string)

// pool is every chunk the parts do not hold, in stripeRun pieces, in
// manifest order.
func (r *receiver) pool(parts []Part) (out []piece) {
	have := map[int][][2]int64{}
	for _, p := range parts {
		have[p.Index] = p.Have
	}
	for i, e := range r.m.Entries {
		if !e.Dir {
			out = appendPieces(out, i, need(have[i], chunks(e.Size)), r.run)
		}
	}
	return out
}

// appendPieces appends entry i's runs to ps, cut into pieces of at most
// run chunks.
func appendPieces(ps []piece, i int, runs [][2]int64, run int64) []piece {
	for _, rn := range runs {
		for a := rn[0]; a < rn[1]; a += run {
			ps = append(ps, piece{i, [2]int64{a, min(a+run, rn[1])}})
		}
	}
	return ps
}

// take is every free-th piece of pool from its first (a session's share
// of free sessions'), and what is left.
func take(pool []piece, free int) (set, left []piece) {
	for j, p := range pool {
		if j%max(free, 1) == 0 {
			set = append(set, p)
		} else {
			left = append(left, p)
		}
	}
	return set, left
}

// rest is set but its first done chunks.
func rest(set []piece, done int64) (out []piece) {
	for _, p := range set {
		n := p.r[1] - p.r[0]
		if done >= n {
			done -= n
			continue
		}
		out = append(out, piece{p.i, [2]int64{p.r[0] + done, p.r[1]}})
		done = 0
	}
	return out
}

// putBack merges ps into pool, in order.
func putBack(pool, ps []piece) []piece {
	pool = append(pool, ps...)
	slices.SortFunc(pool, func(a, b piece) int {
		if a.i != b.i {
			return a.i - b.i
		}
		return int(a.r[0] - b.r[0])
	})
	return pool
}

func setLen(set []piece) (n int64) {
	for _, p := range set {
		n += p.r[1] - p.r[0]
	}
	return n
}

// haves is a set's want: per file, the runs of its chunks not in the set
// (every file named: a file with none of the set is kept whole).
func (r *receiver) haves(set []piece) map[int][][2]int64 {
	in := map[int][][2]int64{}
	for _, p := range set {
		in[p.i] = append(in[p.i], p.r)
	}
	out := map[int][][2]int64{}
	for i, e := range r.m.Entries {
		if e.Dir {
			continue
		}
		if h := need(merge(in[i]), chunks(e.Size)); len(h) > 0 {
			out[i] = h
		}
	}
	return out
}

// merge joins adjacent runs (in order).
func merge(runs [][2]int64) (out [][2]int64) {
	for _, rn := range runs {
		if n := len(out); n > 0 && out[n-1][1] == rn[0] {
			out[n-1][1] = rn[1]
		} else {
			out = append(out, rn)
		}
	}
	return out
}

// writeWant writes w in as many frames as frameBudget takes (each but the
// last More).
func writeWant(c *conn, w want) error {
	parts, n := w.Parts, 0
	for i, p := range parts {
		b, _ := json.Marshal(p) // a Part always marshals
		if n += len(b) + 1; n > frameBudget-256 && i > 0 {
			w.Parts, w.More = parts[:i], true
			if err := c.writeJSON(frameWant, w); err != nil {
				return err
			}
			return writeWant(c, want{Version: w.Version, Parts: parts[i:]})
		}
	}
	w.Parts, w.More = parts, false
	return c.writeJSON(frameWant, w)
}

func wantParts(have map[int][][2]int64) []Part {
	out := make([]Part, 0, len(have))
	for i, h := range have {
		out = append(out, Part{Index: i, Have: h})
	}
	slices.SortFunc(out, func(a, b Part) int { return a.Index - b.Index })
	return out
}

// tree is entry i's tree once a session read it whole, else nil.
func (r *receiver) tree(i int) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.trees[i]
}

// keepTree keeps ob as entry i's tree unless one is kept already (it
// returns the kept one), written to the stage for a later session's
// resume (keptTree).
func (r *receiver) keepTree(i int, ob []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.trees[i]; t != nil {
		return t, nil
	}
	if !oneChunk(r.m.Entries[i].Size) {
		if err := r.sr.WriteFile(treeName(i), ob, 0o600); err != nil {
			return nil, err
		}
	}
	if r.trees == nil {
		r.trees = map[int][]byte{}
	}
	r.trees[i] = ob
	return ob, nil
}

// growTree writes p, the bytes of entry i's tree at off, to the stage as
// a session reads them (the rest is sent after the file's data),
// so a run cut or killed mid-file resumes the chunks the prefix verifies
// (parts pads it) instead of the whole file; a tree kept whole wins. A
// failed write costs only a resend of those chunks.
func (r *receiver) growTree(i int, p []byte, off int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.trees[i] != nil || oneChunk(r.m.Entries[i].Size) {
		return
	}
	f, err := r.sr.OpenFile(treeName(i), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteAt(p, int64(off))
	_ = f.Close()
}

// wrote counts n file bytes of entry i written, for the progress, and
// returns the receive's count: the offer's file bytes it holds verified
// and written (what the stage held at the start, and what it wrote since).
func (r *receiver) wrote(i int, n int64) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.written += n
	if r.progress != nil {
		r.progress(r.written)
	}
	if r.file != nil {
		size := r.m.Entries[i].Size
		r.done[i] = min(r.done[i]+n, size)
		r.file(i, r.done[i], size)
	}
	r.told = max(r.told, min(r.held+r.written, r.total))
	return r.told
}
