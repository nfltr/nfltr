// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The carriers' deterministic fault table (make ci; the rule of
// 2026-12-12): each row runs one share over a real relay (HTTPS stream,
// QUIC, the takeover between them) and cuts, silences or delays one
// party's carrier at a chosen frame: at its boundary or inside it, on the
// party's read or write side, in steady flow, during a takeover's drain,
// on the carrier after a takeover or a reconnect (the resume), at the
// END/ACK records and at CLOSE and the relay's END. Each row asserts the
// payload's sha256 and byte count each way it flows, that the share
// terminates (a hang fails at faultBound), and that its fault fired.
// Every silent-class bug lands with a row here and a planted spec mutant.
//
// Its event log (every frame header each carrier passed, each fault, each
// phase) is NDJSON, one file a row, in $ANONSHARE_FAULT_LOG when set (on a
// failure the row's last events are logged): the input a trace check
// against spec/CarrierDrain.tla and spec/AnonAck.tla can map later.

// faultBound bounds a row: past it, it hung.
const faultBound = 30 * time.Second

// faultEndBound bounds the receiver's wait for the share's end after the
// sender's CLOSE (milliseconds when nothing broke; a reconnect or two
// under load).
const faultEndBound = 10 * time.Second

// faultPing is the relay's ping interval in a row (newQUICRelayWrap's):
// the reader's silence bound is three of them (carrierSilence).
const faultPing = 200 * time.Millisecond

// drainHold bounds an untilDrain rule's hold against a hang only: the
// frame waits for the party's DRAIN, pings read meanwhile (holding).
const drainHold = 10 * time.Second

// faultAct is what a fault does to a carrier.
type faultAct string

const (
	// actCut closes the carrier there: both the party and the relay see
	// it end (a TCP FIN or RST, a QUIC connection closed).
	actCut faultAct = "cut"
	// actSilent breaks it for the party only: its reads and writes fail
	// from there, the relay sees nothing and holds a stale carrier (a
	// phone's Wi-Fi gone) until the party's next one ends it.
	actSilent faultAct = "silent"
	// actDelay stalls the carrier there for the rule's delay, then goes on
	// (a starved relay or party; past carrierSilence the reader's silence
	// bound may cut it).
	actDelay faultAct = "delay"
)

// faultRule places one fault on a party's carriers: the nth frame of kind
// (any: "") on its carrier number carrier (1: its first; 0: any) of type
// on ("tcp", "quic", "": any), in direction dir ('r': the party reads,
// 'w': it writes), counted from when the rule is armed: "" at the
// carrier's start, "drain" once the party's DRAIN went out on it, "rec"
// once the party read its first REC on it (its takeover asks then), or a
// row phase ("end": the sender's END began; "ack": the receiver's ACK).
type faultRule struct {
	party      byte // 'S' the sender, 'R' the receiver
	carrier    int
	on         string
	dir        byte
	kind       FrameKind
	notice     Notice // with byNotice: a NOTICE of this type only (a resumed carrier's FROM, ACK and the pings are NOTICEs too)
	byNotice   bool
	nth        int
	after      string
	mid        bool // inside the frame: after its header and half its body
	act        faultAct
	delay      time.Duration
	untilDrain bool // a delay: until the party's DRAIN went out on the carrier, delay at most (the frame held is then read after it)
	fired      atomic.Bool
	pending    atomic.Bool  // claimed by a carrier, not yet fired
	firedIn    atomic.Value // the row's phase when it fired (string)
}

func (r *faultRule) String() string {
	at := "at"
	if r.mid {
		at = "inside"
	}
	return fmt.Sprintf("%c %s %s %s frame %d of kind %q (carrier %d %s, after %q)", r.party, r.act, at, map[byte]string{'r': "read", 'w': "write"}[r.dir], r.nth, r.kind, r.carrier, r.on, r.after)
}

// faultRow is one row of the table.
type faultRow struct {
	name string
	// net: "tcp" (UDP blocked: the HTTPS stream), "takeover" (QUIC loses
	// the race, its spare takes over at the first REC each party reads)
	net string
	// raw: the mailbox's raw frames both ways (the SDK's: no record layer
	// resends a frame), else a Conn share sender to receiver
	raw bool
	// relay sets the relay's knobs once the race is over
	relay func(*quicRelay)
	// closeDuringDrain (raw): the sender's CLOSE follows its frames at
	// once, before the receiver's consumer reads (the share ends while the
	// receiver drains)
	closeDuringDrain bool
	// endCut: the relay's END to the receiver is cut, so its reopen finds
	// the share freed: CloseSend's errGoneWhileAway is its end (the share
	// was delivered: the Conn's ACK came before)
	endCut bool
	// unanswered (raw): the spare's takeover request dies unanswered, so
	// the share stays on the TCP carrier, nothing lost or stalled
	unanswered bool
	rules      []*faultRule
}

// faultEvent is one line of a row's log.
type faultEvent struct {
	T       int64     `json:"t"` // ns since the row's start
	Party   string    `json:"party"`
	Carrier int       `json:"carrier,omitempty"`
	QUIC    bool      `json:"quic,omitempty"`
	Dir     string    `json:"dir,omitempty"`
	Frame   int       `json:"frame,omitempty"` // the frame's number on its carrier and direction, from 1
	Kind    FrameKind `json:"kind,omitempty"`
	Ev      string    `json:"ev"` // frame, cut, silent, delay, phase, carrier
	Note    string    `json:"note,omitempty"`
}

// faultLog is a row's event log.
type faultLog struct {
	t0 time.Time
	mu sync.Mutex
	ev []faultEvent
}

func (l *faultLog) add(e faultEvent) {
	e.T = time.Since(l.t0).Nanoseconds()
	l.mu.Lock()
	l.ev = append(l.ev, e)
	l.mu.Unlock()
}

// write saves the log as NDJSON in $ANONSHARE_FAULT_LOG; on a failure the
// last events go to the test's log.
func (l *faultLog) write(t *testing.T) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if dir := os.Getenv("ANONSHARE_FAULT_LOG"); dir != "" {
		f, err := os.Create(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".ndjson")) // #nosec G304 -- the test's own log directory
		if err == nil {
			enc := json.NewEncoder(f)
			for _, e := range l.ev {
				_ = enc.Encode(e)
			}
			_ = f.Close()
		}
	}
	if t.Failed() {
		for _, e := range l.ev[max(0, len(l.ev)-40):] {
			b, _ := json.Marshal(e)
			t.Log(string(b))
		}
	}
}

// faultPlan is a row's: its rules by party token, its phase, its log.
type faultPlan struct {
	log      *faultLog
	mu       sync.Mutex
	party    map[string]byte // token -> 'S', 'R'
	carriers map[byte]int
	rules    []*faultRule
	phase    atomic.Value // string
	stale    []io.Closer  // silent carriers: closed at the row's end
	// gate: the relay's answers over QUIC wait for it (quicRelay.gate)
	// while an untilDrain rule waits for its frame; that rule's firing
	// opens it, so the frame comes on the old carrier, whatever the load
	gate     chan struct{}
	gateOnce sync.Once
	recW     atomic.Int64 // the receiver's REC frames written (paceRecs)
}

// openGate opens p's gate (once).
func (p *faultPlan) openGate() { p.gateOnce.Do(func() { close(p.gate) }) }

// faultPlans: the hook's rows by token (rows may run beside each other).
var faultPlans sync.Map // token -> *faultPlan

func (p *faultPlan) setPhase(s string) {
	p.phase.Store(s)
	p.log.add(faultEvent{Ev: "phase", Note: s})
}

func (p *faultPlan) phaseIs(s string) bool {
	v, _ := p.phase.Load().(string)
	return v == s || s == "end" && v == "ack"
}

func (p *faultPlan) arm(tok string, party byte) {
	p.mu.Lock()
	p.party[tok] = party
	p.mu.Unlock()
	faultPlans.Store(tok, p)
}

// faultHook is the rows' tune.fault: a carrier of a row's party gets its frames
// tracked and its rules.
func faultHook(tok string, rwc io.ReadWriteCloser, quic bool) io.ReadWriteCloser {
	v, ok := faultPlans.Load(tok)
	if !ok {
		return rwc
	}
	p := v.(*faultPlan)
	p.mu.Lock()
	party := p.party[tok]
	p.carriers[party]++
	n := p.carriers[party]
	p.mu.Unlock()
	fc := &faultConn{ReadWriteCloser: rwc, p: p, party: party, n: n, quic: quic,
		rd: &faultDir{dir: 'r', midLeft: -1}, wr: &faultDir{dir: 'w', midLeft: -1}}
	p.log.add(faultEvent{Party: string(party), Carrier: n, QUIC: quic, Ev: "carrier"})
	return fc
}

// faultConn is a carrier whose frames are tracked each way and faulted
// where its plan's rules say.
type faultConn struct {
	io.ReadWriteCloser
	p        *faultPlan
	party    byte
	n        int
	quic     bool
	rmu, wmu sync.Mutex
	rd, wr   *faultDir
	broken   atomic.Bool   // cut or silent: every later read and write fails
	silent   atomic.Bool   // the relay is not told: Close leaves the connection
	drained  atomic.Bool   // the party's DRAIN went out on it
	recRead  bool          // the party read a REC on it (under rmu)
	raw      []byte        // read past an untilDrain delay's frame, its next read's (the reader's goroutine)
	rawErr   error         // the read's error that came with raw
	held     []byte        // read past a delay's point, returned after its stall (the reader's goroutine)
	hold     *faultRule    // an untilDrain rule holding its frame in raw (the reader's goroutine)
	holdBy   time.Time     // the hold's bound against a hang
	stall    time.Duration // the delay before held
	once     sync.Once
}

var errFault = errors.New("the fault table broke the carrier")

// faultDir tracks one direction's frames and its armed rule.
type faultDir struct {
	dir     byte
	hdr     [frameHeader]byte
	hn      int
	body    int
	frames  int // headers completed
	counts  map[FrameKind]int
	rule    *faultRule // the rule this direction will fire (claimed)
	midLeft int        // body bytes before a mid fault (-1: none pending)
	kind    FrameKind  // the current frame's
}

// match is the rule (not yet fired, unclaimed) a frame of kind starting
// now on this direction fires, if any; it counts the frame.
func (c *faultConn) match(d *faultDir, kind FrameKind, nt int) *faultRule {
	if d.counts == nil {
		d.counts = map[FrameKind]int{}
	}
	var hit *faultRule
	for _, r := range c.p.rules {
		if r.party != c.party || r.dir != d.dir || r.fired.Load() || r.pending.Load() ||
			r.carrier != 0 && r.carrier != c.n || r.on == "tcp" && c.quic || r.on == "quic" && !c.quic {
			continue
		}
		switch r.after {
		case "":
		case "drain":
			if !c.drained.Load() {
				continue
			}
		case "rec":
			if d.dir != 'r' || !c.recRead {
				continue
			}
		default:
			if !c.p.phaseIs(r.after) {
				continue
			}
		}
		if r.kind != "" && r.kind != kind || r.byNotice && nt != int(r.notice) {
			continue
		}
		key := FrameKind(fmt.Sprintf("%s/%s", r.after, r.kind))
		if d.counts[key] < r.nth {
			d.counts[key]++
			continue
		}
		if r.pending.CompareAndSwap(false, true) {
			hit = r
			break
		}
	}
	return hit
}

// advance passes b on direction d: how many bytes come before a fault in
// b, and the rule that fires there (nil: none in b).
func (c *faultConn) advance(d *faultDir, b []byte) (int, *faultRule) {
	i := 0
	for i < len(b) {
		if d.body == 0 && d.hn == 0 { // a frame starts at b[i]
			kind := FrameKind("?")
			if int(b[i]) < len(byteKind) && byteKind[b[i]] != "" {
				kind = byteKind[b[i]]
			}
			nt := -1 // the NOTICE's type, when its body is in b
			if i+frameHeader < len(b) {
				nt = int(b[i+frameHeader])
			}
			if r := c.match(d, kind, nt); r != nil {
				if !r.mid {
					c.p.log.add(faultEvent{Party: string(c.party), Carrier: c.n, QUIC: c.quic, Dir: string(d.dir), Frame: d.frames + 1, Kind: kind, Ev: string(r.act), Note: "boundary"})
					return i, r
				}
				d.rule = r
			}
		}
		if d.body == 0 {
			d.hdr[d.hn] = b[i]
			d.hn++
			i++
			if d.hn == frameHeader {
				d.hn = 0
				d.body = int(d.hdr[1])<<16 | int(d.hdr[2])<<8 | int(d.hdr[3])
				d.frames++
				d.kind = FrameKind("?")
				if int(d.hdr[0]) < len(byteKind) && byteKind[d.hdr[0]] != "" {
					d.kind = byteKind[d.hdr[0]]
				}
				c.p.log.add(faultEvent{Party: string(c.party), Carrier: c.n, QUIC: c.quic, Dir: string(d.dir), Frame: d.frames, Kind: d.kind, Ev: "frame", Note: fmt.Sprint(d.body)})
				if d.dir == 'r' && d.kind == FrameWord {
					c.recRead = true
				}
				if d.dir == 'w' && d.kind == FrameWord && c.party == 'R' {
					c.p.recW.Add(1)
				}
				if d.rule != nil {
					d.midLeft = d.body / 2
				}
				if d.rule != nil && d.midLeft == 0 {
					r := d.rule
					d.rule, d.midLeft = nil, -1
					c.p.log.add(faultEvent{Party: string(c.party), Carrier: c.n, QUIC: c.quic, Dir: string(d.dir), Frame: d.frames, Kind: d.kind, Ev: string(r.act), Note: "inside"})
					return i, r
				}
			}
			continue
		}
		take := min(d.body, len(b)-i)
		if d.midLeft >= 0 && take >= d.midLeft {
			at := i + d.midLeft
			d.body -= d.midLeft
			r := d.rule
			d.rule, d.midLeft = nil, -1
			c.p.log.add(faultEvent{Party: string(c.party), Carrier: c.n, QUIC: c.quic, Dir: string(d.dir), Frame: d.frames, Kind: d.kind, Ev: string(r.act), Note: "inside"})
			return at, r
		}
		if d.midLeft >= 0 {
			d.midLeft -= take
		}
		d.body -= take
		i += take
	}
	return len(b), nil
}

// fired marks r fired, in the row's phase then.
func (c *faultConn) fired(r *faultRule) {
	v, _ := c.p.phase.Load().(string)
	r.firedIn.Store(v)
	r.fired.Store(true)
	if r.untilDrain {
		c.p.openGate()
	}
}

// fire does r's fault (the bytes before it passed already).
func (c *faultConn) fire(r *faultRule) {
	c.fired(r)
	switch r.act {
	case actDelay:
		sleepIn(r.delay)
	case actSilent:
		c.silent.Store(true)
		c.broken.Store(true)
		c.p.mu.Lock()
		c.p.stale = append(c.p.stale, c.ReadWriteCloser)
		c.p.mu.Unlock()
	case actCut:
		c.broken.Store(true)
		_ = c.ReadWriteCloser.Close()
	}
}

func (c *faultConn) Read(b []byte) (int, error) {
	if c.broken.Load() {
		return 0, errFault
	}
	if c.hold != nil && c.holding() {
		return copy(b, pingBytes), nil
	}
	if len(c.held) > 0 { // after a delay: the stall, then the rest
		sleepIn(c.stall)
		c.stall = 0
		n := copy(b, c.held)
		c.held = c.held[n:]
		return n, nil
	}
	var n int
	var err error
	if len(c.raw) > 0 {
		n = copy(b, c.raw)
		c.raw = c.raw[n:]
		if len(c.raw) == 0 {
			err, c.rawErr = c.rawErr, nil
		}
	} else {
		n, err = c.ReadWriteCloser.Read(b)
	}
	c.rmu.Lock()
	m, r := c.advance(c.rd, b[:n])
	if r != nil && r.untilDrain {
		if m > 0 { // the frame starts the next read, held there
			r.pending.Store(false)
		}
		c.unread(b[m:n], err)
		c.rmu.Unlock()
		if m > 0 {
			return m, nil
		}
		// held at the frame's start: read again (raw) once the DRAIN went
		// out, an "after drain" rule's frame then
		c.fired(r)
		c.hold, c.holdBy = r, time.Now().Add(r.delay)
		return copy(b, pingBytes), nil
	}
	if r != nil && r.act == actDelay && m < n { // the rest comes after the stall: track it now
		if _, r2 := c.advance(c.rd, b[m:n]); r2 != nil {
			r2.pending.Store(false) // one fault a read
		}
	}
	c.rmu.Unlock()
	if r == nil {
		return n, err
	}
	if r.act == actDelay {
		c.fired(r)
		c.held, c.stall = append([]byte(nil), b[m:n]...), r.delay
		if m == 0 { // the stall comes first
			sleepIn(c.stall)
			c.stall = 0
			k := copy(b, c.held)
			c.held = c.held[k:]
			return k, err
		}
		return m, nil
	}
	c.fire(r)
	return m, nil // what came before the fault; the next read fails
}

// pingBytes is the relay's ping (a NOTICE frame): what the party reads
// while a frame is held, as a live relay's pings come while a frame is
// late, so the reader's silence bound (carrierSilence) never times the
// hold: red before, a hold of 2 faultPing (below that bound) ended before
// a loaded machine's takeover answer, and the row's "after drain" rule
// found no frame ("the fault never fired", drain/Sr-after/silent).
var pingBytes = func() []byte {
	var b bytes.Buffer
	_ = WriteFrame(&b, Frame{Kind: FrameNotice, Body: []byte{byte(NoticePing)}})
	return b.Bytes()
}()

// holding: the held frame waits (true: a ping is read meanwhile) until
// the party's DRAIN went out on c (its takeover's answer, an event) or
// the hold's bound against a hang passed (the row's "after drain" rule
// may then find no frame: it proves nothing, tried again).
func (c *faultConn) holding() bool {
	for by := stalltest.NewDeadline(faultPing / 2); !by.Passed(); sleepIn(time.Millisecond) {
		note := ""
		switch {
		case c.drained.Load():
			note = "until DRAIN"
		case c.broken.Load() || time.Now().After(c.holdBy):
			note = "no DRAIN within " + c.hold.delay.String()
		}
		if note != "" {
			c.hold = nil
			c.p.log.add(faultEvent{Party: string(c.party), Carrier: c.n, QUIC: c.quic, Dir: "r", Ev: "held", Note: note})
			return false
		}
	}
	return true
}

// unread puts b (and err) back before raw: the next reads' (under rmu).
func (c *faultConn) unread(b []byte, err error) {
	rest := append(b[:0:0], b...)
	if len(c.raw) > 0 { // b came from raw: its error waits after the rest
		rest = append(rest, c.raw...)
	} else {
		c.rawErr = err
	}
	c.raw = rest
}

func (c *faultConn) Write(b []byte) (int, error) {
	if c.broken.Load() {
		return 0, errFault
	}
	c.wmu.Lock()
	m, r := c.advance(c.wr, b)
	if r == nil || r.act == actDelay {
		if r != nil {
			_, r2 := c.advance(c.wr, b[m:])
			if r2 != nil {
				r2.pending.Store(false)
			}
		}
		if c.party != 0 && len(b) > frameHeader && b[0] == kindByte[FrameNotice] && b[frameHeader] == byte(NoticeDrain) {
			defer c.drained.Store(true)
		}
	}
	c.wmu.Unlock()
	if r == nil {
		return c.ReadWriteCloser.Write(b)
	}
	w, err := c.ReadWriteCloser.Write(b[:m])
	if err != nil {
		return w, err
	}
	c.fire(r)
	if r.act == actDelay {
		w2, err := c.ReadWriteCloser.Write(b[m:])
		return w + w2, err
	}
	return w, errFault
}

func (c *faultConn) Close() error {
	if c.silent.Load() { // the relay never hears of it (closed at the row's end)
		return nil
	}
	return c.ReadWriteCloser.Close()
}

// rule builds a faultRule.
func rule(party byte, dir byte, kind FrameKind, nth int, mid bool, act faultAct) *faultRule {
	return &faultRule{party: party, dir: dir, kind: kind, nth: nth, mid: mid, act: act}
}

func (r *faultRule) onCarrier(n int, on string) *faultRule { r.carrier, r.on = n, on; return r }
func (r *faultRule) armed(after string) *faultRule         { r.after = after; return r }
func (r *faultRule) only(n Notice) *faultRule              { r.notice, r.byNotice = n, true; return r }
func (r *faultRule) wait(d time.Duration) *faultRule       { r.delay = d; return r }
func (r *faultRule) waitDrain(d time.Duration) *faultRule  { r.delay, r.untilDrain = d, true; return r }

// faultTable is the rows.
func faultTable() []faultRow {
	var rows []faultRow
	// steady flow on the HTTPS stream: each side, each direction, at a REC's
	// boundary and inside it, cut and silent
	for _, party := range []byte{'S', 'R'} {
		for _, dir := range []byte{'r', 'w'} {
			for _, mid := range []bool{false, true} {
				for _, act := range []faultAct{actCut, actSilent} {
					at := "boundary"
					if mid {
						at = "mid"
					}
					nth := 5
					if party == 'S' && dir == 'r' { // the receiver acks every AckEvery records (owner.go): 48 records bring the sender 3 CUMACKs and the OK
						nth = 1
					}
					rows = append(rows, faultRow{
						name:  fmt.Sprintf("steady/%c%c/%s/%s", party, dir, at, act),
						net:   "tcp",
						rules: []*faultRule{rule(party, dir, FrameWord, nth, mid, act).onCarrier(1, "tcp")},
					})
				}
			}
		}
	}
	slow := 3*faultPing + 400*time.Millisecond // past the reader's silence bound (carrierSilence)
	rows = append(rows,
		// a starved relay: a frame stalls past the silence bound inside it
		// (the silence timer mid-frame: bytes are progress, a whole stall is a break)
		faultRow{name: "delay/Rr/mid", net: "tcp", rules: []*faultRule{rule('R', 'r', FrameWord, 5, true, actDelay).onCarrier(1, "tcp").wait(slow)}},
		faultRow{name: "delay/Sw/mid", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameWord, 5, true, actDelay).onCarrier(1, "tcp").wait(slow)}},
		faultRow{name: "delay/Rr/boundary", net: "tcp", rules: []*faultRule{rule('R', 'r', FrameWord, 5, false, actDelay).onCarrier(1, "tcp").wait(slow)}},
		// reconnect and resume: the next carrier breaks at its first frames
		// (the resent records, the RESUME)
		faultRow{name: "resume/Sw", net: "tcp", rules: []*faultRule{
			rule('S', 'w', FrameWord, 5, true, actCut).onCarrier(1, "tcp"),
			rule('S', 'w', FrameWord, 0, true, actCut).onCarrier(2, "tcp")}},
		faultRow{name: "resume/Rr", net: "tcp", rules: []*faultRule{
			rule('R', 'r', FrameWord, 5, false, actCut).onCarrier(1, "tcp"),
			rule('R', 'r', FrameWord, 0, true, actCut).onCarrier(2, "tcp")}},
		faultRow{name: "resume/Rw-silent", net: "tcp", rules: []*faultRule{
			rule('R', 'w', FrameWord, 0, false, actSilent).onCarrier(1, "tcp"),
			rule('R', 'w', FrameWord, 0, false, actSilent).onCarrier(2, "tcp")}},
		// a silent break of the sender's first carrier at its first frame,
		// the hop's FROM, in the handshake (what drain/Sw-DRAIN/silent did
		// by mistake once FROM was a NOTICE: it hung once on a loaded VM)
		faultRow{name: "resume/Sw-FROM/silent", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameNotice, 0, false, actSilent).onCarrier(1, "tcp").only(NoticeFrom)}},
		// END and ACK records
		faultRow{name: "end/Sw-END/boundary", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameWord, 0, false, actCut).armed("end")}},
		faultRow{name: "end/Sw-END/mid", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameWord, 0, true, actCut).armed("end")}},
		faultRow{name: "end/Rr-END/mid", net: "tcp", rules: []*faultRule{rule('R', 'r', FrameWord, 0, true, actCut).armed("end")}},
		faultRow{name: "end/Rw-ACK/boundary", net: "tcp", rules: []*faultRule{rule('R', 'w', FrameWord, 0, false, actCut).armed("ack")}},
		faultRow{name: "end/Rw-ACK/silent", net: "tcp", rules: []*faultRule{rule('R', 'w', FrameWord, 0, true, actSilent).armed("ack")}},
		faultRow{name: "end/Sr-ACK/mid", net: "tcp", rules: []*faultRule{rule('S', 'r', FrameWord, 0, true, actCut).armed("ack")}},
		// CLOSE and the relay's END after it
		faultRow{name: "close/Sw/boundary", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameClose, 0, false, actCut)}},
		faultRow{name: "close/Sw/mid", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameClose, 0, true, actCut)}},
		faultRow{name: "close/Sw/silent", net: "tcp", rules: []*faultRule{rule('S', 'w', FrameClose, 0, false, actSilent)}},
		faultRow{name: "close/Rr-END/mid", net: "tcp", endCut: true, rules: []*faultRule{rule('R', 'r', FrameEnd, 0, true, actCut)}},
		faultRow{name: "close/Rr-END/delay", net: "tcp", rules: []*faultRule{rule('R', 'r', FrameEnd, 0, true, actDelay).wait(slow)}},
		// a QUIC takeover: raw frames (nothing resends) and a Conn
		faultRow{name: "takeover/raw", net: "takeover", raw: true},
		faultRow{name: "takeover/conn", net: "takeover"},
		// the three causes fixed 2026-12-12: the spare's answer late (past
		// quicDialBound), its request unanswered, and the silence timer
		// inside a frame during the drain
		faultRow{name: "takeover/raw/late-answer", net: "takeover", raw: true, relay: func(qr *quicRelay) {
			qr.slowQUIC.Store(int64(quicDialBound + time.Second))
		}},
		faultRow{name: "takeover/conn/late-answer", net: "takeover", relay: func(qr *quicRelay) {
			qr.slowQUIC.Store(int64(quicDialBound + time.Second))
		}},
		faultRow{name: "takeover/conn/unanswered", net: "takeover", relay: func(qr *quicRelay) { qr.dropN.Store(1) }},
		// relay-driven drain: the old carrier flows while
		// the request waits, and a request that dies unanswered leaves it
		faultRow{name: "takeover/raw/unanswered", net: "takeover", raw: true, unanswered: true, relay: func(qr *quicRelay) { qr.dropN.Store(2) }},
		// (the receiver's REC after its first is held until its DRAIN went
		// out, as the drain/*-after rows': unheld, a loaded machine's
		// receiver read the whole backlog before its DRAIN, "the fault
		// never fired" 3 of 3 tries)
		faultRow{name: "takeover/raw/drain-delay-mid", net: "takeover", raw: true, rules: []*faultRule{
			rule('R', 'r', FrameWord, 0, false, actDelay).onCarrier(1, "tcp").armed("rec").waitDrain(drainHold),
			rule('R', 'r', FrameWord, 0, true, actDelay).onCarrier(1, "tcp").armed("drain").wait(3 * faultPing / 2)}},
		// faults during the drain: at the DRAIN notice, and on the frames
		// the drained carrier still brings (-after: the party's frame after
		// its first REC, which starts its takeover, is held until its DRAIN
		// went out, so a frame comes on the carrier after the DRAIN; a held
		// time (100 ms) lost the race to the takeover's answer under load:
		// the receiver read the whole backlog in a millisecond, 2 of 3
		// runs "the fault never fired")
		faultRow{name: "drain/Rw-DRAIN/boundary", net: "takeover", rules: []*faultRule{rule('R', 'w', FrameNotice, 0, false, actCut).onCarrier(1, "tcp").only(NoticeDrain)}},
		faultRow{name: "drain/Rw-DRAIN/mid", net: "takeover", rules: []*faultRule{rule('R', 'w', FrameNotice, 0, true, actCut).onCarrier(1, "tcp").only(NoticeDrain)}},
		faultRow{name: "drain/Sw-DRAIN/silent", net: "takeover", rules: []*faultRule{rule('S', 'w', FrameNotice, 0, false, actSilent).onCarrier(1, "tcp").only(NoticeDrain)}},
		faultRow{name: "drain/Rr-after/boundary", net: "takeover", rules: []*faultRule{rule('R', 'r', FrameWord, 0, false, actDelay).onCarrier(1, "tcp").armed("rec").waitDrain(drainHold), rule('R', 'r', FrameWord, 0, false, actCut).onCarrier(1, "tcp").armed("drain")}},
		faultRow{name: "drain/Rr-after/mid", net: "takeover", rules: []*faultRule{rule('R', 'r', FrameWord, 0, false, actDelay).onCarrier(1, "tcp").armed("rec").waitDrain(drainHold), rule('R', 'r', FrameWord, 0, true, actCut).onCarrier(1, "tcp").armed("drain")}},
		faultRow{name: "drain/Sr-after/silent", net: "takeover", rules: []*faultRule{rule('S', 'r', "", 0, false, actDelay).onCarrier(1, "tcp").armed("rec").waitDrain(drainHold), rule('S', 'r', "", 0, true, actSilent).onCarrier(1, "tcp").armed("drain")}},
		// the share ends while the receiver drains: its consumer's backlog
		faultRow{name: "drain/raw/close-during-drain", net: "takeover", raw: true, closeDuringDrain: true},
		// the QUIC carrier after the takeover
		faultRow{name: "quic/Sw/mid", net: "takeover", rules: []*faultRule{rule('S', 'w', FrameWord, 0, true, actCut).onCarrier(0, "quic")}},
		faultRow{name: "quic/Rr/boundary", net: "takeover", rules: []*faultRule{rule('R', 'r', FrameWord, 0, false, actCut).onCarrier(0, "quic")}},
		faultRow{name: "quic/Rr/silent", net: "takeover", rules: []*faultRule{rule('R', 'r', FrameWord, 0, true, actSilent).onCarrier(0, "quic")}},
		faultRow{name: "quic/Sw-CLOSE/mid", net: "takeover", rules: []*faultRule{rule('S', 'w', FrameClose, 0, true, actCut).onCarrier(0, "quic")}},
		faultRow{name: "quic/Rr-END/mid", net: "takeover", endCut: true, rules: []*faultRule{rule('R', 'r', FrameEnd, 0, true, actCut).onCarrier(0, "quic")}},
	)
	return rows
}

// faultRecords is a Conn row's records (16 KiB each); faultFrames a raw
// row's each way.
const (
	faultRecords = 48
	faultFrames  = 48
)

// errProvesNothing: a row's attempt that did not test what it names (no
// spare QUIC session, QUIC won the race, the fault's frame never came):
// tried again on a fresh share, at most faultTries times.
var errProvesNothing = errors.New("the row proves nothing")

const faultTries = 3

// firedAfterAck: a rule of row fired once the receiver's ACK began.
func firedAfterAck(row faultRow) bool {
	for _, r := range row.rules {
		if v, _ := r.firedIn.Load().(string); r.fired.Load() && (v == "ack" || v == "closed") {
			return true
		}
	}
	return false
}

// faultStacks saves every goroutine's stack (stacks, taken at the hang;
// nil: now) in $ANONSHARE_FAULT_LOG, or logs the mailboxes' and the
// relay's (a hung row's evidence).
func faultStacks(t *testing.T, stacks []byte) {
	if stacks == nil {
		var b bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&b, 2)
		stacks = b.Bytes()
	}
	dir := os.Getenv("ANONSHARE_FAULT_LOG")
	if dir == "" { // the goroutines in this package, into the test's log
		for _, g := range strings.Split(string(stacks), "\n\n") {
			if strings.Contains(g, "anonshare.(*HTTPMailbox)") || strings.Contains(g, "anonshare.serve") {
				t.Log(g)
			}
		}
		return
	}
	f, err := os.Create(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".stacks")) // #nosec G304 -- the test's own log directory
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(stacks)
}

// paceRecs waits until the receiver wrote n REC frames (its CUMACK of
// the record before: a Recv waiting caught up acks at once, owner.serve)
// or a rule fired, a bound against a hang only: one record in flight, so
// the receiver writes a REC per record, whatever the load. Red before, a
// starved receiver read the records in batches, acked each batch once
// (AckEvery or caught up), wrote fewer than the row's nth RECs on its
// first carrier and the fault never fired (steady/Rw rows).
func paceRecs(ctx context.Context, p *faultPlan, n int64) {
	for by := stalltest.NewDeadline(10 * time.Second); p.recW.Load() < n && !by.Passed() && ctx.Err() == nil; sleepIn(time.Millisecond) {
		for _, r := range p.rules {
			if r.fired.Load() {
				return
			}
		}
	}
}

// faultTookOver waits a late answer out (2 quicDialBound at most): the
// receiver's carrier is QUIC.
func faultTookOver(ctx context.Context, mb *HTTPMailbox) bool {
	for by := stalltest.NewDeadline(2 * quicDialBound); ; sleepIn(10 * time.Millisecond) {
		if c, err := mb.carrier(ctx); err == nil && c.quic {
			return true
		}
		if ctx.Err() != nil || by.Passed() {
			return false
		}
	}
}

// faultTakeoverReady waits until both parties hold a spare QUIC session
// (the race went to the HTTPS stream): the takeover comes at the first
// REC each reads.
func faultTakeoverReady(ctx context.Context, qr *quicRelay, snd, rcv *HTTPMailbox) error {
	if qr.tcp.Load() == 0 {
		return fmt.Errorf("%w: QUIC won with its first packets lost", errProvesNothing)
	}
	for by := stalltest.NewDeadline(10 * time.Second); !snd.hasSpare() || !rcv.hasSpare(); {
		if ctx.Err() != nil || by.Passed() {
			return fmt.Errorf("%w: no spare QUIC session (sender %s; receiver %s)", errProvesNothing, spareState(snd), spareState(rcv))
		}
		sleepIn(5 * time.Millisecond)
	}
	return nil
}

// spareState names why a party holds no spare: its carrier (QUIC: a
// reconnect took the spare) and its reconnects.
func spareState(mb *HTTPMailbox) string {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	n, _ := mb.Reconnects()
	c, err := mb.carrier(ctx)
	if err != nil {
		return fmt.Sprintf("no carrier (%v), %d reconnects", err, n)
	}
	return fmt.Sprintf("carrier on QUIC %v, %d reconnects, spare %v", c.quic, n, mb.hasSpare())
}

// faultPayload is record i's body of a row (16 KiB, its number first).
func faultPayload(rng *rand.ChaCha8, i int) []byte {
	b := make([]byte, 16<<10)
	_, _ = rng.Read(b)
	binary.BigEndian.PutUint32(b, uint32(i)) // #nosec G115 -- i < faultRecords
	return b
}

// faultRaw: raw frames both ways across the takeover (no record layer:
// every frame must arrive, once, in order), each way's sha256; the
// sender's CLOSE then ends the share.
func faultRaw(ctx context.Context, qr *quicRelay, p *faultPlan, row faultRow) error {
	o, err := qr.cl.Open(ctx, KindPair, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	snd := o.Mailbox.(*HTTPMailbox)
	defer snd.Close()
	p.arm(snd.tok, 'S')
	rcv, err := qr.cl.ClaimSID(ctx, o.SID)
	if err != nil {
		return fmt.Errorf("claim: %w", err)
	}
	defer rcv.Close()
	p.arm(rcv.tok, 'R')
	for _, st := range []struct { // the handshake: the relay forwards no REC before it
		from, to *HTTPMailbox
		f        Frame
	}{
		{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
	} {
		if err := st.from.Send(ctx, st.f); err != nil {
			return fmt.Errorf("handshake: %w", err)
		}
		if _, err := st.to.Recv(ctx); err != nil {
			return fmt.Errorf("handshake: %w", err)
		}
	}
	if err := faultTakeoverReady(ctx, qr, snd, rcv); err != nil {
		return err
	}
	if row.relay != nil {
		row.relay(qr)
	}
	p.setPhase("data")
	if row.closeDuringDrain {
		return faultRawClose(ctx, qr, snd, rcv)
	}
	type way struct {
		sum   [32]byte
		bytes int
		err   error
	}
	sendc, recvc := make(chan way, 2), make(chan way, 2)
	for k, pr := range [][2]*HTTPMailbox{{snd, rcv}, {rcv, snd}} {
		from, to := pr[0], pr[1]
		go func() {
			rng := rand.NewChaCha8([32]byte{byte(k + 2)})
			h := sha256.New()
			n := 0
			for i := range faultFrames {
				b := faultPayload(rng, i)
				h.Write(b)
				n += len(b)
				if err := from.Send(ctx, Frame{Kind: FrameWord, Body: b}); err != nil {
					sendc <- way{err: fmt.Errorf("send %d: %w", i, err)}
					return
				}
			}
			sendc <- way{sum: [32]byte(h.Sum(nil)), bytes: n}
		}()
		go func() {
			h := sha256.New()
			n := 0
			for i := range faultFrames {
				f, err := to.Recv(ctx)
				if err != nil {
					recvc <- way{err: fmt.Errorf("frame %d: %w", i, err)}
					return
				}
				if f.Kind != FrameWord || len(f.Body) < 4 || binary.BigEndian.Uint32(f.Body) != uint32(i) { // #nosec G115 -- i < faultFrames
					recvc <- way{err: fmt.Errorf("frame %d lost, duplicated or out of order: %s %x", i, f.Kind, f.Body[:min(4, len(f.Body))])}
					return
				}
				h.Write(f.Body)
				n += len(f.Body)
			}
			recvc <- way{sum: [32]byte(h.Sum(nil)), bytes: n}
		}()
	}
	var sums [2]map[[32]byte]int
	for i, ch := range []chan way{sendc, recvc} {
		sums[i] = map[[32]byte]int{}
		for range 2 {
			w := <-ch
			if w.err != nil {
				return w.err
			}
			sums[i][w.sum] = w.bytes
		}
	}
	for sum, n := range sums[0] {
		if sums[1][sum] != n {
			return fmt.Errorf("a direction's frames arrived as another sha256 or byte count (sent %x %d bytes)", sum, n)
		}
	}
	if row.unanswered {
		if c, err := rcv.carrier(ctx); err != nil || c.quic || qr.quic.Load() == 0 {
			return fmt.Errorf("%w: the request was answered or never asked (%d carriers over QUIC, %d over TCP)", errProvesNothing, qr.quic.Load(), qr.tcp.Load())
		}
	} else if !faultTookOver(ctx, rcv) { // a late answer comes after the frames: the takeover then
		return fmt.Errorf("%w: no takeover (%d carriers over QUIC, %d over TCP)", errProvesNothing, qr.quic.Load(), qr.tcp.Load())
	}
	p.setPhase("closed")
	if err := snd.Send(ctx, Frame{Kind: FrameClose}); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	for {
		f, err := rcv.Recv(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return errors.New("the receiver's mailbox did not end after CLOSE")
			}
			return nil
		}
		if f.Kind != FrameClose {
			return fmt.Errorf("a %s after the last frame", f.Kind)
		}
	}
}

// faultRawClose: the sender's frames and CLOSE go down the HTTPS stream
// while the receiver's consumer reads nothing; the receiver's spare then
// drains a carrier the relay ended (TestTakeoverEndKeepsBacklog's case):
// every frame, then CLOSE.
func faultRawClose(ctx context.Context, qr *quicRelay, snd, rcv *HTTPMailbox) error {
	const n = 8 // small: a consumer that reads nothing leaves them in the sockets
	rng := rand.NewChaCha8([32]byte{9})
	want := sha256.New()
	for i := range n {
		b := faultPayload(rng, i)[:64]
		want.Write(b)
		if err := snd.Send(ctx, Frame{Kind: FrameWord, Body: b}); err != nil {
			return err
		}
	}
	if err := snd.Send(ctx, Frame{Kind: FrameClose}); err != nil {
		return err
	}
	got := sha256.New()
	for i := 0; ; i++ {
		f, err := rcv.Recv(ctx)
		if err != nil {
			return fmt.Errorf("frame %d of %d and CLOSE: %w", i, n, err)
		}
		if f.Kind == FrameClose {
			if i != n || string(got.Sum(nil)) != string(want.Sum(nil)) {
				return fmt.Errorf("CLOSE after %d of %d frames (sha256 %x, want %x)", i, n, got.Sum(nil), want.Sum(nil))
			}
			return nil
		}
		got.Write(f.Body)
	}
}
