// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The takeover stress's event log (ANONSHARE_STRESS_LOG=<dir>): every
// carrier's frames, read and written, per token (carrierFault); a share
// that fails writes its two parties' events to <dir>/<n>.ndjson, a share
// that passes drops them (the first stressLogMax kept).

// stressEv is one event on one carrier of one token.
type stressEv struct {
	T    int64  `json:"t"`              // ns since the stress began
	Tok  string `json:"tok"`            // the party's token (first 8)
	C    int    `json:"c"`              // the token's carrier number
	QUIC bool   `json:"quic"`           // the carrier is QUIC
	Ev   string `json:"ev"`             // open, r, w, close, err-r, err-w, fail
	Kind byte   `json:"kind,omitempty"` // the frame's kind byte
	Seq  int64  `json:"seq"`            // a REC's number (-1: none)
	N    int    `json:"n,omitempty"`    // the frame's body length
	Err  string `json:"err,omitempty"`
}

type stressTrace struct {
	mu sync.Mutex
	ev []stressEv
	nc int
}

type stressLogger struct {
	dir   string
	t0    time.Time
	mu    sync.Mutex
	toks  map[string]*stressTrace
	files atomic.Int64
}

// stressLogMax: the failed shares whose events are kept (the first).
const stressLogMax = 40

// stressLogOn turns the log on for tn's carriers when
// ANONSHARE_STRESS_LOG names a directory (nil: off).
func stressLogOn(t *testing.T, tn *tune) *stressLogger {
	dir := os.Getenv("ANONSHARE_STRESS_LOG")
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	l := &stressLogger{dir: dir, t0: time.Now(), toks: map[string]*stressTrace{}}
	tn.fault = l.wrap
	t.Logf("event log: %s", dir)
	return l
}

func (l *stressLogger) trace(tok string) *stressTrace {
	l.mu.Lock()
	defer l.mu.Unlock()
	tr := l.toks[tok]
	if tr == nil {
		tr = &stressTrace{}
		l.toks[tok] = tr
	}
	return tr
}

func (l *stressLogger) add(tr *stressTrace, e stressEv) {
	e.T = time.Since(l.t0).Nanoseconds()
	tr.mu.Lock()
	tr.ev = append(tr.ev, e)
	tr.mu.Unlock()
}

// done ends a share: on err its parties' events go to a file.
func (l *stressLogger) done(snd, rcv string, err error) {
	l.mu.Lock()
	trs := []*stressTrace{l.toks[snd], l.toks[rcv]}
	delete(l.toks, snd)
	delete(l.toks, rcv)
	l.mu.Unlock()
	if err == nil || errors.Is(err, errNoRace) {
		return
	}
	n := l.files.Add(1)
	if n > stressLogMax {
		return
	}
	f, ferr := os.Create(filepath.Join(l.dir, fmt.Sprintf("%04d.ndjson", n))) // #nosec G304 -- the test's own log directory
	if ferr != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	_ = enc.Encode(stressEv{T: time.Since(l.t0).Nanoseconds(), Tok: tok8(snd) + "/" + tok8(rcv), Ev: "fail", Seq: -1, Err: err.Error()})
	for _, tr := range trs {
		if tr == nil {
			continue
		}
		tr.mu.Lock()
		for _, e := range tr.ev {
			_ = enc.Encode(e)
		}
		tr.mu.Unlock()
	}
}

func tok8(tok string) string { return tok[:min(8, len(tok))] }

func (l *stressLogger) wrap(tok string, rwc io.ReadWriteCloser, quic bool) io.ReadWriteCloser {
	tr := l.trace(tok)
	tr.mu.Lock()
	tr.nc++
	c := tr.nc
	tr.mu.Unlock()
	sc := &stressConn{ReadWriteCloser: rwc, l: l, tr: tr, base: stressEv{Tok: tok8(tok), C: c, QUIC: quic, Seq: -1}}
	l.add(tr, sc.ev("open"))
	return sc
}

// stressConn logs the frames that cross one carrier.
type stressConn struct {
	io.ReadWriteCloser
	l      *stressLogger
	tr     *stressTrace
	base   stressEv
	rp, wp framePeek
}

func (c *stressConn) ev(what string) stressEv {
	e := c.base
	e.Ev = what
	return e
}

func (c *stressConn) Read(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(b)
	c.rp.feed(b[:n], func(k byte, body int, seq int64) { c.frame("r", k, body, seq) })
	if err != nil {
		e := c.ev("err-r")
		e.Err = err.Error()
		c.l.add(c.tr, e)
	}
	return n, err
}

func (c *stressConn) Write(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(b)
	c.wp.feed(b[:n], func(k byte, body int, seq int64) { c.frame("w", k, body, seq) })
	if err != nil {
		e := c.ev("err-w")
		e.Err = err.Error()
		c.l.add(c.tr, e)
	}
	return n, err
}

func (c *stressConn) Close() error {
	c.l.add(c.tr, c.ev("close"))
	return c.ReadWriteCloser.Close()
}

func (c *stressConn) frame(dir string, k byte, body int, seq int64) {
	e := c.ev(dir)
	e.Kind, e.N, e.Seq = k, body, seq
	c.l.add(c.tr, e)
}

// framePeek follows the frames in a byte stream (WriteFrame's header:
// kind, 24-bit length) and reports each whole frame, with a REC's first
// four body bytes as its number; past a header it cannot read it stops.
type framePeek struct {
	hdr  [frameHeader]byte
	hn   int
	left int // body bytes still to come
	n    int // the body's length
	kind byte
	seq  [4]byte
	sn   int
	bad  bool
}

func (p *framePeek) feed(b []byte, frame func(k byte, body int, seq int64)) {
	for i := 0; i < len(b) && !p.bad; {
		if p.left == 0 && p.hn < frameHeader {
			p.hdr[p.hn] = b[i]
			p.hn++
			i++
			if p.hn < frameHeader {
				continue
			}
			p.kind = p.hdr[0]
			p.n = int(p.hdr[1])<<16 | int(p.hdr[2])<<8 | int(p.hdr[3])
			p.left, p.sn = p.n, 0
			if p.n > MaxFrame {
				p.bad = true
				frame(p.kind, p.n, -2)
				return
			}
		} else {
			take := min(p.left, len(b)-i)
			for j := 0; j < take && p.sn < 4; j++ {
				p.seq[p.sn] = b[i+j]
				p.sn++
			}
			p.left -= take
			i += take
		}
		if p.hn == frameHeader && p.left == 0 {
			seq := int64(-1)
			if p.kind == kindByte[FrameWord] && p.sn == 4 {
				seq = int64(binary.BigEndian.Uint32(p.seq[:]))
			}
			frame(p.kind, p.n, seq)
			p.hn = 0
		}
	}
}

// TestStressLogPeek: the event log reads every frame of a stream cut at
// any byte, with each REC's number, and a failed share's events reach its
// file.
func TestStressLogPeek(t *testing.T) {
	t.Parallel()
	var buf []byte
	w := writerFunc(func(b []byte) (int, error) { buf = append(buf, b...); return len(b), nil })
	for i := range 5 {
		_ = WriteFrame(w, Frame{Kind: FrameWord, Body: binary.BigEndian.AppendUint32(make([]byte, 0, 40), uint32(i))}) // #nosec G115 -- i < 5
	}
	_ = WriteFrame(w, Frame{Kind: FrameClose})
	for step := 1; step <= len(buf); step++ {
		var p framePeek
		var got []int64
		for i := 0; i < len(buf); i += step {
			p.feed(buf[i:min(i+step, len(buf))], func(_ byte, _ int, seq int64) { got = append(got, seq) })
		}
		if fmt.Sprint(got) != "[0 1 2 3 4 -1]" {
			t.Fatalf("step %d: %v", step, got)
		}
	}
	l := &stressLogger{dir: t.TempDir(), t0: time.Now(), toks: map[string]*stressTrace{}}
	c := l.wrap("sender-token", nopRWC{}, true)
	_, _ = c.Write(buf)
	l.done("sender-token", "receiver-token", errStressLost)
	b, err := os.ReadFile(filepath.Join(l.dir, "0001.ndjson"))
	if err != nil || len(b) == 0 {
		t.Fatalf("no log of a failed share: %v", err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

type nopRWC struct{}

func (nopRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRWC) Write(b []byte) (int, error) { return len(b), nil }
func (nopRWC) Close() error                { return nil }
