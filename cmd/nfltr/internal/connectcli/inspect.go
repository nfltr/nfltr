// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Passive HTTP/2 inspection of a mapping's sessions (docs/guides/
// connect-sidecar.md "Hints"). When the application speaks plaintext
// HTTP/2 (h2c: gRPC without TLS) the sidecar reads the frame headers in
// both directions as the bytes pass. It decodes HEADERS (HPACK) only for
// :path, content-type, grpc-timeout and grpc-status, and never reads a
// body: DATA payloads are skipped by length. Its state is per connection
// (two frame headers, two HPACK tables, the open streams' flow-control
// windows); bytes are never held back or copied, except a HEADERS,
// SETTINGS or GOAWAY frame's payload (bounded by maxKept). Anything else
// (the application's own TLS, another protocol) is opaque: no hints.

const (
	h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	frameData, frameHeaders, frameRST, frameSettings, framePing, frameGoAway, frameWindowUpdate, frameContinuation = 0, 1, 3, 4, 6, 7, 8, 9

	flagEndStream, flagAck, flagEndHeaders, flagPadded, flagPriority = 0x1, 0x1, 0x4, 0x8, 0x20

	errEnhanceYourCalm = 0xb

	// maxKept bounds a kept frame payload and a header block: beyond it the
	// direction stops decoding headers (its HPACK table is lost), frames
	// are still counted.
	maxKept = 64 << 10
	// maxStreams bounds the streams whose flow-control window is tracked.
	maxStreams = 4096
	// maxTable bounds an HPACK dynamic table a peer may ask for.
	maxTable = 64 << 10

	// idleBefore: a client PING after this long without a stream frame is
	// keepalive (one beside traffic is BDP or RTT estimation).
	idleBefore = time.Second
	// livenessBound is how soon link liveness notices a dead relay hop
	// (LivenessDefault): idle client pings closer than this add nothing.
	livenessBound = 15 * time.Second
	// stallAfter: the remote's data waiting on the application's window
	// this long is a stall.
	stallAfter = 5 * time.Second
)

// h2conn is the inspection of one session. Its methods run on the
// session's two copy goroutines (feed) and the status endpoint's (refresh).
type h2conn struct {
	h     *hints
	start time.Time
	done  atomic.Bool // opaque: feed returns at once

	mu    sync.Mutex
	h2    bool // the client preface passed
	pre   int  // client preface bytes matched
	dir   [2]h2dir
	reqs  int // requests (HEADERS with :path) the application sent
	quiet time.Time
	ended time.Time // a stream's last end (END_STREAM or RST, either side)
	eofAt time.Time // the application closed its side
	ping  time.Time // the last idle client PING

	// The remote's DATA against the application's windows.
	connWin, initWin int64
	streams          map[uint32]int64
	zero             int // tracked streams whose window is <= 0
	stalled          time.Time
	stallCounted     bool
}

// h2dir is one direction's frame reader: 0 the application's frames
// (client), 1 the remote's (server).
type h2dir struct {
	hdr     [9]byte
	hn      int
	length  int
	left    int
	typ     byte
	flags   byte
	stream  uint32
	frames  int
	keep    []byte
	keeping bool
	dec     *hpack.Decoder
	block   []byte
	broken  bool // stopped decoding headers
	f       fields
}

// fields are what a header block said.
type fields struct {
	path, status  string
	grpc, timeout bool
}

func newH2Conn(h *hints, now time.Time) *h2conn {
	c := &h2conn{h: h, start: now, quiet: now, connWin: 65535, initWin: 65535, streams: map[uint32]int64{}}
	for i := range c.dir {
		d := &c.dir[i]
		d.dec = hpack.NewDecoder(4096, func(f hpack.HeaderField) {
			switch f.Name {
			case ":path":
				d.f.path = f.Value
			case "content-type":
				d.f.grpc = strings.HasPrefix(f.Value, "application/grpc")
			case "grpc-timeout":
				d.f.timeout = true
			case "grpc-status":
				d.f.status = f.Value
			}
		})
		d.dec.SetMaxStringLength(maxKept)
	}
	return c
}

// reader passes r's bytes (the application's) through the inspection.
func (c *h2conn) reader(r io.Reader) io.Reader { return inspectReader{r, c} }

// writer inspects the remote's bytes on their way to w.
func (c *h2conn) writer(w io.Writer) io.Writer { return inspectWriter{w, c} }

type inspectReader struct {
	r io.Reader
	c *h2conn
}

func (x inspectReader) Read(b []byte) (int, error) {
	n, err := x.r.Read(b)
	if n > 0 {
		x.c.feed(0, b[:n], time.Now())
	}
	// EOF, or a reset (the application closed with bytes unread): it
	// closed its side. net.ErrClosed is the mapping's own close, after
	// the remote ended.
	if err != nil && !errors.Is(err, net.ErrClosed) {
		x.c.eof(time.Now())
	}
	return n, err
}

// eof records the application closing its side of the session.
func (c *h2conn) eof(now time.Time) {
	c.mu.Lock()
	c.eofAt = now
	c.mu.Unlock()
}

type inspectWriter struct {
	w io.Writer
	c *h2conn
}

func (x inspectWriter) Write(b []byte) (int, error) {
	x.c.feed(1, b, time.Now())
	return x.w.Write(b)
}

// feed reads p, the next bytes of direction i, at now.
func (c *h2conn) feed(i int, p []byte, now time.Time) {
	if c.done.Load() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if i == 0 && !c.h2 {
		n := min(len(h2Preface)-c.pre, len(p))
		if string(p[:n]) != h2Preface[c.pre:c.pre+n] {
			c.opaque()
			return
		}
		c.pre += n
		p = p[n:]
		if c.pre < len(h2Preface) {
			return
		}
		c.h2 = true
		c.h.classified("h2c")
	}
	d := &c.dir[i]
	for len(p) > 0 && !c.done.Load() {
		if d.hn < len(d.hdr) {
			n := copy(d.hdr[d.hn:], p)
			d.hn += n
			p = p[n:]
			if d.hn < len(d.hdr) {
				return
			}
			d.length = int(d.hdr[0])<<16 | int(d.hdr[1])<<8 | int(d.hdr[2])
			d.left, d.typ, d.flags = d.length, d.hdr[3], d.hdr[4]
			d.stream = binary.BigEndian.Uint32(d.hdr[5:]) & (1<<31 - 1)
			if d.frames == 0 && (d.typ != frameSettings || d.stream != 0) {
				c.opaque() // each side's first frame is SETTINGS
				return
			}
			d.frames++
			d.keep = d.keep[:0]
			d.keeping = d.typ != frameData && d.length <= maxKept
		} else {
			n := min(d.left, len(p))
			if d.keeping {
				d.keep = append(d.keep, p[:n]...)
			}
			d.left -= n
			p = p[n:]
		}
		if d.left == 0 {
			c.frame(i, d, now)
			d.hn = 0
		}
	}
}

func (c *h2conn) opaque() {
	c.done.Store(true)
	c.h.classified("opaque")
}

// frame handles direction i's frame d, its payload kept when d.keeping.
func (c *h2conn) frame(i int, d *h2dir, now time.Time) {
	switch d.typ {
	case frameData:
		c.quiet = now
		if d.flags&flagEndStream != 0 {
			c.ended = now
		}
		if i == 1 {
			c.consume(d.stream, int64(d.length))
			if d.flags&flagEndStream != 0 {
				c.closeStream(d.stream)
			}
			c.checkStall(now)
		}
	case frameHeaders, frameContinuation:
		c.quiet = now
		if d.typ == frameHeaders && d.flags&flagEndStream != 0 {
			c.ended = now
		}
		c.headers(i, d, now)
	case frameRST:
		c.quiet = now
		c.ended = now
		c.closeStream(d.stream)
		c.checkStall(now)
	case frameSettings:
		if d.flags&flagAck == 0 && d.keeping {
			c.settings(i, d.keep)
			c.checkStall(now)
		}
	case framePing:
		if i == 0 && d.flags&flagAck == 0 && now.Sub(c.quiet) >= idleBefore {
			if !c.ping.IsZero() && now.Sub(c.ping) < livenessBound {
				c.h.evidence(hintKeepalive, "idle_pings_under_15s", now)
			}
			c.ping = now
		}
	case frameGoAway:
		if i == 1 && d.keeping && len(d.keep) >= 8 &&
			(binary.BigEndian.Uint32(d.keep[4:]) == errEnhanceYourCalm || bytes.Contains(d.keep[8:], []byte("too_many_pings"))) {
			c.h.evidence(hintKeepalive, "too_many_pings_goaway", now)
		}
	case frameWindowUpdate:
		if i == 0 && d.keeping && len(d.keep) == 4 {
			c.windowUpdate(d.stream, int64(binary.BigEndian.Uint32(d.keep)&(1<<31-1)))
			c.checkStall(now)
		}
	}
}

// headers collects a header block (HEADERS, then CONTINUATION until
// END_HEADERS) and reads it.
func (c *h2conn) headers(i int, d *h2dir, now time.Time) {
	frag := d.keep
	if d.typ == frameHeaders {
		d.block = d.block[:0]
		if i == 0 {
			if _, ok := c.streams[d.stream]; !ok && len(c.streams) < maxStreams {
				c.streams[d.stream] = c.initWin
				if c.initWin <= 0 {
					c.zero++
				}
			}
		}
		if d.flags&flagEndStream != 0 && i == 1 {
			c.closeStream(d.stream)
		}
		if d.flags&flagPadded != 0 && len(frag) > 0 {
			pad := int(frag[0])
			frag = frag[1:]
			if pad > len(frag) {
				d.broken = true
			} else {
				frag = frag[:len(frag)-pad]
			}
		}
		if d.flags&flagPriority != 0 {
			if len(frag) < 5 {
				d.broken = true
			} else {
				frag = frag[5:]
			}
		}
	}
	if d.broken || !d.keeping || len(d.block)+len(frag) > maxKept {
		d.broken = true
		return
	}
	d.block = append(d.block, frag...)
	if d.flags&flagEndHeaders == 0 {
		return
	}
	d.f = fields{}
	if _, err := d.dec.Write(d.block); err != nil || d.dec.Close() != nil {
		d.broken = true
		return
	}
	switch {
	case i == 0 && d.f.path != "":
		c.reqs++
		if d.f.grpc {
			c.h.call(d.f.path, d.f.timeout, now)
		}
	case i == 1 && d.f.status != "":
		c.h.grpcStatus(d.f.status)
	}
}

// settings applies a SETTINGS frame of direction i: the application's
// initial stream window, and each side's HPACK table size for the other's
// encoder.
func (c *h2conn) settings(i int, p []byte) {
	for ; len(p) >= 6; p = p[6:] {
		v := binary.BigEndian.Uint32(p[2:])
		switch binary.BigEndian.Uint16(p) {
		case 0x1: // HEADER_TABLE_SIZE: the other direction's encoder may use it
			c.dir[1-i].dec.SetAllowedMaxDynamicTableSize(min(v, maxTable))
		case 0x4: // INITIAL_WINDOW_SIZE: the remote's streams to the application
			if i == 0 {
				delta := int64(v) - c.initWin
				c.initWin = int64(v)
				for id, w := range c.streams {
					c.setWindow(id, w, w+delta)
				}
			}
		}
	}
}

func (c *h2conn) setWindow(id uint32, was, w int64) {
	c.streams[id] = w
	switch {
	case was > 0 && w <= 0:
		c.zero++
	case was <= 0 && w > 0:
		c.zero--
	}
}

func (c *h2conn) consume(id uint32, n int64) {
	c.connWin -= n
	if w, ok := c.streams[id]; ok {
		c.setWindow(id, w, w-n)
	}
}

func (c *h2conn) windowUpdate(id uint32, n int64) {
	if id == 0 {
		c.connWin += n
	} else if w, ok := c.streams[id]; ok {
		c.setWindow(id, w, w+n)
	}
}

func (c *h2conn) closeStream(id uint32) {
	if w, ok := c.streams[id]; ok {
		if w <= 0 {
			c.zero--
		}
		delete(c.streams, id)
	}
}

// checkStall starts or ends a stall: the remote's data waiting on the
// application's connection or stream window.
func (c *h2conn) checkStall(now time.Time) {
	switch stalled := c.connWin <= 0 || c.zero > 0; {
	case stalled && c.stalled.IsZero():
		c.stalled, c.stallCounted = now, false
	case !stalled && !c.stalled.IsZero():
		c.noteStall(now)
		c.stalled = time.Time{}
	}
}

// noteStall counts the current stall once it lasted stallAfter.
func (c *h2conn) noteStall(now time.Time) {
	if !c.stalled.IsZero() && !c.stallCounted && now.Sub(c.stalled) >= stallAfter {
		c.stallCounted = true
		c.h.evidence(hintNotReading, "stalls", now)
	}
}

// refresh counts a stall still running (the status endpoint asks).
func (c *h2conn) refresh(now time.Time) {
	c.mu.Lock()
	c.noteStall(now)
	c.mu.Unlock()
}

// close ends the inspection with the session.
func (c *h2conn) close(now time.Time) {
	c.mu.Lock()
	c.noteStall(now)
	h2, reqs := c.h2 && !c.done.Load(), c.reqs
	// The application closed the session within shortSession of its last
	// stream's end (or of the session's start): it kept no channel. Timed
	// from that end, not the start, so a slow path's call (a WAN, a starved
	// machine) does not hide it.
	from := c.start
	if c.ended.After(from) {
		from = c.ended
	}
	short := !c.eofAt.IsZero() && c.eofAt.Sub(from) < shortSession
	c.mu.Unlock()
	c.h.ended(c, h2, short, reqs, now)
}
