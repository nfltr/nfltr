// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rtc

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/webrtc/v4"
)

// Data channel flow control: writes go out in Chunk messages, and pause
// while more than High bytes are queued until the queue drains to Low.
const (
	Chunk = 32 << 10
	High  = 4 << 20
	Low   = 1 << 20
)

// MaxMessage is the largest message a Stream reads: twice Chunk, for a
// peer with another chunk size.
const MaxMessage = 64 << 10

// ChunkWriter splits writes into chunk-sized data channel messages and
// applies back-pressure: while more than high bytes are queued it waits for
// the low-water signal (re-checking every second, so a missed signal never
// stalls it). Memory stays bounded by high + chunk whatever the file size.
type ChunkWriter struct {
	Send     func([]byte) error
	Buffered func() uint64
	Low      <-chan struct{}
	Done     chan struct{}
	Chunk    int
	High     uint64
	// Stall (0: never): Write fails with ErrStalled once it has waited on
	// a queue above High that drained less than a Chunk in that long: the
	// browser stopped sending on an open channel (Firefox to Firefox at
	// times does). Not "unmoved": a receiver whose window is shut with
	// holes in it takes one retransmitted DATA chunk per SCTP T3-rtx
	// timeout (RTO.Min 1 s, the zero-window probe of RFC 9260 6.1), so
	// the queue creeps a chunk a second and each creep let a chunk go and
	// restarted an unmoved test.
	Stall time.Duration
	// sent counts the bytes Send took; mark is sent-Buffered (the bytes
	// the queue drained) when since started the stall's clock.
	sent, mark uint64
	since      time.Time
}

// ErrStalled is a channel that sent nothing for ChunkWriter.Stall.
var ErrStalled = errors.New("rtc: the data channel sent nothing for too long")

// Stall is how long a Stream's queue may sit unmoved above High.
const Stall = 10 * time.Second

// Write sends b in chunks with back-pressure. allow:wrapper
func (w *ChunkWriter) Write(b []byte) (int, error) {
	n, chunk := 0, uint64(w.Chunk) // #nosec G115 -- a chunk size, positive
	for len(b) > 0 {
		for q := w.Buffered(); q > w.High; q = w.Buffered() {
			if drained := w.sent - q; w.since.IsZero() || drained-w.mark >= chunk {
				w.mark, w.since = drained, time.Now()
			} else if w.Stall > 0 && time.Since(w.since) >= w.Stall {
				return n, ErrStalled
			}
			select {
			case <-w.Low:
			case <-w.Done:
				return n, net.ErrClosed
			case <-time.After(time.Second):
			}
		}
		select {
		case <-w.Done:
			return n, net.ErrClosed
		default:
		}
		c := min(len(b), w.Chunk)
		if err := w.Send(b[:c]); err != nil {
			return n, err
		}
		w.sent += uint64(c) // #nosec G115 -- c > 0
		n += c
		b = b[c:]
	}
	return n, nil
}

// watch calls cut once the queue has stayed above 0 without moving for
// stall (Stall's value when the Stream was made), whether or not a Write waits and whatever High: a sender waiting
// for the peer's acknowledgements, or a receiver whose acknowledgements
// sit queued, writes nothing, so Write never sees that stall (Firefox to
// Firefox under load hung so until the transfer's idle minute). It ends
// with Done or once open is false (the peer closed the channel); stall 0:
// it returns at once.
func (w *ChunkWriter) watch(stall time.Duration, open func() bool, cut func()) {
	if stall <= 0 {
		return
	}
	tick := min(time.Second, stall/10)
	last, since := uint64(0), time.Now()
	for {
		select {
		case <-w.Done:
			return
		case <-time.After(tick):
		}
		if !open() {
			return
		}
		q := w.Buffered()
		if q == 0 || q != last {
			last, since = q, time.Now()
		} else if time.Since(since) >= stall {
			cut()
			return
		}
	}
}

// NewChunkWriter is a ChunkWriter of send on d's queue (Chunk, High, Low).
func NewChunkWriter(d *webrtc.DataChannel, send func([]byte) error) *ChunkWriter {
	low := make(chan struct{}, 1)
	d.SetBufferedAmountLowThreshold(Low)
	d.OnBufferedAmountLow(func() {
		select {
		case low <- struct{}{}:
		default:
		}
	})
	return &ChunkWriter{Send: send, Buffered: d.BufferedAmount, Low: low, Done: make(chan struct{}), Chunk: Chunk, High: High}
}

// fin is the text message that ends a Stream's send side: a data channel
// has no half close (RFC 8831 closes both ways), so the bytes travel as
// binary messages and the end as this one text message.
const fin = "fin"

// ErrMessage is a peer's message that is not the stream's: too large, or
// text other than the end.
var ErrMessage = errors.New("rtc: a data channel message that is not the stream's")

// Stream is an open data channel as a byte stream with a half close
// (link pathswitch.Stream): Write in chunks with back-pressure, CloseWrite
// the end, Reset closes the channel (what is in flight is lost).
type Stream struct {
	d    *webrtc.DataChannel
	rwc  datachannel.ReadWriteCloser
	w    *ChunkWriter
	wmu  sync.Mutex
	rbuf []byte
	rest []byte
	eof  bool
	once sync.Once
	// coalesce (Coalesce): how long pend holds small writes, sent as one
	// message.
	coalesce time.Duration
	pend     []byte
	tmr      *time.Timer
	werr     error
}

// Small is the largest write a Stream holds back for Coalesce; a larger
// one sends what is held first.
const Small = 256

// NewStream detaches the open channel d (its connection made by
// NewPeerConnection) into a Stream.
func NewStream(d *webrtc.DataChannel) (*Stream, error) {
	arrayBuffers(d)
	rwc, err := d.Detach()
	if err != nil {
		return nil, err
	}
	s := &Stream{d: d, rwc: rwc, rbuf: make([]byte, MaxMessage), coalesce: Coalesce}
	s.w = NewChunkWriter(d, func(b []byte) error { _, err := rwc.Write(b); return err })
	s.w.Stall = Stall
	go s.w.watch(s.w.Stall, func() bool { return chanOpen(d) }, func() { _ = s.Close() }) // the peer's reads end too
	return s, nil
}

// Read reads the peer's bytes; io.EOF after its CloseWrite.
func (s *Stream) Read(b []byte) (int, error) {
	for len(s.rest) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		n, text, err := s.rwc.ReadDataChannel(s.rbuf)
		if err != nil {
			return 0, err
		}
		if text {
			if string(s.rbuf[:n]) != fin {
				return 0, ErrMessage
			}
			s.eof = true
			continue
		}
		s.rest = s.rbuf[:n]
	}
	n := copy(b, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

// Write sends b in chunks with back-pressure; with Coalesce, a small b
// waits up to Coalesce for more small writes and goes out with them as one
// message. allow:wrapper
func (s *Stream) Write(b []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.werr != nil {
		return 0, s.werr
	}
	if s.coalesce > 0 && len(s.pend)+len(b) <= Small {
		s.pend = append(s.pend, b...)
		if s.tmr == nil {
			s.tmr = time.AfterFunc(s.coalesce, s.flushHeld)
		}
		return len(b), nil
	}
	if err := s.flush(); err != nil {
		return 0, err
	}
	n, err := s.w.Write(b)
	if errors.Is(err, ErrStalled) {
		_ = s.Close() // the peer's reads end too
	}
	return n, err
}

// flushHeld sends the held writes once their Coalesce ran out.
func (s *Stream) flushHeld() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.tmr = nil
	_ = s.flush()
}

// flush sends the held writes (under wmu); an error is every later
// Write's.
func (s *Stream) flush() error {
	if s.tmr != nil {
		s.tmr.Stop()
		s.tmr = nil
	}
	if len(s.pend) == 0 || s.werr != nil {
		return s.werr
	}
	_, err := s.w.Write(s.pend)
	s.pend = s.pend[:0]
	if err != nil {
		s.werr = err
		if errors.Is(err, ErrStalled) {
			_ = s.Close()
		}
	}
	return err
}

// CloseWrite sends the end after what was written.
func (s *Stream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.flush(); err != nil {
		return err
	}
	_, err := s.rwc.WriteDataChannel([]byte(fin), true)
	return err
}

// Reset closes the channel both ways.
func (s *Stream) Reset() error { return s.Close() }

// Close closes the channel.
func (s *Stream) Close() error {
	var err error
	s.once.Do(func() {
		close(s.w.Done)
		err = s.rwc.Close()
	})
	return err
}
