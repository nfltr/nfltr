// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package catproto is the protocol inside a session to a `nfltr serve
// --exec` service: the service writes a hello first, so a client knows
// which protocol it reached, then frames the command's stdout and ends with
// its exit status. A --recv service's is send/push's.
package catproto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ExecHello is the first bytes an exec service writes.
const ExecHello = "\x00nfltr-exec/1\n"

// Frame types of an exec service.
const (
	frameData = 'd'
	frameExit = 'x'
)

// MaxChunk bounds a data frame's payload; maxExit an exit frame's.
const (
	MaxChunk = 32 << 10
	maxExit  = 1 << 10
)

// Exit is an exec service's last frame.
type Exit struct {
	Status int    `json:"exit_status"`
	Reason string `json:"reason"` // exit, signal, timeout, cut, start
}

// ExecWriter frames a command's stdout to w after the hello. Its frames
// may be written from several goroutines; none goes after the exit.
type ExecWriter struct {
	w     io.Writer
	mu    sync.Mutex
	ended bool
}

// NewExecWriter writes the hello to w.
func NewExecWriter(w io.Writer) (*ExecWriter, error) {
	_, err := io.WriteString(w, ExecHello)
	return &ExecWriter{w: w}, err
}

// Write sends p as data frames.
func (e *ExecWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := p[:min(len(p), MaxChunk)]
		if err := e.frame(frameData, c); err != nil {
			return n, err
		}
		n += len(c)
		p = p[len(c):]
	}
	return n, nil
}

// End sends the exit frame.
func (e *ExecWriter) End(x Exit) error {
	b, _ := json.Marshal(x)
	return e.frame(frameExit, b)
}

// Ping sends an empty data frame (nothing once the exit went): a write
// that finds a session cut its reads cannot see any more, past the
// client's half close.
func (e *ExecWriter) Ping() error { return e.frame(frameData, nil) }

func (e *ExecWriter) frame(t byte, p []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return nil
	}
	e.ended = t == frameExit
	var h [5]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(p))) // #nosec G115 -- len(p) <= MaxChunk
	_, err := e.w.Write(append(h[:], p...))
	return err
}

// ErrBadFrame is a frame the decoder cannot read.
var ErrBadFrame = errors.New("cat exec: bad frame")

// Decoder is the client's side: Write takes the session's bytes in any
// split. Until the hello is complete it holds a prefix of it; any other
// byte passes everything through unchanged (not an exec service). After
// the hello it writes data frames' payloads to Out and records the exit.
type Decoder struct {
	Out  io.Writer
	held []byte
	mode int // 0 deciding, 1 passthrough, 2 exec
	buf  []byte
	exit *Exit
}

// Exit is the exec service's exit, nil before it (or for a non-exec
// service).
func (d *Decoder) Exit() *Exit { return d.exit }

// Exec reports whether the session is an exec service's.
func (d *Decoder) Exec() bool { return d.mode == 2 }

// Write implements io.Writer.
func (d *Decoder) Write(p []byte) (int, error) {
	n := len(p)
	if d.mode == 0 {
		d.held = append(d.held, p...)
		k := min(len(d.held), len(ExecHello))
		switch {
		case !bytes.Equal(d.held[:k], []byte(ExecHello[:k])):
			d.mode = 1
			p, d.held = d.held, nil
		case len(d.held) < len(ExecHello):
			return n, nil
		default:
			d.mode = 2
			p, d.held = d.held[len(ExecHello):], nil
		}
	}
	if d.mode == 1 {
		if _, err := d.Out.Write(p); err != nil {
			return 0, err
		}
		return n, nil
	}
	if d.exit != nil && len(p) > 0 {
		return 0, fmt.Errorf("%w: bytes after the exit", ErrBadFrame)
	}
	d.buf = append(d.buf, p...)
	for len(d.buf) >= 5 {
		size := binary.BigEndian.Uint32(d.buf[1:5])
		t := d.buf[0]
		if (t == frameData && size > MaxChunk) || (t == frameExit && size > maxExit) || (t != frameData && t != frameExit) {
			return 0, ErrBadFrame
		}
		if len(d.buf)-5 < int(size) { // size <= MaxChunk: checked above
			break
		}
		body := d.buf[5 : 5+size]
		if t == frameData {
			if _, err := d.Out.Write(body); err != nil {
				return 0, err
			}
		} else {
			var x Exit
			if err := json.Unmarshal(body, &x); err != nil {
				return 0, fmt.Errorf("%w: %v", ErrBadFrame, err)
			}
			d.exit = &x
		}
		d.buf = d.buf[5+size:]
	}
	return n, nil
}

// Flush writes a held hello prefix through when the session ended before
// the hello was complete (a non-exec service that sent fewer bytes).
func (d *Decoder) Flush() error {
	if d.mode == 0 && len(d.held) > 0 {
		d.mode = 1
		_, err := d.Out.Write(d.held)
		d.held = nil
		return err
	}
	return nil
}

// ReadHello reads len(want) bytes from r and reports whether they are want.
func ReadHello(r io.Reader, want string) (bool, error) {
	b := make([]byte, len(want))
	if _, err := io.ReadFull(r, b); err != nil {
		return false, err
	}
	return string(b) == want, nil
}
