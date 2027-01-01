// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
)

// laterEnd is an end of a transfer whose peer is a later release: each JSON
// frame it writes has a field that no release knows yet, at its top and in
// each of its entries. kind, when set, takes the place of the type of its
// first frame.
type laterEnd struct {
	net.Conn
	r    *io.PipeReader
	w    *io.PipeWriter
	kind byte
}

func newLaterEnd(c net.Conn, kind byte, frames *int) *laterEnd {
	l := &laterEnd{Conn: c, kind: kind}
	l.r, l.w = io.Pipe()
	go func() {
		in, out := newConn(struct {
			io.Reader
			io.Writer
		}{l.r, io.Discard}), newConn(c)
		for {
			t, p, err := in.read(nil)
			if err != nil {
				_ = c.Close()
				return
			}
			var o map[string]any
			if t != frameData && t != frameTree && json.Unmarshal(p, &o) == nil {
				o["later"] = map[string]any{"x": []int{1}}
				es, _ := o["entries"].([]any)
				for _, e := range es {
					e.(map[string]any)["later"] = "x"
				}
				p, _ = json.Marshal(o)
				*frames++
			}
			if l.kind != 0 {
				t, l.kind = l.kind, 0
			}
			if out.write(t, p) != nil || out.flush() != nil {
				_ = l.r.CloseWithError(io.ErrClosedPipe)
				return
			}
		}
	}()
	return l
}

func (l *laterEnd) Write(p []byte) (int, error) { return l.w.Write(p) }

func (l *laterEnd) Close() error { return l.w.Close() }

// Each end passes over a field it does not know in what the other says: the
// offer and its entries, the want, a file's start and end, the answer. A frame
// of a kind it does not know ends the transfer, and nothing lands.
func TestLaterFieldIsPassedOverAndLaterFrameIsRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sender, receiver bool // the later end
		kind             byte
	}{
		"a later sender": {sender: true}, "a later receiver": {receiver: true},
		"a later sender's frame": {sender: true, kind: 'Q'}, "a later receiver's frame": {receiver: true, kind: 'Q'},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src, dst := tree(t, 3<<20), t.TempDir()
			s, err := NewSource([]string{src})
			must(t, err)
			a, b := net.Pipe()
			frames := 0
			if c.sender {
				a = newLaterEnd(a, c.kind, &frames)
			}
			if c.receiver {
				b = newLaterEnd(b, c.kind, &frames)
			}
			sent := make(chan error, 1)
			go func() {
				_, _, err := s.Serve(a)
				_ = a.Close()
				sent <- err
			}()
			_, rerr := Receive(b, dst, nil)
			_ = b.Close()
			serr := <-sent
			if c.kind != 0 {
				err := rerr
				if c.receiver {
					err = serr
				}
				if !errors.Is(err, ErrProtocol) || slices.Contains(names(t, dst), "data") {
					t.Fatalf("a frame of a later kind: sender %v, receiver %v, landed %q", serr, rerr, names(t, dst))
				}
				return
			}
			if serr != nil || rerr != nil || frames < 2 || digest(t, src) != digest(t, filepath.Join(dst, "data")) {
				t.Fatalf("sender %v, receiver %v after %d frames with a later field", serr, rerr, frames)
			}
		})
	}
}
