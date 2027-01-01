// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bytes"
	"io"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nf1"
)

// saidSession is a peer that said in, and keeps what it is told.
type saidSession struct {
	endingSession
	in    *bytes.Reader
	out   bytes.Buffer
	reset bool
}

func (s *saidSession) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *saidSession) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *saidSession) Reset() error                { s.reset = true; return nil }

// TestMessageSize: a small message holds nf1.MaxMessage each way, at both ends:
// ours is refused before a byte of the write that would go over it, the peer's
// ends the session.
func TestMessageSize(t *testing.T) {
	t.Parallel()
	for _, n := range []int{nf1.MaxMessage, nf1.MaxMessage + 1} {
		s := &saidSession{in: bytes.NewReader(make([]byte, n))}
		c := &Conn{s: s, message: true}
		got, err := io.ReadAll(c)
		if n <= nf1.MaxMessage {
			if err != nil || len(got) != n || s.reset {
				t.Errorf("a peer's %d bytes: %d, %v, reset %v", n, len(got), err, s.reset)
			}
		} else if CodeOf(err) != CodeRefused || !s.reset {
			t.Errorf("a peer's %d bytes: %v, reset %v; want refused and the session ended", n, err, s.reset)
		}
		if _, err := c.Write(make([]byte, n-1)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{1}); (err == nil) != (n <= nf1.MaxMessage) || s.out.Len() != min(n, nf1.MaxMessage) {
			t.Errorf("our byte %d: %v, %d sent", n, err, s.out.Len())
		}
	}
	s := &saidSession{in: bytes.NewReader(make([]byte, 3*nf1.MaxMessage))}
	if got, err := io.ReadAll(&Conn{s: s}); err != nil || len(got) != 3*nf1.MaxMessage {
		t.Errorf("any other session: %d bytes, %v", len(got), err)
	}
}
