// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Accept gives a stream with the name its opener gave it, either side's. A
// name past the bounds is refused with nothing opened.
func TestStreamNames(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		for _, s := range [][2]*Session{{a, b}, {b, a}} {
			for _, name := range []string{"chat", "", "chat", "file/été 日本.txt", strings.Repeat("n", 255)} {
				for _, bad := range []string{strings.Repeat("n", 256), "a\nb", "\x00", "a\x7f", "\u0085", "\xff"} {
					if st, err := s[0].Open(t.Context(), bad); err != errName {
						t.Fatalf("Open %q: %v, %v", bad, st, err)
					}
				}
				out, err := s[0].Open(t.Context(), name)
				if err != nil {
					t.Fatalf("Open %q: %v", name, err)
				}
				in, err := s[1].Accept(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if in.Name() != name || out.Name() != name {
					t.Errorf("opened %q: the opener's is %q, the other side's %q", name, out.Name(), in.Name())
				}
			}
		}
	})
}

// A side that is not this package and sends a name past the bounds has that
// stream reset, and the next one is accepted.
func TestForeignName(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		l := newLab(t, anonshare.DefaultLimits, 0)
		a, b := l.pair(t, true)
		for _, bad := range []string{strings.Repeat("n", 256), "a\nb", "\xff"} {
			if err := a.ready(t.Context()); err != nil {
				t.Fatal(err)
			}
			raw, err := a.mux.Open(t.Context(), append(binary.AppendUvarint(nil, a.opened), bad...))
			if err != nil {
				t.Fatal(err)
			}
			a.opened++
			if _, err := a.Open(t.Context(), "good"); err != nil {
				t.Fatal(err)
			}
			if in, err := b.Accept(t.Context()); err != nil || in.Name() != "good" {
				t.Fatalf("after a stream named %q: %v, %v", bad, in, err)
			}
			if _, err := raw.Read(make([]byte, 1)); err == nil || err == io.EOF {
				t.Errorf("a stream named %q: read %v, want a reset", bad, err)
			}
		}
	})
}

// A stream's name costs no round trip: a new stream's name and first bytes
// are at the other side as soon as bytes on a stream open before.
func TestNameCostsNoRoundTrip(t *testing.T) {
	t.Parallel()
	inBubble(t, func(t *testing.T) {
		const oneWay = 100 * time.Millisecond
		l := newLab(t, anonshare.DefaultLimits, 0)
		code, a, err := Offer(t.Context(), l.options(true))
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		b, err := Join(t.Context(), code, l.slowly(t, l.options(true), oneWay))
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		first := func(st *Stream, in func() *Stream) time.Duration {
			start := time.Now()
			if _, err := io.WriteString(st, "first"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(in(), make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			return time.Since(start)
		}
		accept := func() *Stream {
			in, err := a.Accept(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return in
		}
		held, err := b.Open(t.Context(), "held")
		if err != nil {
			t.Fatal(err)
		}
		in := accept()
		pause(time.Second)
		before := first(held, func() *Stream { return in })
		start := time.Now()
		st, err := b.Open(t.Context(), "new")
		if err != nil {
			t.Fatal(err)
		}
		first(st, func() *Stream {
			in := accept()
			if in.Name() != "new" {
				t.Errorf("accepted %q", in.Name())
			}
			return in
		})
		if d := time.Since(start); d < oneWay || d > before+oneWay/2 {
			t.Errorf("a new stream's name and first bytes took %v, bytes on an open one %v, one way %v", d, before, oneWay)
		}
	})
}
