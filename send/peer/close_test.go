// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"
)

// A session's end takes round trips, not a pause: the lab's are 20 ms.
func TestCloseTakesRoundTrips(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		for _, first := range []string{"offerer", "joiner"} {
			t.Run(fmt.Sprintf("relayOnly=%v/%s", relayOnly, first), func(t *testing.T) {
				t.Parallel()
				inBubble(t, func(t *testing.T) {
					p := newOutagePair(t, relayOnly, true)
					go echo(p.b)
					exchange(t, p.a, 1, 4000)
					sides := map[string]*Session{"offerer": p.a, "joiner": p.b}
					start := time.Now()
					took := map[string]time.Duration{}
					_ = sides[first].Close()
					took[first] = time.Since(start)
					for name, s := range sides {
						if name != first {
							_ = s.Close()
							took[name] = time.Since(start)
						}
					}
					t.Log(took)
					for name, d := range took {
						if d > 200*time.Millisecond {
							t.Errorf("the %s ended %v after the first Close", name, d)
						}
					}
				})
			})
		}
	}
}

// Close returns only once the other side has every byte and the end, also
// when the last packets were lost: the program may exit then, here its
// network goes for good.
func TestCloseConfirmsTheLastBytes(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		for _, first := range []string{"offerer", "joiner"} {
			for _, lost := range []time.Duration{0, 300 * time.Millisecond} {
				t.Run(fmt.Sprintf("relayOnly=%v/%s/%v", relayOnly, first, lost), func(t *testing.T) {
					t.Parallel()
					inBubble(t, func(t *testing.T) {
						p := newOutagePair(t, relayOnly, true)
						from, to := p.a, p.b
						if first == "joiner" {
							from, to = to, from
						}
						want := bytes.Repeat([]byte("the last bytes "), 20_000)
						st, err := from.Open(t.Context(), "last")
						if err != nil {
							t.Fatal(err)
						}
						read := make(chan error, 1)
						go func() {
							in, err := to.Accept(t.Context())
							var got []byte
							if err == nil {
								got, err = io.ReadAll(in)
							}
							if err == nil && !bytes.Equal(got, want) {
								err = fmt.Errorf("read %d bytes of %d", len(got), len(want))
							}
							read <- err
						}()
						if _, err := st.Write(want); err != nil {
							t.Fatal(err)
						}
						p.lose(first, lost)
						if err := from.Close(); err != nil {
							t.Fatal(err)
						}
						p.lose(first, time.Hour)
						if err := <-read; err != nil {
							t.Errorf("the other side: %v", err)
						}
					})
				})
			}
		}
	}
}
