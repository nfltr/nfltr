// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestRelayedWindow: over the relay what is on its way at once is the
// session's 16 MiB window, whichever side sends and whether or not a direct
// path was asked for: with a share's 4 MiB (it runs four sessions) the
// offering side's 64 MiB took 0.83 s here, not 0.36, and 1 GB at 50 ms of
// round trip 29 s, not 11.
func TestRelayedWindow(t *testing.T) {
	t.Parallel()
	const size = 64 << 20
	for name, joinerSends := range map[string]bool{"offerer": false, "joiner": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				l := newLab(t, anonshare.DefaultLimits, 0)
				o := l.options(true)
				far := o.lab.http.Transport.(*http.Transport).DialContext // 10 ms each way on each side's connection
				o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return far(ctx, "tcp", l.nf1.Proxy) }
				o.lab.agent = func(ctx context.Context) context.Context { return agenttest.WithDialRelay(ctx, far) }
				code, from, err := Offer(t.Context(), o)
				if err != nil {
					t.Fatal(err)
				}
				defer from.Close() //nolint:errcheck
				to, err := Join(t.Context(), code, o)
				if err != nil {
					t.Fatal(err)
				}
				defer to.Close() //nolint:errcheck
				if joinerSends {
					from, to = to, from
				}
				best := time.Hour // a busy machine adds round trips, and takes none away (640 ms at most in 240 runs; 780 at least with 4 MiB)
				for range 3 {
					done := make(chan int64, 1)
					go func() {
						st, err := to.Accept(t.Context())
						if err != nil {
							t.Error(err)
							done <- 0
							return
						}
						n, _ := io.Copy(io.Discard, st)
						done <- n
					}()
					st, err := from.Open(t.Context(), "big")
					if err != nil {
						t.Fatal(err)
					}
					at := time.Now()
					for b, n := make([]byte, 1<<20), 0; n < size; n += len(b) {
						if _, err := st.Write(b); err != nil {
							t.Fatal(err)
						}
					}
					_ = st.CloseWrite()
					if n := <-done; n != size {
						t.Fatalf("%d bytes came, want %d", n, size)
					}
					best = min(best, time.Since(at))
				}
				t.Logf("64 MiB in %v", best)
				if best > 710*time.Millisecond {
					t.Errorf("64 MiB took %v", best)
				}
			})
		})
	}
}
