// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestStartRoundTrips: a start in round trips to the relay: to the code, from
// the code to the two connected, and from there to a stream's first byte and
// back. A TCP connection is up after the two its TCP and TLS handshakes take
// (the lab's are plain and up at once).
func TestStartRoundTrips(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		t.Run(fmt.Sprintf("relayOnly=%v", relayOnly), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				const rtt = 20 * time.Millisecond // newLab's
				l := newLab(t, anonshare.DefaultLimits, 0)
				l.box.RV.Drain = true // the released relay's default
				o := l.options(relayOnly)
				tr := o.lab.http.Transport.(*http.Transport)
				shaken := func(ctx context.Context, network, addr string) (net.Conn, error) {
					pause(2 * rtt)
					return tr.DialContext(ctx, network, addr)
				}
				o.lab.http = &http.Client{Transport: &http.Transport{DialContext: shaken, DisableKeepAlives: tr.DisableKeepAlives}}
				o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return shaken(ctx, "tcp", l.nf1.Proxy) }
				o.lab.agent = func(ctx context.Context) context.Context {
					return agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, shaken), func() net.PacketConn { return l.n.ListenUDP() })
				}
				at := time.Now()
				var got [3]float64
				lap := func(i int) { got[i] = float64(time.Since(at)) / float64(rtt); at = time.Now() }
				code, a, err := Offer(t.Context(), o)
				if err != nil {
					t.Fatal(err)
				}
				defer a.Close() //nolint:errcheck
				lap(0)
				b, err := Join(t.Context(), code, o)
				if err != nil {
					t.Fatal(err)
				}
				defer b.Close() //nolint:errcheck
				lap(1)
				go echo(a)
				st, err := b.Open(t.Context(), "first")
				if err != nil {
					t.Fatal(err)
				}
				_, _ = st.Write([]byte{1})
				if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				lap(2)
				t.Logf("round trips: the code %.1f, joined %.1f, the first byte and back %.1f", got[0], got[1], got[2])
				for i, name := range []string{"the code", "joined", "the first byte"} {
					if got[i] > startRTTs[i] {
						t.Errorf("%s after %.1f round trips, want at most %.1f", name, got[i], startRTTs[i])
					}
				}
			})
		})
	}
}

// startRTTs, half a round trip of room each. The code: the registration's TCP
// and TLS handshakes, HTTP/2's settings, the relay's answers to the agent and
// to its stream. Joined: two handshakes, the claim's answer, the pairing's
// four messages (the address behind the last), then the session's open with
// its TLS hello, and its proof with the streams' hello, two each. The byte: to
// the other device and back.
var startRTTs = [3]float64{5.5, 11.5, 2.5}
