// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// TestAgentLinkTCPSessions: on each transport, concurrent sessions of a
// TCP endpoint and in-process sessions (DialAgent) ride the agent link,
// intact.
func TestAgentLinkTCPSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			h := linkedHarness(t, tc.transport, func() *tunnelHarness {
				return startTunnelHarnessWith(t, startTarget(t), nil, "", 0, relayCurrent, tc.ag)
			}, func(h *tunnelHarness) error { return echo(h, t, []byte("dial")) })
			payload := bytes.Repeat([]byte("0123456789abcdef"), 8<<10)
			if err := runConcurrent(8, func() error {
				if err := echo(h, t, payload); err != nil {
					return err
				}
				if err := upload(h, t, 4<<20); err != nil {
					return err
				}
				return download(h, t, 4<<20)
			}); err != nil {
				t.Fatal(err)
			}
			if h.Streams() != 1 {
				t.Errorf("%d frame streams: the agent link should leave the primary alone", h.Streams())
			}
		})
	}
}

// TestAgentLinkCarriesSessions: a rebalance's carriesSessions counts a
// session on the agent link while it is open and not after it ended
// (Handoff.tla CarriesExact; its trace takes TCarries both ways).
func TestAgentLinkCarriesSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			h := linkedHarness(t, tc.transport, func() *tunnelHarness {
				return startTunnelHarnessWith(t, startTarget(t), nil, "", 0, relayCurrent, tc.ag)
			}, func(h *tunnelHarness) error { return echo(h, t, []byte("dial")) })
			waitUntil(t, func() bool { return !h.D.carriesSessions(harnessAgentID) }, func() string { return "the first session still counted" })
			c := h.Dial(t)
			if _, err := c.Write(append(targetHeader('e', 0), 'x')); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if !h.D.carriesSessions(harnessAgentID) {
				t.Fatal("an open session on the agent link is not counted")
			}
			_ = c.Close()
			waitUntil(t, func() bool { return !h.D.carriesSessions(harnessAgentID) }, func() string { return "an ended session still counted" })
		})
	}
}

// TestAgentLinkE2EE: E2EE vhost sessions (TLS ended at the agent) on each
// transport.
func TestAgentLinkE2EE(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("e2ee-body-"), 6000)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer backend.Close()
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			setup, err := agent.NewE2EESetup(harnessAgentID, "", "", slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			var addr string
			tr := &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only self-signed agent cert
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				},
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 2 * time.Minute}
			get := func() error {
				resp, err := client.Get("https://" + harnessAgentID + ".example/")
				if err != nil {
					return err
				}
				got, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if !bytes.Equal(got, body) {
					return fmt.Errorf("body of %d bytes, want %d", len(got), len(body))
				}
				return nil
			}
			linkedHarness(t, tc.transport, func() *tunnelHarness {
				h := startTunnelHarnessWith(t, "", setup, backend.URL, 0, relayCurrent, tc.ag)
				addr = h.RelayLn.Addr().String()
				tr.CloseIdleConnections()
				return h
			}, func(*tunnelHarness) error { return get() })
			tr.CloseIdleConnections() // the rest on the link
			for range 4 {
				if err := get(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestAgentLinkCutResetsVisitor: on each transport, a visitor downloading
// through the agent link when the link is lost reads a reset, never a
// clean end: a FIN would end its read at a fraction of the 1<<40 bytes it
// asked for, so the answer looks complete when it is not. link before
// v0.10.7 took a write into the lost link (a closed pipe without its
// cause; quic-go's connection errors, which are net.ErrClosed) for the
// agent's clean close. A download has no concurrent write to consume the
// reset, so the reset reaches the visitor's read on Linux too, where a
// socket error is delivered to one syscall only.
func TestAgentLinkCutResetsVisitor(t *testing.T) {
	t.Parallel()
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			h := startTunnelHarnessWith(t, startTarget(t), nil, "", 0, relayCurrent, tc.ag)
			var cut []io.Closer
			for i := range 20 {
				if err := echo(h, t, []byte("dial")); err != nil {
					t.Fatal(err)
				}
				// The download rides the link only once the cut connections
				// are gone and no session is left on it: one still listed
				// sends it to the frame streams, which no cut ends.
				waitUntil(t, func() bool {
					return slices.Equal(linkTransports(h), []string{tc.transport}) && linkSessions(h) == 0 && !linkHolds(h, cut)
				}, func() string {
					return fmt.Sprintf("run %d: agent link on %v with %d sessions, want %s, none, and the cut connections gone", i, linkTransports(h), linkSessions(h), tc.transport)
				})
				c := h.Dial(t)
				// The relay's reset can be lost: a kernel drops an RST that
				// arrives while the visitor's window is full (macOS, about one
				// in four here), and the visitor, only reading, waits on. A
				// keepalive probe then draws an RST from the relay's kernel; it
				// carries no data, so it never turns a FIN into a reset.
				if err := c.(*net.TCPConn).SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: time.Second, Interval: time.Second, Count: 9}); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write(targetHeader('d', 1<<40)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 64<<10)
				if _, err := io.ReadFull(c, buf[:1]); err != nil {
					t.Fatalf("run %d: no download before the cut: %v", i, err)
				}
				if i == 5 {
					// Another process may dial a port that was its own a
					// moment ago and is the harness's now.
					stranger := h.Dial(t)
					defer stranger.Close() //nolint:errcheck
					waitUntil(t, func() bool { return linkSessions(h) == 2 }, func() string { return "the stranger got no session" })
				}
				if linkSessions(h) == 0 {
					t.Fatalf("run %d: no session on the agent link, want the download", i)
				}
				for range i { // cut at another point of the download each run
					if _, err := io.ReadFull(c, buf); err != nil {
						t.Fatalf("run %d: download before the cut: %v", i, err)
					}
				}
				cut = cutLinks(h)
				_ = stalltest.SetReadDeadline(c, 10*time.Second)
				var err error
				for err == nil { // drain buffered bytes, then read the end
					_, err = c.Read(buf)
				}
				_ = c.Close()
				if err == io.EOF {
					t.Fatalf("run %d: the visitor read a clean end (its 1<<40-byte download complete) after the agent link was cut", i)
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("run %d: the visitor read neither an end nor a reset 10 s after the agent link was cut", i)
				}
			}
		})
	}
}

// linkedHarness is start's harness once its agent link is up on want (it is
// dialled when the relay first needs a session: first's). An agent dials the
// link once, within a few seconds, and otherwise stays on another transport
// or on its gRPC streams: a new one, if the machine stalled in that.
func linkedHarness(t *testing.T, want string, start func() *tunnelHarness, first func(*tunnelHarness) error) *tunnelHarness {
	t.Helper()
	var h *tunnelHarness
	if err := stalltest.Try(t, func() error {
		h = start()
		if err := first(h); err != nil {
			return err
		}
		return linkUp(h, want)
	}); err != nil {
		t.Fatal(err)
	}
	return h
}

// linkUp waits for h's agent link on want.
func linkUp(h *tunnelHarness, want string) error {
	for hang := stalltest.NewDeadline(30 * time.Second); !slices.Equal(linkTransports(h), []string{want}); time.Sleep(5 * time.Millisecond) { //realclock: real-socket smoke: the agent dials the link over TCP or QUIC
		if hang.Passed() {
			return fmt.Errorf("agent link on %v, want %s", linkTransports(h), want)
		}
	}
	return nil
}

var linkTransportAgents = []struct {
	transport string
	ag        harnessAgent
}{{"tcp", agentCurrent}, {"quic", agentQUIC}}

// linkTransports are the transports of the agent-link connections bound on
// the harness relay.
func linkTransports(h *tunnelHarness) []string {
	h.D.Link.Mu.Lock()
	defer h.D.Link.Mu.Unlock()
	var ts []string
	for _, m := range h.D.Link.Conns {
		for _, c := range m {
			ts = append(ts, c.Transport)
		}
	}
	slices.Sort(ts)
	return slices.Compact(ts)
}

// linkSessions is how many sessions are open on the harness relay's agent
// links.
func linkSessions(h *tunnelHarness) int {
	h.D.Link.Mu.Lock()
	defer h.D.Link.Mu.Unlock()
	n := 0
	for _, k := range h.D.Link.sessions {
		n += k
	}
	return n
}

// linkHolds reports whether the harness relay still lists one of cs as an
// agent-link connection.
func linkHolds(h *tunnelHarness, cs []io.Closer) bool {
	h.D.Link.Mu.Lock()
	defer h.D.Link.Mu.Unlock()
	for _, m := range h.D.Link.Conns {
		for _, c := range cs {
			if _, ok := m[c]; ok {
				return true
			}
		}
	}
	return false
}

// cutLinks closes the relay's side of every agent-link connection, as a
// lost link (a dead agent, an idle timeout) ends it, and returns them.
func cutLinks(h *tunnelHarness) []io.Closer {
	h.D.Link.Mu.Lock()
	var cs []io.Closer
	for _, m := range h.D.Link.Conns {
		for c := range m {
			cs = append(cs, c)
		}
	}
	h.D.Link.Mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
	return cs
}

// TestAgentLinkSilentEndsPrimary: on each transport, an agent-link
// connection that ends silent past its liveness timeout ends the primary
// stream it is bound to (its frame streams share the dead path), so the
// relay routes no session there; any other end of a link connection does
// not.
func TestAgentLinkSilentEndsPrimary(t *testing.T) {
	t.Parallel()
	// QUIC's idle timeout is not one: UDP is another path than the frame
	// streams' (spec/README.md finding 17); the unbound QUIC link no longer
	// vouches for the agent, whose heartbeats judge TCP again.
	for err, want := range map[error]bool{link.ErrDeadPeer: true, &quic.IdleTimeoutError{}: false, io.EOF: false, nil: false} {
		if linkSilent(err) != want {
			t.Errorf("linkSilent(%v) = %v, want %v", err, !want, want)
		}
	}
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			h := linkedHarness(t, tc.transport, func() *tunnelHarness {
				return startTunnelHarnessWith(t, startTarget(t), nil, "", 0, relayCurrent, tc.ag)
			}, func(h *tunnelHarness) error { return echo(h, t, []byte("dial")) })
			h.D.Mu.RLock()
			var token string
			for tk := range h.D.bound {
				token = tk
			}
			h.D.Mu.RUnlock()
			agentLinkObserver{l: h.D.Link}.ConnDown(link.Identity{Subject: token}, io.EOF)
			if h.Streams() == 0 {
				t.Fatal("a link connection's ordinary end ended the agent's primary")
			}
			if tc.transport != dataplane.AgentLinkTCP {
				return // its silence only unbinds it (quicPeer): nothing calls silent
			}
			h.D.Link.silent(token)
			waitUntil(t, func() bool {
				h.D.Mu.RLock()
				defer h.D.Mu.RUnlock()
				return h.D.bound[token] == nil
			}, func() string { return "the primary outlived its silent agent link" })
		})
	}
}
