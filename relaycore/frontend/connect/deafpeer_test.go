// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// deafConn is a client's end that, once deaf, reads nothing more; what it
// writes still goes out.
type deafConn struct {
	net.Conn
	deaf   atomic.Bool
	closed chan struct{}
}

func (c *deafConn) Read(b []byte) (int, error) {
	if c.deaf.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Read(b)
}

// TestAClientThatStopsReadingIsCut: a client opens two sessions, asks for
// much, stops reading and stays alive (its link still pings). The end of
// its credential and the relay's drain close its connection within their
// bound all the same.
func TestAClientThatStopsReadingIsCut(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		end   func(relay *dataplane.Mux, open *sessionSet)
		bound time.Duration
	}{
		{"revoked", func(relay *dataplane.Mux, open *sessionSet) { endData(relay, open, identity.ErrRevoked) }, endFlush},
		{"drained", func(relay *dataplane.Mux, _ *sessionSet) {
			var c Clients
			defer c.add(relay)()
			c.Drain(time.Now().Add(5 * time.Second))
		}, 7 * time.Second}, // the deadline, and link's two seconds for the aborts
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, sc := net.Pipe()
				nc := &deafConn{Conn: a, closed: make(chan struct{})}
				var open sessionSet
				accepted := make(chan *dataplane.Session, 2)
				ready := make(chan *dataplane.Mux, 1)
				served := make(chan struct{})
				go func() {
					defer close(served)
					if _, err := http.ReadRequest(bufio.NewReader(sc)); err != nil {
						ready <- nil
						return
					}
					relay, err := dataplane.Accept(t.Context(), sc, 1<<20, "allow")
					if err != nil {
						ready <- nil
						return
					}
					ready <- relay
					_ = relay.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
						open.add(s)
						accepted <- s
					})
				}()
				m, _, err := dataplane.Upgrade(t.Context(), nc, "relay", "k", 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				relay := <-ready
				if relay == nil {
					t.Fatal("the relay's side did not accept")
				}
				go func() { _ = m.Serve(nil) }()
				for range 2 {
					s, err := m.Open(&pb.TCPData{AgentId: "a", TargetAddr: "22"})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := io.WriteString(s, "much"); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				nc.deaf.Store(true)
				for range 2 {
					s := <-accepted
					go func() { _, _ = s.Write(make([]byte, 8<<20)) }()
				}
				synctest.Wait()

				start := time.Now()
				ended := make(chan struct{})
				go func() { tc.end(relay, &open); close(ended) }()
				ctx, cancel := context.WithTimeout(context.Background(), tc.bound+time.Millisecond)
				defer cancel()
				for what, ch := range map[string]<-chan struct{}{"the connection": served, "its end": ended} {
					select {
					case <-ch:
					case <-ctx.Done():
						t.Errorf("%s still waits %v on", what, time.Since(start))
					}
				}
				_ = relay.Close()
				close(nc.closed)
				_ = m.Close()
				<-ended
			})
		})
	}
}
