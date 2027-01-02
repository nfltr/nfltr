// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// dialCount counts the QUIC dials a socket made: runs of datagrams with
// more than 4 s between them (a dial's own resends are closer).
type dialCount struct {
	net.PacketConn
	mu   sync.Mutex
	last time.Time
	n    int
}

func (c *dialCount) WriteTo(b []byte, to net.Addr) (int, error) {
	c.mu.Lock()
	if time.Since(c.last) > 4*time.Second {
		c.n++
	}
	c.last = time.Now()
	c.mu.Unlock()
	return c.PacketConn.WriteTo(b, to)
}

func (c *dialCount) dials() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// againLink runs a share's (or another agent's) link whose UDP is blocked
// from the start, and returns the relay, the agent's socket and its park.
func againLink(t *testing.T, share bool) (*fakeLinkRelay, *dialCount, *linkPark) {
	t.Helper()
	r := newFakeLinkRelayALPNs(t, []string{dataplane.AgentLinkALPN})
	d := r.dialer(TransportAuto)
	pc := &dialCount{PacketConn: r.udp.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(nextLinkPort())))}
	tr := &quic.Transport{Conn: pc}
	d.QUIC.Transport = tr
	d.share = share
	r.udp.SetDown(true)
	ctx, cancel := context.WithCancel(context.Background())
	d.park = newLinkPark(ctx)
	ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.New(slog.DiscardHandler)}
	l, node := dialAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port, Shared: share}, nil, slog.New(slog.DiscardHandler))
	if node == nil {
		t.Fatal("the link did not come up on TCP")
	}
	served := make(chan struct{})
	go func() { defer close(served); l.serve(node, ls.accept) }()
	t.Cleanup(func() { drainNow(node); <-served; cancel(); _ = tr.Close() })
	return r, pc, d.park
}

// TestShareLinkGoesBackToQUIC: a share's agent link that settled on TCP
// binds a QUIC connection beside it within 10 s of the network letting it
// through, and forgets the network's failure; a QUIC connection that dies is
// one no more, and is dialled again; the TCP connection stays all along.
func TestShareLinkGoesBackToQUIC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r, _, park := againLink(t, true)
		bubbleSleep(34 * time.Second)
		if park.quic.Load() != 0 || r.quicBound.Load() != 0 {
			t.Fatal("QUIC is up with UDP blocked")
		}
		for i := int32(1); i <= 2; i++ {
			r.udp.SetDown(false)
			bubbleSleep(11 * time.Second)
			if park.quic.Load() != 1 || r.quicBound.Load() != i {
				t.Fatalf("11 s after UDP passed (time %d): %d QUIC up, %d connections bound", i, park.quic.Load(), r.quicBound.Load())
			}
			if quicfirst.FailedRecently(&r.udpFailures, quicfirst.NetworkKey("127.0.0.1", r.udpAddr.Port)) {
				t.Error("the network is still remembered as one without QUIC")
			}
			r.udp.SetDown(true)
			bubbleSleep(12 * time.Second)
			if park.quic.Load() != 0 {
				t.Fatal("the QUIC connection is up 12 s after its path died")
			}
		}
		if n := r.accepted.Load(); n != 3 {
			t.Errorf("the relay took %d connections, want TCP's one and QUIC's two", n)
		}
	})
}

// TestShareLinkTriesAreBounded: a network that blocks UDP for good sees the
// link's first QUIC dial and 40 more (the first of them overlaps it: one
// run of datagrams), however long the share, and one whose agent serves no
// share only the first.
func TestShareLinkTriesAreBounded(t *testing.T) {
	t.Parallel()
	for share, want := range map[bool]int{true: 40, false: 1} {
		most := 45 * time.Minute // the 40 take 33, one more would come within 65 s
		if !share {
			most = 5 * time.Minute // a second would come within 10 s
		}
		t.Run("share "+strconv.FormatBool(share), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				_, pc, _ := againLink(t, share)
				bubbleSleep(most)
				if n := pc.dials(); n != want {
					t.Errorf("%d QUIC dials in %v, want %d", n, most, want)
				}
			})
		})
	}
}

// frameStream is a ConnectTCP stream that keeps what is sent on it.
type frameStream struct {
	tcpStream
	sent chan *pb.TCPData
}

func (s frameStream) Send(f *pb.TCPData) error { s.sent <- f; return nil }

// A session that ends for another connection takes its queued data with it:
// on a slow stream its end otherwise waited behind megabytes that its client
// asks for again anyway. Another session's data, and that of a session cut
// for another reason, is sent as it was.
func TestLeftSessionsQueuedDataIsNotSent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		abort *link.Abort
		want  []string
	}{
		{"left", leftLegAbort, []string{"other", "end"}},
		{"revoked", revokedAbort, []string{"one", "other", "two", "end"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tt := &tcpTunnel{
				stream:   frameStream{sent: make(chan *pb.TCPData, 8)},
				logger:   slog.New(slog.DiscardHandler),
				sendCh:   make(chan *pb.TCPData, 8),
				stop:     make(chan struct{}),
				sendDone: make(chan struct{}),
				sessions: map[string]*bytequeue.Queue{},
			}
			s := newSessionConn(tt, "s1", tt.openSession("s1"))
			other := newSessionConn(tt, "s2", tt.openSession("s2"))
			for _, w := range []struct {
				c *sessionConn
				b string
			}{{s, "one"}, {other, "other"}, {s, "two"}} {
				if _, err := w.c.Write([]byte(w.b)); err != nil {
					t.Fatal(err)
				}
			}
			_ = s.AbortWith(c.abort)
			go tt.runSender()
			for _, want := range c.want {
				f := <-tt.stream.(frameStream).sent
				got := string(f.GetData())
				if f.GetClose() && f.GetAbort() && f.GetSessionId() == "s1" {
					got = "end"
				}
				if got != want {
					t.Fatalf("the stream got %v, want %q", f, want)
				}
			}
			close(tt.stop)
			<-tt.sendDone
			tt.left.Range(func(id, _ any) bool { t.Fatalf("%v is still marked after its end was sent", id); return false })
		})
	}
}

// TestLinkSendsAtANetworkChange: a link's QUIC connection sends at once when
// the host's network changed, so that the relay learns the address it goes on
// from; with nothing to send it said so only with its next keepalive, and a
// session opened for the agent meanwhile went to the old address. The
// connection and the relay's side of it stay.
func TestLinkSendsAtANetworkChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r, pc, park := againLink(t, true)
		r.udp.SetDown(false)
		bubbleSleep(11 * time.Second)
		if park.quic.Load() != 1 {
			t.Fatal("no QUIC connection is up")
		}
		sent := func() time.Time {
			synctest.Wait()
			pc.mu.Lock()
			defer pc.mu.Unlock()
			return pc.last
		}
		for time.Since(sent()) < time.Second { // between two keepalives
			bubbleSleep(500 * time.Millisecond)
		}
		park.touch()
		if d := time.Since(sent()); d != 0 {
			t.Errorf("nothing was sent at the change; the last packet is %v old", d)
		}
		n := r.accepted.Load()
		bubbleSleep(time.Minute)
		if park.quic.Load() != 1 || r.accepted.Load() != n {
			t.Errorf("a minute later: %d QUIC connections up, the relay took %d more", park.quic.Load(), r.accepted.Load()-n)
		}
	})
	(*linkPark)(nil).touch() // an agent with no link
}
