// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// verdictHeld is the listener's end of a session whose second write, the
// verdict (the first is its TLS flight), waits a second; what the client
// sends after that write is dropped. The service then reads only what came
// before the client could have the verdict.
type verdictHeld struct {
	net.Conn
	in *io.PipeReader

	mu     sync.Mutex
	writes int
	shut   bool
}

func holdVerdict(s net.Conn) *verdictHeld {
	r, w := io.Pipe()
	h := &verdictHeld{Conn: s, in: r}
	got := make(chan []byte, 64)
	go func() { // reads on whoever waits: the pipe's reader may be in Write
		defer close(got)
		for {
			b := make([]byte, 4<<10)
			n, err := s.Read(b)
			h.mu.Lock()
			shut := h.shut
			h.mu.Unlock()
			if n > 0 && !shut {
				got <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		for b := range got {
			_, _ = w.Write(b)
		}
		_ = w.Close()
	}()
	return h
}

func (h *verdictHeld) Read(p []byte) (int, error) { return h.in.Read(p) }

func (h *verdictHeld) Write(p []byte) (int, error) {
	h.mu.Lock()
	h.writes++
	verdict := h.writes == 2
	h.mu.Unlock()
	if verdict {
		bubbleWait(time.Second)
		h.mu.Lock()
		h.shut = true
		h.mu.Unlock()
	}
	return h.Conn.Write(p)
}

// firstModes runs f for a session that runs relayed and for one framed for
// direct paths.
func firstModes(t *testing.T, f func(t *testing.T, l *nf1.Listener, mode DirectMode, ctx context.Context)) {
	for name, mode := range map[string]DirectMode{"relayed": DirectOff, "framed": DirectOn} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l, _, err := nf1.Mint("relay.example:443")
				if err == nil && mode == DirectOn {
					l, err = l.WithDirect()
				}
				if err != nil {
					t.Fatal(err)
				}
				udp := simnet.NewDatagrams(1, simnet.DatagramFaults{})
				f(t, l, mode, relaydial.WithUDP(t.Context(), func() net.PacketConn { return udp.Listen("198.51.100.2:40001") }))
			})
		})
	}
}

// TestNF1FirstBytesGoWithTheProof: a dial's First is at the listener
// before the client has its verdict (relay spec/FirstWords.tla), and the
// service reads it once the session is admitted; the dial returns only
// with the verdict.
func TestNF1FirstBytesGoWithTheProof(t *testing.T) {
	t.Parallel()
	first := bytes.Repeat([]byte("id"), 16)
	firstModes(t, func(t *testing.T, l *nf1.Listener, mode DirectMode, ctx context.Context) {
		took := make(chan []byte, 1)
		var again atomic.Int32 // re-attaches
		cfg, _, _ := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck
			if o.GetNf1Reattach() {
				again.Add(1)
			}
			if o.GetNf1Control() || o.GetNf1Reattach() {
				<-s.Done()
				return
			}
			if err := l.WriteAnswer(s); err != nil {
				t.Error(err)
				return
			}
			tc, _, err := l.AdmitKind(context.Background(), holdVerdict(s))
			if err != nil {
				t.Errorf("admit: %v", err)
				return
			}
			var c io.Reader = tc
			if mode == DirectOn {
				c = pathswitch.Server(tlsStream{tc}, agent.PathRelayed, pathswitch.Config{})
			}
			got := make([]byte, len(first))
			n, _ := io.ReadFull(c, got)
			took <- got[:n]
			<-s.Done()
		})
		d := dialer(t, cfg)
		at := time.Now()
		c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: mode, First: first})
		if err != nil {
			t.Fatal(err)
		}
		if since := time.Since(at); since < time.Second {
			t.Errorf("the dial returned after %v, before the verdict", since)
		}
		select {
		case got := <-took:
			if !bytes.Equal(got, first) {
				t.Errorf("the service read %q, want %q", got, first)
			}
		case <-t.Context().Done():
		case <-bubbleAfter(5 * time.Second):
			t.Error("the first bytes were not at the listener before its verdict")
		}
		_ = c.Reset()
		// This listener never hears the reset (verdictHeld), so a framed
		// session opens one more stream to say it (link pathswitch's
		// OnStreamEnd): a re-attach, not a second receiver to admit. Closing
		// the Dialer at once let it through only now and then.
		bubbleWait(2 * time.Second)
		if n := again.Load(); mode == DirectOn && n != 1 {
			t.Errorf("%d re-attaches after the unheard reset, want 1", n)
		}
		_ = d.Close()
		bubbleWait(time.Minute)
	})
}

// TestNF1RefusedFirstBytes: a listener that refuses the proof ends the
// session with no verdict and the first bytes unread behind it: the dial
// says the secret was refused (never a cut to dial again after), and
// nothing of the session is left.
func TestNF1RefusedFirstBytes(t *testing.T) {
	t.Parallel()
	firstModes(t, func(t *testing.T, l *nf1.Listener, mode DirectMode, ctx context.Context) {
		cfg, _, open := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck // the refusal: the stream's end with no verdict
			if o.GetNf1Control() {
				<-s.Done()
				return
			}
			if err := l.WriteAnswer(s); err != nil {
				t.Error(err)
				return
			}
			tc := tls.Server(s, &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
				Certificates: []tls.Certificate{l.Certificate()}, NextProtos: []string{nf1.ALPNFramed}})
			if _, err := io.ReadFull(tc, make([]byte, capaddr.ProofSize)); err != nil {
				t.Error(err)
			}
			bubbleWait(100 * time.Millisecond) // the first bytes are in, unread
		})
		d := dialer(t, cfg)
		c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: mode, First: make([]byte, 32)})
		if !errors.Is(err, capaddr.ErrProof) {
			if c != nil {
				_ = c.Reset()
			}
			t.Fatalf("dial: %v, want capaddr.ErrProof", err)
		}
		wantCode(t, "refused proof", err, CodeE2EEClientRefused, "")
		bubbleWait(muxDrain + time.Second)
		synctest.Wait()
		if n := open.Load(); n != 0 {
			t.Errorf("%d data connections are left at the relay", n)
		}
		_ = d.Close()
		bubbleWait(time.Minute)
	})
}

// bubbleAfter is closed d later on the bubble's clock.
func bubbleAfter(d time.Duration) <-chan struct{} {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	go func() { <-ctx.Done(); cancel() }()
	return ctx.Done()
}
