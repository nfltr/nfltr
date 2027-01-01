// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestFirstLoginRefusedIsNotRetried: a relay that refuses this machine's
// login is asked once, however many retries the caller allows.
func TestFirstLoginRefusedIsNotRetried(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var asked atomic.Int32
		s := &scriptedRelay{drop: make(chan struct{}), admit: func(int32) error { asked.Add(1); return status.Error(codes.Unauthenticated, "unknown credential") }}
		n := &relayNet{}
		t.Cleanup(startMemRelay(n, s))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "refused", Retries: 100})
		err := a.Connect(ctx)
		if err == nil {
			select {
			case <-a.Done():
				err = a.Err()
			case <-bubbleAfter(10 * time.Minute):
			}
		}
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("Connect and Err: %v, want the refusal", err)
		}
		bubbleSleep(10 * time.Minute)
		if n := asked.Load(); n != 1 {
			t.Errorf("the relay was asked %d times, want once", n)
		}
	})
}

// TestDirectAddressesWaitForAdmission: neither end tells its addresses
// before it knows the other: not the agent to a machine of another
// organisation, not the client to an agent of one.
func TestDirectAddressesWaitForAdmission(t *testing.T) {
	t.Parallel()
	ask := func(t *testing.T, c net.Conn) []byte {
		t.Helper()
		_ = json.NewEncoder(c).Encode(directRequest{Service: "blob"})
		got, _ := io.ReadAll(c)
		return got
	}
	for _, admitted := range []bool{true, false} {
		t.Run(map[bool]string{true: "agent, a client it admits", false: "agent, a stranger"}[admitted], func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				c, err := r.open(t, DirectServiceName)
				if err != nil {
					t.Fatal(err)
				}
				cfg := r.d.controlTLS("web", "web")
				if !admitted {
					stranger := newTestOrg(t).machine(t, "laptop", []string{"db"}, time.Hour, false)
					cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &stranger, nil }
				}
				tc := tls.Client(c, cfg)
				defer tc.Close() //nolint:errcheck
				_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
				if got := ask(t, tc); bytes.Contains(got, []byte("candidates")) != admitted {
					t.Errorf("the agent said %q", got)
				}
			})
		})
	}
	t.Run("client, an agent of another organisation", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settleAtEnd(t)
			r := newDirectRig(t, DirectOn, rigMem)
			_, _, events := r.session(t)
			<-events // its candidates are known
			stranger := newTestOrg(t).machine(t, "web", nil, time.Hour, false)
			c, s := memPipe(t)
			said := make(chan []byte, 1)
			go func() {
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{stranger}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13})
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				got, _ := io.ReadAll(tc)
				said <- got
			}()
			r.d.cfg.Relayed = func(context.Context, string) (net.Conn, error) { return s, nil }
			p := r.d.pair("web", "web")
			if tc, err := r.d.control(t.Context(), p); err == nil {
				t.Errorf("a control session with an agent of another organisation: %v", tc.RemoteAddr())
			}
			_ = s.Close()
			if got := <-said; len(got) > 0 {
				t.Errorf("the client said %q", got)
			}
		})
	})
}

// TestDirectCloseIsBounded: a client's Close returns within 3 s though its
// agent is gone, a session is still open and its context is over; the agent's
// within the grace of a session's end though its client is.
func TestDirectCloseIsBounded(t *testing.T) {
	t.Parallel()
	for _, end := range []string{"client", "agent"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, wc, _ := wayRig(t, 0)
				_, tc, events := r.session(t)
				untilPath(t, events, PathDirect, 10*time.Second)
				sayHi(t, tc)
				wc.deaf.Store(true)
				wc.mute.Store(true)
				go func() { _, _ = tc.Write(make([]byte, 1<<20)) }()
				over, cancel := context.WithCancel(t.Context())
				cancel()
				start, bound := time.Now(), 3*time.Second
				if end == "client" {
					r.d.stopPunch()
					_ = r.d.Close()
				} else {
					bound = directCutGrace + time.Second
					r.l.targets.services.Close(over)
				}
				if took := time.Since(start); took > bound {
					t.Errorf("Close took %v", took)
				}
			})
		})
	}
}

// v6OnlyConn is a socket of a machine with IPv6 alone (a mobile network's,
// with a NAT64), whose peer has IPv4 alone: nothing it sends to an IPv4
// address leaves, and nothing of the peer's reaches it.
type v6OnlyConn struct{ net.PacketConn }

func (c v6OnlyConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if ua, ok := a.(*net.UDPAddr); ok && ua.IP.To4() != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: a, Err: syscall.ENETUNREACH}
	}
	return len(b), nil
}

func (c v6OnlyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		if n, a, err := c.PacketConn.ReadFrom(b); err != nil {
			return n, a, err
		}
	}
}

// TestDirectFromAnIPv6OnlyNetwork: a machine behind a NAT64 cannot send to
// the IPv4 addresses of a peer that has no other: the session stays on the
// relay, which the name server's answer (DNS64) reaches, and nothing breaks.
// No address is made up from the network's prefix.
func TestDirectFromAnIPv6OnlyNetwork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _ := newWordRig(t, func(h *memHost) net.PacketConn { return v6OnlyConn{h.listen(t)} })
		v4 := r.d.ep
		v4.hosts = slices.DeleteFunc(v4.hostCandidates(), func(a netip.AddrPort) bool { return a.Addr().Is6() })
		_, tc, events := r.session(t)
		e := nextPath(t, events, time.Minute)
		if e.Path != PathRelayed || !strings.HasPrefix(e.Reason, "no_") {
			t.Errorf("the path: %+v, want the relay", e)
		}
		sayHi(t, tc)
	})
}
