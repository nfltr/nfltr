// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// keptTarget is a session's service in memory: its dials, and what came.
type keptTarget struct {
	dials atomic.Int64
	mu    sync.Mutex
	came  []byte
}

func (k *keptTarget) dial(context.Context, string, string) (net.Conn, error) {
	k.dials.Add(1)
	c, s := net.Pipe()
	go func() {
		b := make([]byte, 1<<10)
		for {
			n, err := s.Read(b)
			k.mu.Lock()
			k.came = append(k.came, b[:n]...)
			k.mu.Unlock()
			if err != nil {
				_ = s.Close()
				return
			}
		}
	}()
	return c, nil
}

func (k *keptTarget) got() string { k.mu.Lock(); defer k.mu.Unlock(); return string(k.came) }

// A client's bytes right behind its half of the handshake, which carries its
// certificate, reach the service only once that certificate is checked: of a
// refused client neither they nor a dial do (mutant dial-unproven).
func TestBytesBehindAnUncheckedCertificate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := new(keptTarget)
		l, o, _ := orgTunnel(t, memTargetAddr)
		l.targets.dial = k.dial
		revoked := o.machine(t, "gone", []string{"db"}, time.Hour, false)
		l.targets.org.(*fakeOrg).change(revoked.Leaf)
		for name, cert := range map[string]tls.Certificate{
			"outside the rule's groups": o.machine(t, "other", []string{"web"}, time.Hour, false),
			"revoked":                   revoked,
			"self-signed":               o.machine(t, "cli", []string{"db"}, time.Hour, true),
		} {
			s, c := memSessionPair(t)
			h, err := dataplane.OpenHeader(&pb.TCPData{TargetAddr: "localhost:1", E2Ee: true, Answer: true})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); l.accept("", h, s) }()
			if a, err := dataplane.ReadAnswer(c); err != nil || a.GetReason() != 0 {
				t.Fatalf("%s: answer %v, %v", name, a, err)
			}
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: o.pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cert}}
			BindServiceTLS(cfg, MachineALPN("web", "localhost:1"))
			tc := tls.Client(c, cfg)
			if err := tc.Handshake(); err != nil { // TLS 1.3: the client's part is done before the server saw its certificate
				t.Fatalf("%s: %v", name, err)
			}
			_, _ = tc.Write([]byte("DROP TABLE"))
			if n, err := io.Copy(io.Discard, tc); err == nil || n != 0 {
				t.Errorf("%s: read %d bytes, %v: want refused", name, n, err)
			}
			_ = c.Close()
			<-done
			synctest.Wait()
			if n, got := k.dials.Load(), k.got(); n != 0 || got != "" {
				t.Errorf("%s: the service was dialled %d times and read %q", name, n, got)
			}
		}
	})
}

// No listener of a direct path gives a client what early data needs: a
// session ticket (mutants direct-tickets-on, nf1-direct-tickets-on).
func TestDirectListenersTakeNoEarlyData(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	name := nf1SNI([]byte("the session's key"))
	d := &directServer{logger: slog.New(slog.DiscardHandler), sessions: map[*directSession]struct{}{{nf1: l, sni: name}: {}}}
	of, err := d.nf1ListenTLS(&tls.ClientHelloInfo{ServerName: name})
	if err != nil || of == nil {
		t.Fatal(of, err)
	}
	for which, cfg := range map[string]*tls.Config{"organisation": d.listenTLS(), "address": of, "re-attach": nf1ReattachTLS(l)} {
		if !cfg.SessionTicketsDisabled {
			t.Errorf("%s: session tickets on", which)
		}
	}
}
