// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayleg

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// sleepyRadio is a Wi-Fi path to a phone whose radio sleeps for asleep of
// every period: nothing crosses then, either way. The access point holds at
// most queue packets for the phone and drops the rest; awake, the air
// carries rate bytes a second toward the phone.
type sleepyRadio struct {
	phone         string // the phone's address
	rate          float64
	delay         time.Duration // one way
	period, sleep time.Duration
	queue         int

	mu      sync.Mutex
	start   time.Time
	nodes   map[string]qsimnet.PacketReceiver
	free    time.Time            // the air toward the phone is taken until
	last    map[string]time.Time // each end's last arrival: the path keeps order
	waiting int
	sent    int
	dropped int
}

func (r *sleepyRadio) AddNode(a net.Addr, to qsimnet.PacketReceiver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodes[a.String()] = to
}

// awake is the first moment at or after t the radio is on.
func (r *sleepyRadio) awake(t time.Time) time.Time {
	if in := t.Sub(r.start) % r.period; in < r.sleep {
		return t.Add(r.sleep - in)
	}
	return t
}

func (r *sleepyRadio) SendPacket(p qsimnet.Packet) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	to, now := p.To.String(), time.Now()
	at := now
	down := to == r.phone
	if down {
		r.sent++
		if r.waiting >= r.queue {
			r.dropped++
			return nil
		}
		r.waiting++
		if r.free.After(at) {
			at = r.free
		}
		at = r.awake(at).Add(time.Duration(float64(len(p.Data)) / r.rate * float64(time.Second)))
		r.free = at
	} else {
		at = r.awake(at)
	}
	left := at
	at = at.Add(r.delay)
	if l := r.last[to]; !at.After(l) {
		at = l.Add(time.Nanosecond)
	}
	r.last[to] = at
	node := r.nodes[to]
	if down {
		time.AfterFunc(left.Sub(now), func() {
			r.mu.Lock()
			r.waiting--
			r.mu.Unlock()
		})
	}
	time.AfterFunc(at.Sub(now), func() { node.RecvPacket(p) })
	return nil
}

// TestQUICFillsASleepyRadio: a phone whose Wi-Fi saves power sleeps for
// 36 ms of about every 100 ms, and what is sent meanwhile overflows a
// shallow queue at the access point. A QUIC session still carries at least
// 80 % of what the air can while the radio is awake: those drops say
// nothing of the air's rate, and a sender that slows down for each of them
// leaves the air idle after the sleep (NewReno carries about half at 24).
func TestQUICFillsASleepyRadio(t *testing.T) {
	t.Parallel()
	const (
		size   = 24 << 20
		rate   = 35e6 // bytes a second, awake
		period = 100 * time.Millisecond
		sleep  = 36 * time.Millisecond
		want   = 0.8
	)
	pub, key, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1)} // the client checks nothing of it
	der, err := x509.CreateCertificate(crand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	for _, tc := range []struct {
		name  string
		queue int
	}{{"queue24", 24}, {"queue48", 48}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				phone, host := &net.UDPAddr{IP: net.IPv4(10, 1, 0, 1).To4(), Port: 443}, &net.UDPAddr{IP: net.IPv4(10, 2, 0, 1).To4(), Port: 443}
				radio := &sleepyRadio{phone: phone.String(), rate: rate, delay: 1500 * time.Microsecond, period: period, sleep: sleep, queue: tc.queue,
					start: time.Now(), nodes: map[string]qsimnet.PacketReceiver{}, last: map[string]time.Time{}}
				transport := func(a *net.UDPAddr) *quic.Transport {
					pc := qsimnet.NewBlockingSimConn(a, radio)
					tr := &quic.Transport{Conn: pc}
					t.Cleanup(func() {
						_ = tr.Close()
						_ = pc.Close()
					})
					return tr
				}
				node := func(cfg quiclink.Config) *quiclink.Node {
					n, err := quiclink.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						done, cancel := context.WithCancel(context.Background())
						cancel()
						_ = n.Drain(done)
					})
					return n
				}
				// The windows are a direct path's.
				receiver := node(quiclink.Config{Transport: transport(phone), TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
					ServedPeer: func(*quic.Conn) (string, error) { return "sender", nil }, Window: 16 << 20, MaxWindow: 64 << 20})
				type end struct {
					n   int64
					err error
					at  time.Time
				}
				got := make(chan end, 1)
				go func() {
					_ = receiver.Serve(func(_ string, _ []byte, s peerlink.Session) {
						n, err := io.Copy(io.Discard, s)
						got <- end{n, err, time.Now()}
						_ = s.Close()
					})
				}()
				tr := transport(host)
				sender := node(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
					return tr.Dial(ctx, phone, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{quiclink.ALPNEndAck}}, qc) //nolint:gosec // test-only self-signed cert
				}})
				s, err := sender.Open(t.Context(), "phone", nil)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close() //nolint:errcheck
				begin := time.Now()
				if _, err := s.Write(make([]byte, size)); err != nil {
					t.Fatal(err)
				}
				if err := s.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				e := <-got
				if e.err != nil || e.n != size {
					t.Fatalf("read %d of %d bytes: %v", e.n, size, e.err)
				}
				radio.mu.Lock()
				sent, dropped := radio.sent, radio.dropped
				radio.mu.Unlock()
				air := rate * float64(period-sleep) / float64(period)
				goodput := size / e.at.Sub(begin).Seconds()
				t.Logf("%.1f MB/s, %.0f %% of the awake air's; %d of %d packets dropped", goodput/1e6, 100*goodput/air, dropped, sent)
				if dropped == 0 {
					t.Error("the queue dropped nothing: the sleeps did not overflow it, so this run shows nothing")
				}
				if goodput < want*air {
					t.Errorf("goodput %.1f MB/s, want at least %.0f %% of the awake air's %.1f", goodput/1e6, 100*want, air/1e6)
				}
			})
		})
	}
}
