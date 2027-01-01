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
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/quic-go"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// TestQUICSlowSourceThenBulk: a QUIC session whose source has little to
// send for its first six round trips (32 KiB each) and then all it can
// carries the 16 MiB after them in 1.6 s on a clean path of 150 ms, and
// in 3 to 4 s (5.0 s once in 1,000 runs) on one that loses 3 %. A sender
// held back by its source has not found the path's bandwidth. quic-go's BBR
// leaves STARTUP at its source's rate, 0.2 MB/s, and must start it again
// when the bulk comes; one that did not took 11 to 15 s.
// The clean case forces it, with no randomness; the 3 % case's limit
// only tells a ramp from a crawl. The relay's leg to a dialer is such a
// sender whenever the leg that feeds it loses a datagram and its
// retransmission early, and so is one that loses packets of its own in its
// first round trips, on a poor Wi-Fi.
func TestQUICSlowSourceThenBulk(t *testing.T) {
	t.Parallel()
	const (
		rounds  = 6
		aRound  = 32 << 10
		every   = 5 * time.Millisecond
		trickle = rounds * aRound
		bulk    = 16 << 20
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
		loss  float64
		limit time.Duration
	}{{"clean", 0, 4 * time.Second}, {"3pct", 0.03, 10 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				router := anonrelaytest.NewLossRouter(1, 0, legRTT/2)
				transport := func(ip net.IP) *quic.Transport {
					pc := qsimnet.NewBlockingSimConn(&net.UDPAddr{IP: ip.To4(), Port: 443}, router)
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
				// The receiver's windows are an nf1 data connection's.
				receiver := node(quiclink.Config{Transport: transport(net.IPv4(10, 1, 0, 1)), TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
					ServedPeer: func(*quic.Conn) (string, error) { return "sender", nil }, Window: 1 << 20, MaxWindow: 16 << 20})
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
				tr := transport(net.IPv4(10, 2, 0, 1))
				sender := node(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
					return tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(10, 1, 0, 1).To4(), Port: 443},
						&tls.Config{InsecureSkipVerify: true, NextProtos: []string{quiclink.ALPNEndAck}}, qc) //nolint:gosec // test-only self-signed cert
				}})
				s, err := sender.Open(t.Context(), "receiver", nil)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close() //nolint:errcheck
				router.SetLoss(tc.loss)
				tick := time.NewTicker(every)
				defer tick.Stop()
				const ticks = int(rounds * legRTT / every)
				for range ticks {
					if _, err := s.Write(make([]byte, trickle/ticks)); err != nil {
						t.Fatal(err)
					}
					<-tick.C
				}
				start := time.Now()
				if _, err := s.Write(make([]byte, bulk)); err != nil {
					t.Fatal(err)
				}
				if err := s.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				e := <-got
				if want := int64(trickle/ticks*ticks + bulk); e.err != nil || e.n != want {
					t.Fatalf("read %d of %d bytes: %v", e.n, want, e.err)
				}
				took := e.at.Sub(start)
				t.Logf("16 MiB in %v", took)
				if took > tc.limit {
					t.Errorf("16 MiB after a slow start of the source took %v, want at most %v", took, tc.limit)
				}
			})
		})
	}
}
