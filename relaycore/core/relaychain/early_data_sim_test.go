// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaychain"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// ticketCache hands on each session ticket it takes.
type ticketCache struct {
	tls.ClientSessionCache
	got chan *tls.ClientSessionState
}

func (c ticketCache) Put(k string, s *tls.ClientSessionState) {
	c.ClientSessionCache.Put(k, s)
	select {
	case c.got <- s:
	default:
	}
}

// A relay takes no early data on its chaining address: another relay that
// comes back with a session ticket and sends at once gets a whole handshake
// first, its key checked in it (mutant early-data).
func TestChainTakesNoEarlyData(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		_, home, _ := ed25519.GenerateKey(rand.Reader)
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		pin := func(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }
		list := relaylist.List{CodeRelayDigits: 1, Relays: []relaylist.Relay{{ID: 1, Pin: pin(pub)}, {ID: 2, Pin: pin(home.Public().(ed25519.PublicKey))}}}
		pc := n.ListenUDP()
		defer pc.Close() //nolint:errcheck
		c, err := relaychain.New(relaychain.Config{Self: 2, Key: home, List: func() relaylist.List { return list }, RV: anonshare.NewRendezvous(anonshare.DefaultLimits, nil),
			PacketConn: pc, Addr: func(relaylist.Relay) string { return "" }})
		if err != nil {
			t.Fatal(err)
		}
		served := make(chan struct{})
		go func() { defer close(served); _ = c.Serve() }()
		defer func() { _ = c.Drain(t.Context()); <-served }()
		synctest.Wait()

		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		own := n.ListenUDP()
		defer own.Close() //nolint:errcheck
		tr := &quic.Transport{Conn: own}
		defer tr.Close() //nolint:errcheck
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		tickets := ticketCache{tls.NewLRUClientSessionCache(1), make(chan *tls.ClientSessionState, 8)}
		tc := &tls.Config{InsecureSkipVerify: true, ServerName: "relay", MinVersion: tls.VersionTLS13, NextProtos: []string{quiclink.ALPNEndAck}, //nolint:gosec // the test's own relay
			ClientSessionCache: tickets, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		for i := range 2 {
			q, err := tr.DialEarly(ctx, pc.LocalAddr(), tc, &quic.Config{AckFrequency: &quic.AckFrequency{AckElicitingThreshold: 1, ReorderingThreshold: 3}}) // without it the relay hangs up, ticket or not
			if err != nil {
				t.Fatal(err)
			}
			if s, err := q.OpenStream(); err == nil {
				_, _ = s.Write([]byte("a leg at once"))
			}
			select {
			case <-q.HandshakeComplete():
			case <-ctx.Done():
				t.Fatal("no handshake")
			}
			if q.ConnectionState().Used0RTT {
				t.Error("the relay took early data")
			}
			if i == 0 {
				select {
				case s := <-tickets.got: // the next connection comes back with it
					if _, st, err := s.ResumptionState(); err != nil || st.EarlyData {
						t.Errorf("the relay's ticket lets early data in (%v)", err)
					}
				case <-ctx.Done():
					t.Fatalf("no session ticket: nothing to send early with (%v)", context.Cause(q.Context()))
				}
			}
			_ = q.CloseWithError(0, "")
		}
	})
}
