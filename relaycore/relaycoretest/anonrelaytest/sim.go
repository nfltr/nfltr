// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonrelaytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// NewSim is New on n instead of loopback TLS: the relay listens at host
// (a name, "r1.sim") in plain HTTP, every fault knob of Relay works, and
// a client reaches it through n (Client, or n.HTTPClient with URL as its
// Base). now is NewAt's (nil: the bubble's time.Now). Call it inside the
// synctest bubble; the test's cleanup stops it.
func NewSim(t testing.TB, n *memnettest.Net, host string, lim anonshare.Limits, now func() time.Time) *Relay {
	return newSim(t, n, host, lim, now, false)
}

// NewSimTLS is NewSim serving HTTPS at host:443 with the
// certificate every sim relay shares (Pin), so the relay proves its
// identity key (ID) on each connection as over loopback TLS: a client that pins it (a signed relay
// list's Pin) reaches it through n with a TLS client pinning Pin (Client).
func NewSimTLS(t testing.TB, n *memnettest.Net, host string, lim anonshare.Limits, now func() time.Time) *Relay {
	return newSim(t, n, host, lim, now, true)
}

func newSim(t testing.TB, n *memnettest.Net, host string, lim anonshare.Limits, now func() time.Time, withTLS bool) *Relay {
	_, id, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &Relay{RV: anonshare.NewRendezvous(lim, now), lim: lim, now: now, conns: map[net.Conn]bool{}, ID: id}
	addr := host + ":80"
	if withTLS {
		addr = host + ":443"
	}
	l, err := n.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	il, err := n.Listen(host + "-inner:80")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: anonshare.Prove(id, http.HandlerFunc(f.serve)), ReadHeaderTimeout: time.Minute}
	inner := &http.Server{Handler: http.HandlerFunc(f.serveCarrier), ReadHeaderTimeout: time.Minute}
	f.Host, f.URL, f.net = addr, "http://"+addr, n
	f.client = n.HTTPClient()
	sl := l
	if withTLS {
		cert, err := simCert()
		if err != nil {
			t.Fatal(err)
		}
		f.URL, f.Pin = "https://"+addr, relaytrust.Fingerprint(cert.Certificate[0])
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		sl = tls.NewListener(l, srv.TLSConfig)
		tr := relaytrust.Transport(f.Pin).(*http.Transport).Clone()
		tr.DialContext, tr.DisableKeepAlives = n.Dial, true
		f.client = &http.Client{Transport: tr}
	}
	go func() { _ = srv.Serve(sl) }()
	go func() { _ = inner.Serve(il) }()
	f.dialInner = func(ctx context.Context) (net.Conn, error) { return n.Dial(ctx, "tcp", host+"-inner:80") }
	f.drop = func() { memnettest.Drop(l); memnettest.Drop(il) }
	f.stop = func() { _ = srv.Close(); memnettest.Drop(l) }
	t.Cleanup(func() {
		_ = srv.Close()
		_ = inner.Close()
		f.dropAll()
		// as the relay's own sweeps would: every session left ends, so
		// no carrier goroutine outlives the bubble
		time.Sleep(3 * anonshare.Abandon)
		f.rv().Sweep()
	})
	return f
}

// simCert is every NewSimTLS relay's certificate, as httptest's servers
// share one: a client pins it once (PinRelay) for every sim relay.
var simCert = sync.OnceValues(func() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // a bubble's clock starts at 2000: its validity is not checked (the pin is)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.sim"}, NotBefore: t0, NotAfter: t0.AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, err
})

// chainSocket is a sim relay's chaining socket on its Net and how it dials
// other relays' (Chain): QUIC over n's UDP, from a socket of its own.
func (f *Relay) chainSocket(t testing.TB) (net.PacketConn, func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error)) {
	pc := f.net.ListenUDP()
	tr := &quic.Transport{Conn: f.net.ListenUDP()}
	t.Cleanup(func() { _ = tr.Close() })
	return pc, func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		a, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		return tr.Dial(ctx, a, tc, qc)
	}
}
