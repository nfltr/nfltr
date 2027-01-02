// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// Relays prove themselves with the identity key the list pins
// (relaylist.Relay.Pin), as libp2p's TLS
// handshake does: a self-signed certificate carrying the peer's key, the
// key checked against the expected one, its possession proved by
// CertificateVerify (RFC 8446 section 4.4.3); no CA, no name; mutual
// (each side presents its certificate and checks the other's).

// cert is a self-signed certificate of key.
func cert(key ed25519.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("relaychain: the relay's certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

var errUnlisted = errors.New("relaychain: the peer's key is not a listed relay's")

// peerKey is the Ed25519 key of the one certificate the peer sent.
func peerKey(certs []*x509.Certificate) (ed25519.PublicKey, error) {
	if len(certs) != 1 {
		return nil, errUnlisted
	}
	k, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok { // TLS 1.3's CertificateVerify proved the peer holds k

		return nil, errUnlisted
	}
	return k, nil
}

// pinKey is r's pinned identity key; nil when its pin is no Ed25519 key
// (relaylist.Parse refuses such a list).
func pinKey(r relaylist.Relay) ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(r.Pin)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil
	}
	return k
}

// listedID is the id of the listed relay pinned to k, not this one.
func (c *Chain) listedID(k ed25519.PublicKey) (int, error) {
	for _, r := range c.cfg.List().Relays {
		if rk := pinKey(r); r.ID != c.cfg.Self && rk != nil && rk.Equal(k) {
			return r.ID, nil
		}
	}
	return 0, errUnlisted
}

func (c *Chain) serverTLS() (*tls.Config, error) {
	crt, err := cert(c.cfg.Key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{crt}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13,
		NextProtos: []string{quiclink.ALPNEndAck},
		// VerifyConnection, not VerifyPeerCertificate: it runs on a
		// resumed session too.
		VerifyConnection: func(cs tls.ConnectionState) error {
			k, err := peerKey(cs.PeerCertificates)
			if err == nil {
				_, err = c.listedID(k)
			}
			return err
		},
	}, nil
}

// servedPeer names an accepted connection by its listed relay's id.
func (c *Chain) servedPeer(q *quic.Conn) (string, error) {
	k, err := peerKey(q.ConnectionState().TLS.PeerCertificates)
	if err != nil {
		return "", err
	}
	id, err := c.listedID(k)
	return strconv.Itoa(id), err
}

// dial connects to the listed relay peer, which must prove the listed key.
func (c *Chain) dial(ctx context.Context, peer string, qc *quic.Config) (*quic.Conn, error) {
	id, _ := strconv.Atoi(peer)
	r, ok := c.cfg.List().Lookup(id)
	want := pinKey(r)
	if !ok || id == c.cfg.Self || want == nil {
		return nil, fmt.Errorf("relay %s is not a listed relay with a pin", peer)
	}
	crt, err := cert(c.cfg.Key)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		Certificates: []tls.Certificate{crt}, MinVersion: tls.VersionTLS13, NextProtos: []string{quiclink.ALPNEndAck},
		InsecureSkipVerify: true, // #nosec G402 -- no CA: VerifyConnection pins the listed key
		VerifyConnection: func(cs tls.ConnectionState) error {
			k, err := peerKey(cs.PeerCertificates)
			if err != nil || !k.Equal(want) {
				return fmt.Errorf("relaychain: relay %d did not prove its pinned identity key", id)
			}
			return nil
		},
	}
	c.dials.Add(1)
	if c.cfg.DialQUIC != nil {
		return c.cfg.DialQUIC(ctx, c.cfg.Addr(r), tc, qc)
	}
	return quic.DialAddr(ctx, c.cfg.Addr(r), tc, qc)
}
