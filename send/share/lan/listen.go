// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package lan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/quic-go"
)

// The bounds on who has not claimed: a stranger's silent or idle
// connections cost the share nothing but these.
const (
	maxWaiting = 8
	helloWait  = 10 * time.Second
)

// admitBound bounds nf1's handshake on a data stream.
const admitBound = 10 * time.Second

// claimed is the body of the box's first frame, FrameClaimed: the pairing's
// session id, public as a relay's answer is, and the sender's range of
// pairing versions.
type claimed struct {
	SID []byte          `json:"sid"`
	W   *anonshare.Wire `json:"w"`
}

// Listener is the sender's side of one local share: one code, one claim,
// one address. It listens from Listen to its end.
type Listener struct {
	number string
	sid    [16]byte
	addr   *nf1.Listener
	node   *quiclink.Node
	mb     *Mailbox
	h      halves
	timer  *time.Timer // ends a code nobody claimed
	conns  chan net.Conn
	done   chan struct{} // closed by Close

	mu      sync.Mutex
	n       int                         // connections named so far
	peers   map[string]*quic.Conn       // those up, by name
	waiting map[peerlink.Session]string // the box streams that brought nothing yet
	claimer string                      // the connection that claimed ("": none)
	ended   bool
}

// Listen starts a share on this device's network: a socket at the first of
// its addresses and ports that is free.
func Listen(ctx context.Context, n Net) (*Listener, error) {
	addrs, err := n.addrs()
	if err != nil {
		return nil, err
	}
	if err := n.allowed(ctx, addrs); err != nil {
		return nil, err
	}
	pc, number, err := bind(ctx, n, addrs)
	if err != nil {
		return nil, err
	}
	l := &Listener{number: number, sid: anonshare.NewSecret(), conns: make(chan net.Conn), done: make(chan struct{}),
		peers: map[string]*quic.Conn{}, waiting: map[peerlink.Session]string{}}
	l.mb = newMailbox(&l.h)
	cert, err := certificate()
	if err == nil {
		l.addr, _, err = nf1.Mint(Host)
	}
	if err == nil {
		l.node, err = quiclink.New(quiclink.Config{PacketConn: pc, TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{quiclink.ALPNEndAck}},
			ServedPeer: l.name, Liveness: liveness, Window: window, MaxWindow: maxWindow, MaxSessions: maxSessions})
	}
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	l.h.end = func() {
		drain(l.node)
		_ = pc.Close() // the node leaves a caller's socket open
	}
	l.mu.Lock()
	l.timer = time.AfterFunc(anonshare.Unclaimed, func() {
		l.mu.Lock()
		unclaimed := l.claimer == ""
		l.mu.Unlock()
		if unclaimed {
			_ = l.Close()
			_ = l.mb.closeWith(anonshare.ErrExpired)
		}
	})
	l.mu.Unlock()
	go func() {
		_ = l.node.Serve(l.serve)
	}()
	return l, nil
}

// bind opens the share's socket: on the first usable address, at the first
// free port of the range, its order drawn anew for each share.
func bind(ctx context.Context, n Net, addrs []netip.Prefix) (net.PacketConn, string, error) {
	err := ErrNoNetwork
	for _, p := range addrs {
		if !usable(p) {
			continue
		}
		for i := range ports {
			number, e := Number(p, FirstPort+i)
			if e != nil {
				return nil, "", e
			}
			pc, e := n.listen(ctx, netip.AddrPortFrom(p.Addr().Unmap(), uint16(FirstPort+i))) // #nosec G115 -- a port of the range
			if e == nil {
				return pc, number, nil
			}
			if left(e) {
				break // the next address
			}
			err = fmt.Errorf("no UDP port of %d to %d is free on this device: %w", FirstPort, FirstPort+ports-1, e)
		}
	}
	return nil, "", err
}

// certificate is a fresh self-signed one: a new key for each share, so
// nothing on the network tells one share's sender from another's.
func certificate() (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lan"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// Number is the code's number.
func (l *Listener) Number() string { return l.number }

// SID is the pairing's session id.
func (l *Listener) SID() [16]byte { return l.sid }

// Address is the share's nf1 address, at Host.
func (l *Listener) Address() *nf1.Listener { return l.addr }

// Mailbox is the sender's end of the share's mailbox.
func (l *Listener) Mailbox() *Mailbox { return l.mb }

var errFull = errors.New("lan: too many devices wait")

// name names connection q by its order, and refuses one too many that did
// not claim. One that did not claim within helloWait is closed.
func (l *Listener) name(q *quic.Conn) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	waiting := len(l.peers)
	if l.claimer != "" {
		waiting--
	}
	if l.ended || waiting >= maxWaiting {
		return "", errFull
	}
	l.n++
	name := strconv.Itoa(l.n)
	l.peers[name] = q
	context.AfterFunc(q.Context(), func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.claimer != name { // the claimer's name stays taken: its share ends with it
			delete(l.peers, name)
		}
	})
	time.AfterFunc(helloWait, func() {
		l.mu.Lock()
		late := l.claimer != name
		l.mu.Unlock()
		if late {
			_ = q.CloseWithError(quiclink.CodeUnnamed, "no claim")
		}
	})
	return name, nil
}

// serve takes one stream of connection peer.
func (l *Listener) serve(peer string, header []byte, s peerlink.Session) {
	switch string(header) {
	case BoxProto:
		l.box(peer, s)
	case DataProto:
		l.data(peer, s)
	default:
		_ = s.Reset()
	}
}

// box is a stream that may claim the code: the session id goes down, and
// its first frame, a PAKE, makes it the share's mailbox if it is the first
// to bring one. Anything else spends nothing.
func (l *Listener) box(peer string, s peerlink.Session) {
	l.mu.Lock()
	free := l.claimer == "" && !l.ended
	second := false // one a connection: a stranger's unread streams cost the sender one window each
	for _, p := range l.waiting {
		second = second || p == peer
	}
	if free && !second {
		l.waiting[s] = peer
	}
	l.mu.Unlock()
	if !free {
		used(s)
		return
	}
	if second {
		_ = s.Reset()
		return
	}
	body, _ := json.Marshal(claimed{SID: l.sid[:], W: &anonshare.ThisWire})
	err := anonshare.WriteFrame(s, anonshare.Frame{Kind: anonshare.FrameClaimed, Body: body})
	var f anonshare.Frame
	if err == nil {
		_ = s.SetReadDeadline(time.Now().Add(helloWait))
		f, err = anonshare.ReadFrame(s)
		_ = s.SetReadDeadline(time.Time{})
	}
	l.mu.Lock()
	_, waits := l.waiting[s] // no more once another claimed, or the share ended: told already
	delete(l.waiting, s)
	if !waits || err != nil || f.Kind != anonshare.FramePAKE {
		l.mu.Unlock()
		if waits {
			_ = s.Reset()
		}
		return
	}
	l.claimer = peer
	l.timer.Stop()
	others := l.waiting
	l.waiting = map[peerlink.Session]string{}
	l.mu.Unlock()
	for o := range others {
		go used(o)
	}
	l.mb.start(s, &f)
}

// used tells a stream that the code is used, and ends it.
func used(s peerlink.Session) {
	_ = s.SetWriteDeadline(time.Now().Add(helloWait))
	_ = anonshare.WriteFrame(s, anonshare.EndFrame(anonshare.ErrUsedOrWrong))
	_ = s.Close()
}

// data is an nf1 session: the claimer's only, and only with the proof of
// the address, which the pairing gave it.
func (l *Listener) data(peer string, s peerlink.Session) {
	l.mu.Lock()
	ok := l.claimer == peer && !l.ended
	l.mu.Unlock()
	if !ok {
		_ = s.Reset()
		return
	}
	w, bindTLS := tlsend.Wrap(s)
	ctx, cancel := context.WithTimeout(context.Background(), admitBound)
	defer cancel()
	c, err := l.addr.Accept(ctx, w)
	if err != nil {
		return
	}
	nc := newConn(bindTLS, c)
	select {
	case l.conns <- nc:
	case <-l.done:
		_ = nc.Reset()
	}
}

// Accept is the next admitted session.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close ends the listening: no claim and no session is taken any more.
func (l *Listener) Close() error {
	l.mu.Lock()
	first := !l.ended
	l.ended = true
	l.timer.Stop()
	others := l.waiting
	l.waiting = map[peerlink.Session]string{}
	claimer := l.claimer
	peers := l.peers
	l.peers = map[string]*quic.Conn{}
	l.mu.Unlock()
	if first {
		close(l.done)
		for o := range others {
			used(o)
		}
		for name, q := range peers {
			if name != claimer {
				_ = q.CloseWithError(quiclink.CodeDone, "")
			}
		}
	}
	l.h.one(&l.h.data)
	return nil
}
