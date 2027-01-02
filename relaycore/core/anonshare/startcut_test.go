// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// cutAt cuts a party's connection once, at the nth read that brings bytes
// or write of its connections: those bytes are lost and the connection is
// gone. The party's next connections are whole.
type cutAt struct {
	mu   sync.Mutex
	left int
	on   bool
	op   string // the read or write it fell on ("": none)
}

// begin arms k: the code is made (an open that is cut made none).
func (k *cutAt) begin() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.on = true
}

// falls counts one read or write; true: it is lost.
func (k *cutAt) falls(op string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.on {
		return false
	}
	if k.left--; k.left != 0 {
		return false
	}
	k.op = op
	return true
}

func (k *cutAt) fell() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.op
}

// client is cl for the party k cuts.
func (k *cutAt) client(cl *Client) *Client {
	tr := cl.HTTP.Transport.(*http.Transport).Clone()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &cutAtConn{c, k}, nil
	}
	return &Client{HTTP: &http.Client{Transport: tr}, Base: cl.Base, Dial: cl.Dial, At: cl.At, tune: cl.tune}
}

type cutAtConn struct {
	net.Conn
	k *cutAt
}

func (c *cutAtConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.k.falls("read") {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *cutAtConn) Write(b []byte) (int, error) {
	if c.k.falls("write") {
		_ = c.Conn.Close()
		return len(b), nil // the network took them: the party learns of the cut later
	}
	return c.Conn.Write(b)
}

// startOver runs a share's start: the pairing, the address, the offer's
// words. sc and rc are the sender's and the receiver's clients, opened is
// called once the code is made.
func startOver(ctx context.Context, sc, rc *Client, opened func()) error {
	o, err := sc.Open(ctx, KindShare, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	smb := o.Mailbox.(*HTTPMailbox)
	defer smb.Close()
	opened()
	code, pw, _ := NewCode(numberOf(o))
	sent := make(chan error, 1)
	go func() {
		s, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil).Exchange(ctx, smb)
		if err == nil {
			err = s.SendAddress(ctx, []byte("nf1-address"))
		}
		if err == nil {
			err = s.SendWord(ctx, []byte("the offer"))
		}
		if err == nil {
			var w []byte
			if w, err = s.RecvWord(ctx); err == nil && string(w) != "yes" {
				err = fmt.Errorf("the sender read %q", w)
			}
		}
		sent <- err
	}()
	num, rpw, _ := ParseCode(code)
	err = func() error {
		rmb, sid, err := rc.ClaimChannel(ctx, channelOf(num))
		if err != nil {
			return fmt.Errorf("claim: %w", err)
		}
		defer rmb.Close()
		r, err := ReceiveSession(ctx, rmb, Secret{KindShare, sid, rpw, FormWords}, nil)
		if err != nil {
			return fmt.Errorf("pairing: %w", err)
		}
		if a, err := r.RecvAddress(ctx); err != nil || string(a) != "nf1-address" {
			return fmt.Errorf("the receiver read the address %q: %w", a, err)
		}
		if w, err := r.RecvWord(ctx); err != nil || string(w) != "the offer" {
			return fmt.Errorf("the receiver read the offer %q: %w", w, err)
		}
		if err := r.SendWord(ctx, []byte("yes")); err != nil {
			return err
		}
		select {
		case err := <-sent:
			sent <- err
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}()
	if err != nil {
		_ = smb.Close()
	}
	return errors.Join(err, <-sent)
}

// TestWebSocketStartSurvivesACut: either party over WebSocket (a browser's
// only carrier) loses its connection at each read and write of a share's
// start, with the bytes on it: the share starts, soon. A frame of the pairing
// lost with it was never written again, and the start ended after 45 s, or as
// a used code, or not at all (spec/AnonChain ChainClaim.tla NeverLost; its
// mutant chain-unresumed).
func TestWebSocketStartSurvivesACut(t *testing.T) {
	t.Parallel()
	for _, who := range []string{"sender", "receiver"} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			cuts := map[string]int{}
			for n, more := 1, true; more; n++ {
				synctest.Test(t, func(t *testing.T) {
					rv, cl := memRelay(t, DefaultLimits)
					rv.Drain = true // the released relay's default
					cl.Dial = DialWebSocket
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
					defer cancel()
					k := &cutAt{left: n}
					sc, rc := cl, cl
					if who == "sender" {
						sc = k.client(cl)
					} else {
						rc = k.client(cl)
					}
					start := time.Now()
					err := startOver(ctx, sc, rc, k.begin)
					op := k.fell()
					if more = op != "" && n < 100; !more {
						return
					}
					cuts[op]++
					if took := time.Since(start); err != nil || took > 20*time.Second {
						t.Errorf("the %s cut at %d (a %s): %v after %v, want the share started", who, n, op, err, took)
					}
				})
			}
			if cuts["read"] < 5 || cuts["write"] == 0 {
				t.Fatalf("cuts %v: want the start's reads and writes", cuts)
			}
		})
	}
}

// TestWebSocketResumesWhereBothKnow: a WebSocket carrier resumes the hop at a
// relay that drains and knows WSProtoResume; at one from before it, or one
// that does not drain, both sides leave it, and a share starts there too.
func TestWebSocketResumesWhereBothKnow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		drains, older bool
	}{{"both know", true, false}, {"a relay from before", true, true}, {"a relay that does not drain", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				rv, cl := memRelay(t, DefaultLimits)
				rv.Drain = c.drains
				var proto atomic.Pointer[string] // the last carrier's; both parties dial
				cl.Dial = func(ctx context.Context, cl *Client, kind Kind, tok string) (io.ReadWriteCloser, bool, error) {
					if c.older { // such a relay reads WSProto alone and takes it
						tr := cl.HTTP.Transport
						cl = &Client{Base: cl.Base, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
							r = r.Clone(r.Context())
							r.Header.Set("Sec-WebSocket-Protocol", strings.ReplaceAll(strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), ", "), WSProtoResume+",", ""))
							return tr.RoundTrip(r)
						})}}
					}
					rwc, broke, err := DialWebSocket(ctx, cl, kind, tok)
					if err == nil {
						p := rwc.(wsConn).ws.Subprotocol()
						proto.Store(&p)
					}
					return rwc, broke, err
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				_, _, smb, rmb := shareConns(t, ctx, cl)
				resumes := c.drains && !c.older
				if want := map[bool]string{true: WSProtoResume, false: WSProto}[resumes]; *proto.Load() != want {
					t.Errorf("the relay took %q, want %q", *proto.Load(), want)
				}
				for who, m := range map[string]*HTTPMailbox{"sender": smb, "receiver": rmb} {
					if car, err := m.carrier(ctx); err != nil || car.resume != resumes {
						t.Errorf("the %s's carrier resumes: %v (%v), want %v", who, car != nil && car.resume, err, resumes)
					}
				}
			})
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
