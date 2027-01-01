// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonrelaytest

import (
	"bytes"
	"context"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// TestRestartEndsCarrierHijackedDuringIt: a carrier whose connection the
// relay hijacks while it restarts dies with the relay like every other
// (a process's death takes all its connections): it is not left attached
// to the old Rendezvous, pinged and alive, so that its side never learns
// the share is gone (anoncli's and the app's TestRelayLostBeforePairing
// waited 20 s for a new code on a loaded machine).
func TestRestartEndsCarrierHijackedDuringIt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := NewSim(t, memnettest.NewNet(1), "r1.sim", anonshare.DefaultLimits, nil)
		var once sync.Once
		f.mu.Lock()
		f.hijacked = func() { once.Do(f.Restart) }
		f.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := &anonshare.Client{HTTP: f.Client(), Base: f.URL}
		op, err := c.Open(ctx, anonshare.KindShare, 1)
		if err != nil {
			t.Fatal(err)
		}
		mb := op.Mailbox.(*anonshare.HTTPMailbox)
		defer mb.Close()
		if _, err := mb.Recv(ctx); err == nil {
			t.Fatal("a frame from a relay that restarted")
		} else if ctx.Err() != nil {
			t.Fatal("the carrier hijacked during Restart is still attached to the old relay")
		}
	})
}

// TestSimShare: a share's two parties pair through a sim relay and a
// control word arrives whole, in the bubble's time; a Restart mid-share
// ends both parties' carriers.
func TestSimShare(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := NewSim(t, memnettest.NewNet(1), "r1.sim", anonshare.DefaultLimits, nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c := &anonshare.Client{HTTP: f.Client(), Base: f.URL}
		op, err := c.Open(ctx, anonshare.KindShare, 3)
		if err != nil {
			t.Fatal(err)
		}
		smb := op.Mailbox.(*anonshare.HTTPMailbox)
		defer smb.Close()
		rmb, _, err := c.ClaimChannel(ctx, op.Channel)
		if err != nil {
			t.Fatal(err)
		}
		defer rmb.Close()
		sc, rc := pair(ctx, t, op, smb, rmb)
		send(ctx, t, sc, rc, "abc")
		f.Restart()
		if _, err := rc.RecvWord(ctx); err == nil || ctx.Err() != nil {
			t.Fatalf("receiver after Restart: %v (ctx %v); want its carrier's end", err, ctx.Err())
		}
	})
}

// TestSimChain: two sim relays chain over the Net's datagrams: the
// receiver claims through its own relay (7) a code of the sender's (3),
// and the control words cross the relay-to-relay leg; after the own
// relay's death they still arrive (the carrier goes to the code's relay).
func TestSimChain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		home := NewSim(t, n, "r3.sim", anonshare.DefaultLimits, nil)
		own := NewSim(t, n, "r7.sim", anonshare.DefaultLimits, nil)
		l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2,
			Relays: []relaylist.Relay{home.List(3).Relays[0], own.List(7).Relays[0]}}
		Chain(t, func() relaylist.List { return l }, map[int]*Relay{3: home, 7: own})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		op, err := (&anonshare.Client{HTTP: home.Client(), Base: home.URL, At: anonshare.At{Relay: 3, Digits: 2}}).Open(ctx, anonshare.KindShare, 3)
		if err != nil {
			t.Fatal(err)
		}
		smb := op.Mailbox.(*anonshare.HTTPMailbox)
		defer smb.Close()
		rmb, _, err := (&anonshare.Client{HTTP: own.Client(), Base: own.URL, At: anonshare.At{Relay: 3, Digits: 2}}).ClaimVia(ctx, op.Channel)
		if err != nil {
			t.Fatal(err)
		}
		defer rmb.Close()
		sc, rc := pair(ctx, t, op, smb, rmb)
		send(ctx, t, sc, rc, "abc")
		own.Restart()
		// a word in flight on the dead leg is lost (no resend on the
		// control session): send once the receiver's carrier is at home
		time.Sleep(30 * time.Second)
		send(ctx, t, sc, rc, "def")
	})
}

// pair runs the share's handshake: the sender's control Session and the
// receiver's.
func pair(ctx context.Context, t *testing.T, op anonshare.Opened, smb, rmb *anonshare.HTTPMailbox) (sc, rc *anonshare.Session) {
	t.Helper()
	_, pw, err := anonshare.NewCode(strconv.Itoa(op.Channel) + "01")
	if err != nil {
		t.Fatal(err)
	}
	sec := anonshare.Secret{Kind: anonshare.KindShare, SID: op.SID, Password: pw, Form: anonshare.FormWords}
	var serr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc, serr = anonshare.NewSender(sec, time.Now(), nil).Exchange(ctx, smb)
	}()
	rc, err = anonshare.ReceiveSession(ctx, rmb, sec, nil)
	if <-done; err != nil || serr != nil {
		t.Fatalf("handshake: receiver %v, sender %v", err, serr)
	}
	return sc, rc
}

// send has sc send msg as a control word and rc read it.
func send(ctx context.Context, t *testing.T, sc, rc *anonshare.Session, msg string) {
	t.Helper()
	if err := sc.SendWord(ctx, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	body, err := rc.RecvWord(ctx)
	if err != nil || !bytes.Equal(body, []byte(msg)) {
		t.Fatalf("got %q, %v; want %s", body, err, msg)
	}
}

// TestRestartKeepsConfig: a restart loses the shares, never the relay's
// configuration: a lab's nf1 hosts dropped there made every later share's
// bind refused (ferryit-ios's tests after its relay-lost scenario).
func TestRestartKeepsConfig(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := NewSim(t, memnettest.NewNet(1), "r1.sim", anonshare.DefaultLimits, nil)
		f.RV.NF1Hosts = []string{"nf1.lab"}
		f.RV.Drain = true
		old := f.RV
		f.Restart()
		if f.RV == old {
			t.Fatal("the restart kept the old Rendezvous: its shares survive")
		}
		if len(f.RV.NF1Hosts) != 1 || f.RV.NF1Hosts[0] != "nf1.lab" || !f.RV.Drain {
			t.Fatalf("after the restart: NF1Hosts %v, Drain %v; want [nf1.lab], true", f.RV.NF1Hosts, f.RV.Drain)
		}
	})
}
