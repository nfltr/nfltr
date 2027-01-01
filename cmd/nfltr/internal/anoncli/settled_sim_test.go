// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestShareEndResetsASilentSession: a session of the transfer whose far
// end stays up and says nothing more (it neither reads the sender's end,
// which would acknowledge it, nor resets the session: an acknowledgement
// lost on the way looks the same to the sender) does not hold the share's
// end. The sender's Close of it waited for the link's idle bound (30 s),
// so Run returned 25 s after the receiver, past the relay's word that the
// receiver left, and the relay counted the receiver's end report only.
// The settled share resets what is still open after settledWait: the
// sender ends within closeGaveUp of the receiver and both reports count.
func TestShareEndResetsASilentSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, te := newNF1Lab(t), tenv(t)
		var mu sync.Mutex
		n := 0
		l.relay.RV.OnReport = func(anonshare.Counted) { // the rendezvous' lock held
			mu.Lock()
			defer mu.Unlock()
			n++
		}
		s := l.send(t, tree(t))
		tg, err := ParseTarget("", s.o.Code)
		if err != nil {
			t.Fatal(err)
		}
		in, err := Claim(l.ctx, tg)
		if err != nil {
			t.Fatal(err)
		}
		// One more session of the transfer, opened as the receive's are and
		// then left alone: the sender serves it (its manifest, then its wait
		// for what the session wants), and closes it at the verdict.
		var silent nf1Session
		var dialer sessionDialer
		te.acceptHook = func() {
			id, err := manifestDigest(in.Offer.Manifest)
			if err != nil {
				t.Error(err)
				return
			}
			if dialer, err = newSessionDialer(te.env, te.nf1Config(in.dialer.relay)); err != nil {
				t.Error(err)
				return
			}
			if silent, _, err = dialer.dial(l.ctx, in.target, te.nf1Mode(in.relayOnly), true, id); err != nil {
				t.Error(err)
			}
		}
		if _, err := in.Accept(l.ctx, t.TempDir(), nil); err != nil {
			t.Fatalf("accept: %v", err)
		}
		accepted := time.Now()
		if silent == nil {
			t.Fatal("the silent session did not open")
		}
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		late := time.Since(accepted)
		t.Logf("the sender ended %v after the receiver", late)
		if late >= closeGaveUp {
			t.Errorf("the sender ended %v after the receiver: it waited for a session that said nothing", late)
		}
		synctest.Wait()
		mu.Lock()
		got := n
		mu.Unlock()
		if got != 2 {
			t.Errorf("the relay counted %d reports, want one a side", got)
		}
		_ = silent.Reset()
		_ = dialer.Close()
	})
}
