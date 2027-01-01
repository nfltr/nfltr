// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/spf13/viper"
)

// TestRelayBackWithoutTheShareKeepsWhatCame: the share's relay restarts
// mid-transfer and comes back without the share, and the receiver's box
// does not say so yet (a share claimed at another relay hears of it over
// that one, later). The sender's agent registers its address there again,
// now one with no share behind it, so the relay cuts the receiver's new
// sessions as an address with no account's. Accept says that the relay
// went away and keeps what came; it said the sender needs an account, and
// removed it.
func TestRelayBackWithoutTheShareKeepsWhatCame(t *testing.T) {
	//serial: sets the relay's leg budget (viper), a process-wide setting
	nf1Viper()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		n := simNet(t)
		te := tenv(t)
		legs := anonrelaytest.NewLossy(1, 0, time.Millisecond)
		legs.SetRate(1 << 20)
		t.Cleanup(legs.Stop)
		dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
		before := relaycoretest.NewSim(t, n, "10.0.0.2")
		synctest.Wait() // it read its settings
		was := viper.Get("nf1.anon.leg_bytes")
		viper.Set("nf1.anon.leg_bytes", 64<<10)
		after := relaycoretest.NewSim(t, n, "10.0.0.3") // the same relay, back with no share: an address's leg has its own small budget
		synctest.Wait()
		viper.Set("nf1.anon.leg_bytes", was)
		var back atomic.Bool
		te.nf1Agent = func(ctx context.Context) context.Context {
			return agenttest.WithDialRelay(ctx, func(ctx context.Context, network, _ string) (net.Conn, error) {
				if back.Load() {
					return dial(ctx, network, after.GRPC)
				}
				return dial(ctx, network, before.GRPC)
			})
		}
		te.nf1Relay = func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: before.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				if back.Load() {
					return dial(ctx, "tcp", after.Proxy)
				}
				return dial(ctx, "tcp", before.Proxy)
			}}
		}

		const size = 4 << 20
		b := make([]byte, size)
		_, _ = rand.Read(b)
		src := filepath.Join(t.TempDir(), "one.bin")
		must(t, os.WriteFile(src, b, 0o644))
		s := l.send(t, src)
		in := l.claim(t, s.o.Code)

		var once sync.Once
		some, cut := make(chan struct{}), make(chan struct{})
		go func() { // never from xfer's callback: Cut waits for the carriers' pumps
			defer close(cut)
			select {
			case <-some:
				back.Store(true)
				legs.Cut()
			case <-l.ctx.Done():
			}
		}()
		dir := t.TempDir()
		_, err := in.Accept(l.ctx, dir, func(got int64) {
			if got >= size/4 {
				once.Do(func() { close(some) })
			}
		})
		<-cut
		var kept ErrKept
		if !errors.Is(err, ErrRelayGone) || !errors.As(err, &kept) || kept.Bytes < size/4 {
			t.Fatalf("accept: %v (kept %d bytes); want the relay gone and at least %d bytes kept", err, kept.Bytes, size/4)
		}
		if err := <-s.done; err == nil {
			t.Fatal("the sender says the share arrived")
		}
		// the reset sessions' ends linger (pathswitch's Detach, 30 s)
		wait, done := context.WithTimeout(context.Background(), 31*time.Second)
		defer done()
		<-wait.Done()
	})
}

// TestResetReceiveHearsWhyItEnded: the sender hears first that the share's
// relay is gone (or leaves) and hangs up, so the receiver's sessions end in
// resets before its box, at another relay, says why. The receive waits for
// that word and keeps what came; it said "session reset" and removed it.
// What this side or a refusal ended does not wait.
func TestResetReceiveHearsWhyItEnded(t *testing.T) {
	t.Parallel()
	reset := &nfnet.Error{Code: nfnet.CodeReset, Err: &link.Abort{Hops: 1}}
	disk := errors.New("write one.bin: input/output error")
	refused := &link.Abort{Refused: true, Code: link.CodeRefused}
	for _, c := range []struct {
		name string
		err  error
		word error         // the box's; nil: none
		at   time.Duration // when it comes
		want error
		took time.Duration
		kept bool
	}{
		{"the relay went away", reset, ErrConnLost{ErrRelayGone}, 9 * time.Second, ErrRelayGone, 9 * time.Second, true},
		{"the bare reset", &link.Abort{Hops: 1}, ErrConnLost{ErrRelayGone}, 9 * time.Second, ErrRelayGone, 9 * time.Second, true},
		{"the sender left", reset, ErrSenderGone, 19 * time.Second, ErrSenderGone, 19 * time.Second, true},
		{"the relay's limit", reset, fmt.Errorf("%w: this network moved 10 GB today", anonshare.ErrBudget), time.Second, anonshare.ErrBudget, time.Second, true},
		{"the sender's files failed", reset, anonshare.ErrPeerFailed, time.Second, anonshare.ErrPeerFailed, time.Second, false},
		{"no word", reset, nil, 0, reset, anonshare.PeerLeftAfter, true},
		{"this side's disk", disk, ErrConnLost{ErrRelayGone}, time.Second, disk, 0, false},
		{"a refusal", refused, ErrConnLost{ErrRelayGone}, time.Second, refused, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				in := &Incoming{gone: make(chan struct{})}
				if c.word != nil {
					time.AfterFunc(c.at, func() { in.err = c.word; close(in.gone) })
				}
				start := time.Now()
				err := in.why(t.Context(), c.err)
				if took := time.Since(start); !errors.Is(err, c.want) || took != c.took || resumable(err) != c.kept {
					t.Errorf("why: %v after %v (kept: %v); want %v after %v (kept: %v)", err, took, resumable(err), c.want, c.took, c.kept)
				}
				<-time.After(time.Minute) // the late word's timer
			})
		})
	}
}
