// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// TestShareSurvivesARelayReset: a relay-only share of one file under a
// piece (one xfer session at a time) whose relay resets the receiver's
// connections mid-transfer (anonrelaytest.Lossy's Cut: a relay process
// that died) opens a session again and resumes: Accept ends well, the file
// arrives as sent and no more bytes than offered were counted.
func TestShareSurvivesARelayReset(t *testing.T) {
	t.Parallel()
	survivesRelayCut(t, 0)
}

// TestShareSurvivesARelayOutage: the same with the relay refusing the
// receiver's nf1 dials for 200 s after the reset, longer than three opens
// ask for (openBound each): Accept goes on opening (xfer.Receiving.Outage)
// and resumes. It ended at the third open that failed.
func TestShareSurvivesARelayOutage(t *testing.T) {
	t.Parallel()
	survivesRelayCut(t, 200*time.Second)
}

func survivesRelayCut(t *testing.T, outage time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		n := simNet(t)
		te := tenv(t)
		// the receiver's nf1 sessions go through legs at 1 MiB/s: the
		// file takes seconds of the bubble's clock
		legs := anonrelaytest.NewLossy(1, 0, time.Millisecond)
		legs.SetRate(1 << 20)
		t.Cleanup(legs.Stop)
		dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
		var until atomic.Int64                       // the relay is down until then (UnixNano)
		nr := relaycoretest.NewSim(t, n, "10.0.0.2") // the lab's nf1 relay again, its sessions' dial through legs
		te.nf1Relay = func(string) nfnet.Config {
			return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				if time.Now().UnixNano() < until.Load() {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				}
				return dial(ctx, "tcp", nr.Proxy)
			}}
		}

		const size = 4 << 20
		want := make([]byte, size)
		_, _ = rand.Read(want)
		src := filepath.Join(t.TempDir(), "one.bin")
		must(t, os.WriteFile(src, want, 0o644))
		s := l.send(t, src)
		in := l.claim(t, s.o.Code)

		var most atomic.Int64
		var once sync.Once
		some, cut := make(chan struct{}), make(chan struct{})
		go func() { // never from xfer's callback: Cut waits for the carriers' pumps
			defer close(cut)
			select {
			case <-some:
				until.Store(time.Now().Add(outage).UnixNano())
				legs.Cut()
			case <-l.ctx.Done():
			}
		}()
		dir := t.TempDir()
		res, err := in.Accept(l.ctx, dir, func(got int64) {
			if got > most.Load() {
				most.Store(got)
			}
			if got >= size/4 && got < size {
				once.Do(func() { close(some) })
			}
		})
		if err != nil {
			t.Fatalf("accept after the relay reset its connections at %d of %d bytes: %v", size/4, size, err)
		}
		select {
		case <-some:
		default:
			t.Fatal("the transfer ended before the cut: nothing was reset")
		}
		<-cut
		if err := <-s.done; err != nil {
			t.Fatalf("run: %v", err)
		}
		if res != s.res || res.Bytes != size {
			t.Fatalf("received %+v, sent %+v", res, s.res)
		}
		if m := most.Load(); m != size {
			t.Fatalf("%d bytes counted received, %d offered", m, size)
		}
		got, err := os.ReadFile(filepath.Join(dir, "one.bin"))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the received file differs from the source: %v", err)
		}
		// the reset session's ends linger (pathswitch's Detach, 30 s)
		wait, done := context.WithTimeout(context.Background(), 31*time.Second)
		defer done()
		<-wait.Done()
	})
}
