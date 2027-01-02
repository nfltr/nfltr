// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// cpPipe is one end of a net.Pipe as a session (Reset: Close).
type cpPipe struct{ net.Conn }

func (p cpPipe) Reset() error { return p.Close() }

// A cp of a tree of small files whose first session is answered before
// its other K-1 open (their E2EE opens slow under load) commits, every
// file whole, against nfltr-send's receive (xfer, serve --recv's: each
// Open takes the client's next session). Before, cp opened a session
// again only after a cut one: the receive opened one for the slot the
// first's Part answer freed, sized the late sessions' sets for it, the
// last ended with chunks left, and all K were answered Part: cp exited 6
// "every session ended before the service's answer" (TestToolParity
// "cp tree" in make ci, 7bf1203fe and six earlier commits).
func TestCpCommitsWhenTheFirstSessionEndsBeforeTheOthersOpen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	want := map[string][]byte{}
	var paths []string
	for i := range 40 {
		b := make([]byte, 4<<10)
		_, _ = rand.Read(b)
		name := fmt.Sprintf("f%02d", i)
		want[name] = b
		paths = append(paths, filepath.Join(dir, name))
		if err := os.WriteFile(paths[i], b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src, err := xfer.NewSource(paths)
	if err != nil {
		t.Fatal(err)
	}
	k := AtOnce(src)
	if k != MaxAtOnce {
		t.Fatalf("AtOnce = %d, want %d", k, MaxAtOnce)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	inbox := t.TempDir()
	conns := make(chan xfer.Session, 2*MaxAtOnce+Tries)
	firstEnded := make(chan struct{}) // the later opens wait for it
	var once sync.Once
	open := func() (cpPipe, error) {
		<-firstEnded
		a, b := net.Pipe()
		conns <- cpPipe{b}
		return cpPipe{a}, nil
	}
	var received sync.WaitGroup
	var answer xfer.Answer
	var recvErr error
	a, b := net.Pipe()
	received.Go(func() {
		answer, recvErr = xfer.ReceiveFrom(ctx, cpPipe{b}, xfer.Receiving{Dir: inbox, K: k, Open: func(ctx context.Context) (xfer.Session, error) {
			select {
			case s := <-conns:
				return s, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}})
	})
	var progress atomic.Int64
	first := cpPipe{a}
	end := func(s cpPipe, _ bool) {
		_ = s.Close()
		if s == first {
			once.Do(func() { close(firstEnded) })
		}
	}
	final, _, last := Stripe(ctx, src, k, first, open, end, new(Said), &progress, nil, func() {})
	if final == nil {
		cancel()
		received.Wait()
		t.Fatalf("every session ended before the service's answer (last %v; the receive: %+v %v)", last, answer, recvErr)
	}
	_ = final.S.Close()
	received.Wait()
	if final.Err != nil || !final.Answer.OK || recvErr != nil {
		t.Fatalf("final %+v; the receive: %+v %v", final, answer, recvErr)
	}
	for name, b := range want {
		if got, err := os.ReadFile(filepath.Join(inbox, name)); err != nil || !bytes.Equal(got, b) {
			t.Fatalf("%s did not land whole: %v", name, err)
		}
	}
}
