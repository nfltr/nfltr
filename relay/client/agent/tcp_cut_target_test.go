// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// brokenSendStream is a relay stream whose Send fails once broken is
// closed, while its Recv still waits: a stream's two directions need not
// report its loss at once.
type brokenSendStream struct {
	*fakeRelayStream
	broken chan struct{}
}

func (s *brokenSendStream) Send(f *pb.TCPData) error {
	if isClosedChan(s.broken) {
		return io.ErrClosedPipe
	}
	return s.fakeRelayStream.Send(f)
}

// cutRig is one raw session, "s", of a tunnel whose relay the test plays,
// and its target's end.
type cutRig struct {
	*brokenSendStream
	target *QueueConn
	end    func()
}

func newCutRig(t *testing.T, md metadata.MD, stall time.Duration) *cutRig {
	t.Helper()
	st := &brokenSendStream{broken: make(chan struct{}), fakeRelayStream: &fakeRelayStream{
		in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}, md: md}}
	conns := make(chan *QueueConn, 1)
	dial := func(context.Context, string, string) (net.Conn, error) {
		target, agentEnd := newQueuePipe()
		target.cs = newCloseSync() // an accepted conn's, as SessionQueue.enter's
		agentEnd.cs = target.cs
		conns <- target
		return agentEnd, nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serveTCPStream(context.Background(), st, sessionTargets{dial: dial, stall: stall}, nil, nil, slog.New(slog.DiscardHandler), nil, nil)
	}()
	st.feed(&pb.TCPData{SessionId: "s", TargetAddr: memTargetAddr, Open: true})
	r := &cutRig{brokenSendStream: st, target: <-conns}
	r.end = func() {
		_ = r.target.Close()
		close(st.stop)
		<-done
	}
	return r
}

func (r *cutRig) upload(n int) []byte {
	b := bytes.Repeat([]byte("upload"), n/6+1)[:n]
	for rest := b; len(rest) > 0; {
		k := min(len(rest), 64<<10)
		r.feed(&pb.TCPData{SessionId: "s", Data: rest[:k]})
		rest = rest[k:]
	}
	return b
}

// wantCut fails unless the target reads an upload's part, then a reset at
// once.
func (r *cutRig) wantCut(t *testing.T) {
	t.Helper()
	start := time.Now()
	got, err := io.ReadAll(r.target)
	if waited := time.Since(start); !errors.Is(err, link.ErrReset) || waited != 0 {
		t.Fatalf("the target of a cut upload read %d bytes, then %v (nil: a clean end) after %v; want a reset at once", len(got), err, waited)
	}
}

// wantWhole fails unless the target reads all of want, then a clean end.
func (r *cutRig) wantWhole(t *testing.T, want []byte) {
	t.Helper()
	got, err := io.ReadAll(r.target)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the target read %d of the %d bytes of an upload the relay ended, then %v; want all, then a clean end", len(got), len(want), err)
	}
}

var creditMD = metadata.Pairs(dataplane.CreditHeader, strconv.Itoa(tcpDataWindow))

// A stream that breaks shows it on Send first when the target is writing:
// the upload it cut ends the target with a reset, never a clean end.
func TestTCPTunnelSendFailureResetsTarget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newCutRig(t, nil, 0)
		defer r.end()
		r.upload(17)
		synctest.Wait()
		close(r.broken)
		for range 2 * tcpSendQueueFrames { // until the session's pump took the failure
			if _, err := r.target.Write([]byte("an answer")); err != nil {
				break
			}
			synctest.Wait()
		}
		r.wantCut(t)
	})
}

// The same on a TCP target: an RST, not a FIN. The stream is already
// broken, so the target's first byte finds it.
func TestTCPTunnelSendFailureResetsTCPTarget(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	target, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close() //nolint:errcheck
	q := bytequeue.New(1 << 20)
	tun := &tcpTunnel{logger: slog.New(slog.DiscardHandler), sendDone: make(chan struct{}),
		sessions: map[string]*bytequeue.Queue{"s": q}, aborts: map[string]func(bool){},
		peerHalf: map[*bytequeue.Queue]bool{}, lost: map[*bytequeue.Queue]bool{}, halfSent: map[*bytequeue.Queue]*halfEnd{}}
	close(tun.sendDone)
	done := make(chan struct{})
	go func() { defer close(done); tun.pump("s", q, conn) }()
	q.Push([]byte("part of an upload"))
	if _, err := io.ReadFull(target, make([]byte, 17)); err != nil {
		t.Fatal(err)
	}
	if _, err := target.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(target); err == nil {
		t.Fatalf("the target of a cut upload read %d more bytes, then a clean end; want a reset", len(b))
	}
	<-done
}

// A target that takes nothing (a relay without credit) is reset: what it
// reads later is a part of the upload, never a whole one. Also once it
// ended its own side.
func TestTCPTunnelStalledTargetIsReset(t *testing.T) {
	t.Parallel()
	for _, half := range []bool{false, true} {
		t.Run("half="+strconv.FormatBool(half), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newCutRig(t, nil, time.Second)
				defer r.end()
				if half {
					_ = r.target.CloseWrite()
					synctest.Wait()
				}
				r.upload(4 << 20)
				synctest.Wait()
				if !r.wasClosed("s") {
					t.Fatal("the stalled session goes on")
				}
				if _, err := r.target.Write([]byte("x")); err == nil {
					t.Error("the stalled target is not reset before it reads on")
				}
				r.wantCut(t)
			})
		})
	}
}

// An upload the relay ended cleanly reaches its target whole, whatever
// becomes of the target's own bytes: after a whole close, after a half one
// and a whole one, and after a half one on a stream that breaks.
func TestTCPTunnelEndedUploadIsWhole(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(r *cutRig){
		"close": func(r *cutRig) { r.feed(&pb.TCPData{SessionId: "s", Close: true}) },
		"half close, close": func(r *cutRig) {
			r.feed(&pb.TCPData{SessionId: "s", Close: true, Half: true})
			r.feed(&pb.TCPData{SessionId: "s", Close: true})
		},
		"half close, broken stream": func(r *cutRig) {
			r.feed(&pb.TCPData{SessionId: "s", Close: true, Half: true})
			synctest.Wait()
			close(r.broken)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newCutRig(t, creditMD, 0)
				defer r.end()
				sent := r.upload(1 << 20) // more than the target's pipe holds
				end(r)
				synctest.Wait()
				for range 2 * tcpSendQueueFrames { // its answer finds the session gone, or the stream
					_, _ = r.target.Write([]byte("x"))
					synctest.Wait()
				}
				r.wantWhole(t, sent)
			})
			synctest.Test(t, func(t *testing.T) { // a target that never takes the rest
				r := newCutRig(t, creditMD, 0)
				defer r.end()
				r.upload(1 << 20)
				end(r)
				synctest.Wait()
				for range 2 * tcpSendQueueFrames {
					_, _ = r.target.Write([]byte("x"))
					synctest.Wait()
				}
				bubbleSleep(goneQuietTimeout + time.Second)
				r.wantCut(t)
			})
		})
	}
}

// An accepted conn whose answer found the session gone does not report it
// delivered: its Close is link.ErrReset, also after it took the upload.
func TestTCPTunnelSendFailureIsNotDelivered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newCutRig(t, metadata.Join(creditMD, metadata.Pairs(dataplane.EndAckHeader, "1", dataplane.EndDoneHeader, "1")), 0)
		defer r.end()
		sent := r.upload(1 << 20)
		r.feed(&pb.TCPData{SessionId: "s", Close: true}) // the client is gone
		synctest.Wait()
		if _, err := r.target.Write([]byte("an answer")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		r.wantWhole(t, sent)
		if err := r.target.Close(); !errors.Is(err, link.ErrReset) {
			t.Errorf("Close of a session whose answer nobody got: %v, want a reset", err)
		}
	})
}
