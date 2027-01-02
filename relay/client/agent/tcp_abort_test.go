// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// The bytes of a session the relay aborted are dropped with the abort, not
// once its handler ends, and those that come for it later are not kept.
func TestAbortedSessionHoldsNoBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release, inHandler := make(chan struct{}), make(chan struct{}, 1)
		h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			inHandler <- struct{}{}
			<-release // the body unread
		})
		st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
		done := make(chan error, 1)
		go func() {
			done <- serveTCPStream(context.Background(), st, sessionTargets{http: h, noRaw: true}, nil, nil, slog.New(slog.DiscardHandler), &tcpStreamGrowth{}, nil)
		}()
		defer func() { close(release); bubbleSleep(time.Second); close(st.stop); <-done }() // net/http lingers 500 ms
		st.feed(&pb.TCPData{SessionId: "s", TargetAddr: dataplane.HTTPSessionTarget, Open: true})
		st.feed(&pb.TCPData{SessionId: "s", Data: []byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000000\r\n\r\n")})
		<-inHandler
		var sent []weak.Pointer[byte]
		upload := func() {
			for range 4 {
				b := make([]byte, 64<<10)
				sent = append(sent, weak.Make(&b[0]))
				st.feed(&pb.TCPData{SessionId: "s", Data: b})
			}
		}
		held := func() (n int) {
			st.feed(&pb.TCPData{SessionId: "_heartbeat"}) // the receive loop holds none
			st.feed(&pb.TCPData{SessionId: "_heartbeat"})
			synctest.Wait()
			runtime.GC()
			runtime.GC()
			for _, p := range sent {
				if p.Value() != nil {
					n++
				}
			}
			return n
		}
		upload()
		if n := held(); n != len(sent) {
			t.Fatalf("%d of %d frames held before the abort: the measure does not hold", n, len(sent))
		}
		st.feed(&pb.TCPData{SessionId: "s", Close: true, Abort: true})
		if n := held(); n != 0 {
			t.Errorf("after the abort, its handler still running, the agent holds %d of the session's %d frames", n, len(sent))
		}
		upload()
		if n := held(); n != 0 {
			t.Errorf("the agent holds %d frames that came after the abort", n)
		}
	})
}

// The relay's abort resets a target that takes nothing at once, also one
// that ended its own side: neither it nor the writer that waits for it
// holds the session's bytes until it reads on.
func TestAbortResetsAStuckTargetAtOnce(t *testing.T) {
	t.Parallel()
	for _, half := range []bool{false, true} {
		t.Run("half="+strconv.FormatBool(half), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newCutRig(t, creditMD, 0)
				defer r.end()
				if half {
					_ = r.target.CloseWrite()
					synctest.Wait()
				}
				r.upload(4 << 20)
				synctest.Wait()
				r.feed(&pb.TCPData{SessionId: "s", Close: true, Abort: true})
				synctest.Wait()
				got, err := io.ReadAll(r.target)
				if !errors.Is(err, link.ErrReset) || len(got) > queuePipeWindow {
					t.Errorf("the target read %d bytes, then %v; want what its buffer held at the abort, at most %d, then a reset", len(got), err, queuePipeWindow)
				}
			})
		})
	}
}

// A session that is cut while its target is still being dialled resets the
// target it then reaches, and leaves no mark in the tunnel, whether the dial
// succeeds or not.
func TestCutBeforeTheTargetIsReached(t *testing.T) {
	t.Parallel()
	cuts := map[string]func(*tcpTunnel, *bytequeue.Queue){
		"abort": func(tun *tcpTunnel, q *bytequeue.Queue) { tun.closeFrame("s", q, false, true) },
		"stall": func(tun *tcpTunnel, q *bytequeue.Queue) { tun.resetSession("s", q) },
	}
	for name, cut := range cuts {
		for _, reached := range []bool{true, false} {
			t.Run(name+"/reached="+strconv.FormatBool(reached), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					tun := &tcpTunnel{
						stream:   &fakeRelayStream{closed: map[string]bool{}},
						logger:   slog.New(slog.DiscardHandler),
						sendCh:   make(chan *pb.TCPData, tcpSendQueueFrames),
						stop:     make(chan struct{}),
						sendDone: make(chan struct{}),
						sessions: map[string]*bytequeue.Queue{}, aborts: map[string]func(bool){},
						peerHalf: map[*bytequeue.Queue]bool{}, lost: map[*bytequeue.Queue]bool{}, halfSent: map[*bytequeue.Queue]*halfEnd{},
					}
					go tun.runSender()
					defer close(tun.stop)
					target, agentEnd := newQueuePipe()
					target.cs = newCloseSync()
					agentEnd.cs = target.cs
					dialled := make(chan struct{})
					p := sessionPlan{dialNet: func(context.Context, string, string) (net.Conn, error) {
						<-dialled
						if !reached {
							return nil, errors.New("unreachable")
						}
						return agentEnd, nil
					}}
					q := tun.openSession("s")
					done := make(chan struct{})
					go func() { defer close(done); tun.serveRaw(t.Context(), "s", q, p, false) }()
					q.Push([]byte("part of an upload"))
					synctest.Wait()
					cut(tun, q)
					close(dialled)
					if reached {
						(&cutRig{target: target}).wantCutSoon(t)
						_ = target.Close()
					}
					<-done
					synctest.Wait()
					tun.mu.Lock()
					defer tun.mu.Unlock()
					if len(tun.lost) != 0 {
						t.Errorf("the tunnel still marks %d ended sessions cut", len(tun.lost))
					}
				})
			})
		}
	}
}

// wantCutSoon is wantCut once the agent's goroutines settled.
func (r *cutRig) wantCutSoon(t *testing.T) {
	t.Helper()
	synctest.Wait()
	r.wantCut(t)
}
