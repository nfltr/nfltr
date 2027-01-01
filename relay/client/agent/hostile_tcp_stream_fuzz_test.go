// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// FuzzTCPStream plays a hostile relay on an agent's ConnectTCP
// stream: the input is the relay's response header (credit, end ack, end
// done) and its frames (opens, data, closes, half closes, aborts, control
// frames, for a few session ids, in any order), served by serveTCPStream
// with raw targets and HTTP sessions in memory. The agent must not panic,
// must return once the stream ends, and must leave no goroutine behind
// (the bubble's end fails on one still blocked).
func FuzzTCPStream(f *testing.F) {
	frame := func(flags, sid byte, data string) []byte {
		return append([]byte{flags, sid, byte(len(data))}, data...)
	}
	join := func(hdr byte, frames ...[]byte) []byte {
		out := []byte{hdr}
		for _, fr := range frames {
			out = append(out, fr...)
		}
		return out
	}
	const (
		fOpen, fClose, fHalf, fAbort, fAnswer, fHTTP, fBig = 1, 2, 4, 8, 16, 32, 64
	)
	f.Add(join(0, frame(fOpen, 0, ""), frame(0, 0, "hello"), frame(fClose, 0, "")))
	f.Add(join(7, frame(fOpen|fAnswer, 1, ""), frame(0, 1, "hello"), frame(fClose|fHalf, 1, ""), frame(0, 5, "s1"), frame(0, 6, "s1"), frame(fClose, 1, "")))
	f.Add(join(1, frame(fOpen, 0, ""), frame(fBig, 0, "x"), frame(fBig, 0, "x"), frame(0, 4, "s0 1"), frame(fClose|fAbort, 0, "")))
	f.Add(join(3, frame(fOpen|fHTTP, 2, ""), frame(0, 2, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), frame(fClose|fHalf, 2, "")))
	f.Add(join(2, frame(fOpen, 0, ""), frame(fOpen, 0, ""), frame(fClose|fHalf, 0, ""), frame(fClose|fHalf, 0, ""), frame(0, 7, "dial"), frame(0, 8, "x"), frame(0, 9, "")))
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 || len(in) > 4<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			md := metadata.MD{}
			hdr := in[0]
			if hdr&1 != 0 {
				md.Set(dataplane.CreditHeader, strconv.Itoa(tcpDataWindow))
			}
			if hdr&2 != 0 {
				md.Set(dataplane.EndAckHeader, "1")
			}
			if hdr&4 != 0 {
				md.Set(dataplane.EndDoneHeader, "1")
			}
			stream := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), md: md, closed: map[string]bool{}}

			// targets: echoes, or (every other one) targets that read nothing
			var mu sync.Mutex
			var targets []*QueueConn
			var wg sync.WaitGroup
			ending := make(chan struct{})
			dial := func(context.Context, string, string) (net.Conn, error) {
				target, agentEnd := newQueuePipe()
				mu.Lock()
				n := len(targets)
				targets = append(targets, target)
				mu.Unlock()
				wg.Go(func() {
					if n%2 == 1 {
						<-ending
						_ = target.Reset()
						return
					}
					_, _ = io.Copy(target, target)
					_ = target.Close()
				})
				return agentEnd, nil
			}
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, "ok")
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := sessionTargets{forwardAddr: "mem:1", http: h, dial: dial, stall: 50 * time.Millisecond}
			done := make(chan struct{}) // closed once the agent ended the stream (its end, or a credit violation)
			go func() {
				defer close(done)
				_ = serveTCPStream(ctx, stream, st, nil, nil, slog.New(slog.DiscardHandler), &tcpStreamGrowth{}, nil)
			}()

			ids := []string{"s0", "s1", "s2", "s3", dataplane.WindowSID, dataplane.EndAckSID, dataplane.EndDoneSID, dataplane.AgentLinkSID, "_other", ""}
			big := make([]byte, 600<<10)
			for p := in[1:]; len(p) >= 3; {
				flags, sid, n := p[0], p[1], int(p[2])
				p = p[3:]
				n = min(n, len(p))
				data := p[:n]
				p = p[n:]
				fr := &pb.TCPData{
					SessionId: ids[int(sid)%len(ids)],
					Open:      flags&fOpen != 0,
					Close:     flags&fClose != 0,
					Half:      flags&fHalf != 0,
					Abort:     flags&fAbort != 0,
					Answer:    flags&fAnswer != 0,
					Data:      append([]byte(nil), data...),
				}
				if flags&fHTTP != 0 {
					fr.TargetAddr = dataplane.HTTPSessionTarget
				}
				if flags&fBig != 0 && !fr.Open && !fr.Close {
					fr.Data = big
				}
				select {
				case stream.in <- fr:
				case <-done:
				}
			}
			synctest.Wait()
			close(stream.stop)
			select {
			case <-done:
			case <-bubbleAfter(time.Minute):
				t.Fatal("serveTCPStream did not return within a minute of its stream's end")
			}
			close(ending)
			mu.Lock()
			for _, c := range targets {
				_ = c.Reset()
			}
			mu.Unlock()
			wg.Wait()
			// every bounded wait of a session's end (psCloseBound, the HTTP
			// server's idle bound) runs out before the bubble checks for
			// goroutines left
			bubbleSleep(psCloseBound + time.Minute)
		})
	})
}
