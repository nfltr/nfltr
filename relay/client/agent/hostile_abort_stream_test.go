// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net/http"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestRelayCannotLeaveAnAbortedSessionsBytesInTheAgent is
// TestRelayCannotLeaveAbortedSessionsInTheTunnel through the stream's own
// receive loop, with frames only: the relay opens an HTTP session, sends
// a request whose handler answers without reading its body, sends body
// bytes and ends the session, the stream staying up. Ended cleanly (the
// control), the bytes nobody read are freed with the session. Ended with
// the relay's abort, they must be freed too: the session is over either
// way.
func TestRelayCannotLeaveAnAbortedSessionsBytesInTheAgent(t *testing.T) {
	t.Parallel()
	const frames, frameLen = 8, 64 << 10
	run := func(t *testing.T, abort bool) (kept int) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			inHandler := make(chan struct{}, 1)
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				inHandler <- struct{}{}
				<-release // the body unread: a handler waiting on its backend
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusNoContent)
			})
			st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- serveTCPStream(ctx, st, sessionTargets{http: h, noRaw: true}, nil, nil, slog.New(slog.DiscardHandler), &tcpStreamGrowth{}, nil)
			}()
			defer func() { cancel(); close(st.stop); <-done }()

			st.feed(&pb.TCPData{SessionId: "s", TargetAddr: dataplane.HTTPSessionTarget, Open: true})
			st.feed(&pb.TCPData{SessionId: "s", Data: []byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000000\r\n\r\n")})
			<-inHandler
			var sent []weak.Pointer[byte]
			for range frames {
				b := make([]byte, frameLen)
				sent = append(sent, weak.Make(&b[0]))
				st.feed(&pb.TCPData{SessionId: "s", Data: b})
			}
			st.feed(&pb.TCPData{SessionId: "s", Close: true, Abort: abort})
			synctest.Wait()
			close(release)
			pause(5 * time.Second) // the handler answered, its server closed the session (net/http lingers 500 ms)
			synctest.Wait()
			if !st.wasClosed("s") {
				t.Fatal("the agent did not end the session: the test's premise does not hold")
			}
			// One more frame, so the receive loop holds none of the session's.
			st.feed(&pb.TCPData{SessionId: "_heartbeat"})
			st.feed(&pb.TCPData{SessionId: "_heartbeat"})
			synctest.Wait()
			runtime.GC()
			runtime.GC()
			for _, p := range sent {
				if p.Value() != nil {
					kept++
				}
			}
		})
		return kept
	}
	if kept := run(t, false); kept != 0 {
		t.Fatalf("control: after a clean close the agent still holds %d of %d unread frames: the measure does not hold", kept, frames)
	}
	if kept := run(t, true); kept != 0 {
		t.Errorf("the relay ended an HTTP session with its abort after %d body frames its handler did not read; the session is over and the agent still holds %d of them (%d KiB), until the stream ends; after a clean close it holds none", frames, kept, kept*frameLen>>10)
	}
}
