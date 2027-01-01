// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// FuzzE2EEStream plays a hostile visitor of an E2EE http share
// (and a backend that answers anything): the visitor's bytes after its
// TLS go to serveE2EEStream, the backend writes the second input and
// ends. The agent must not panic, must end once the visitor closed, and
// must leave no goroutine behind (the bubble's end fails on one still
// blocked).
func FuzzE2EEStream(f *testing.F) {
	ok := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), []byte(ok))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"), []byte(ok))
	f.Add([]byte("POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), []byte(ok+ok))
	f.Add([]byte("GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nframes"), []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nframes"))
	f.Add([]byte("CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\nraw"), []byte("HTTP/1.1 200 OK\r\n\r\nraw"))
	f.Add([]byte("POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc"), []byte("HTTP/1.1 100 Continue\r\n\r\n"+ok))
	f.Add([]byte("CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n"), []byte("0")) // left before an answer that never comes
	f.Fuzz(func(t *testing.T, visitor, backend []byte) {
		if len(visitor) > 16<<10 || len(backend) > 16<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			client, server := newMemConns()
			dial := func(context.Context, string, string) (net.Conn, error) {
				agentEnd, b := newMemConns()
				go func() { // the backend: its answer, whatever it was asked, the visitor's bytes dropped
					_, _ = b.Write(backend)
					_, _ = io.Copy(io.Discard, b)
					_ = b.Close()
				}()
				return agentEnd, nil
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveE2EEStream(server, "backend:80", "", netip.Addr{}, slog.New(slog.DiscardHandler), e2eeHeaderTimeout, dial)
			}()
			go func() { _, _ = io.Copy(io.Discard, client) }()
			_, _ = client.Write(visitor)
			synctest.Wait()
			_ = client.Close()
			select {
			case <-done:
			case <-bubbleAfter(5 * time.Minute):
				t.Fatal("the agent still serves a session five minutes after its visitor closed it")
			}
			bubbleSleep(10 * time.Minute) // a last request's transport drops its idle backend connection
		})
	})
}
