// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

// What a visitor of an E2EE http share may hold on the path that reads its
// requests itself (serveE2EEStream), beside net/http's own server.

// hostileHeadLimit is what a request head may make the agent hold:
// net/http's DefaultMaxHeaderBytes and some slack for the buffers.
const hostileHeadLimit = 4 << 20

// heapHeld is the live heap after a collection.
func heapHeld() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestHostileE2EEStreamBoundsTheRequestHead: a visitor that sends one
// header line that never ends must be refused once the head passed a
// bound, not have every byte kept.
func TestHostileE2EEStreamBoundsTheRequestHead(t *testing.T) {
	//serial: measures the process's heap
	for _, tc := range []struct {
		name  string
		first string // sent before the endless bytes
	}{
		{"first request", "GET / HTTP/1.1\r\nHost: a\r\nX-Fill: "},
		{"request line", "GET /"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					serveE2EEStream(server, "backend:80", "", netip.Addr{}, slog.New(slog.DiscardHandler), time.Minute,
						func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrClosedPipe })
				}()
				defer func() { _ = client.Close(); <-done }()
				go func() { _, _ = io.Copy(io.Discard, client) }() // a refusal's answer

				const total = 64 << 20
				before := heapHeld()
				if _, err := io.WriteString(client, tc.first); err != nil {
					t.Fatal(err)
				}
				chunk := bytes.Repeat([]byte("a"), 64<<10)
				sent := 0
				for sent < total {
					_ = client.SetWriteDeadline(time.Now().Add(10 * time.Second))
					n, err := client.Write(chunk)
					sent += n
					if err != nil {
						break // the agent ended the session: bounded
					}
				}
				held := int64(heapHeld()) - int64(before)
				t.Logf("sent %d MiB of one unended head; the agent holds %d MiB more heap", sent>>20, held>>20)
				if sent >= total {
					t.Errorf("the agent read %d MiB of a request head that never ended and still reads on (heap +%d MiB); want the session ended within %d MiB",
						sent>>20, held>>20, hostileHeadLimit>>20)
				}
			})
		})
	}
}

// TestHostileE2EEStreamBoundsTheIdleVisitor: a visitor that sends half a
// request head after its first request, then nothing, loses its session, and
// the backend its connection.
func TestHostileE2EEStreamBoundsTheIdleVisitor(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		backendAgent, backend := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveE2EEStream(server, "backend:80", "", netip.Addr{}, slog.New(slog.DiscardHandler), e2eeHeaderTimeout,
				func(context.Context, string, string) (net.Conn, error) { return backendAgent, nil })
		}()
		go func() { // the backend: answers the first request, then waits
			buf := make([]byte, 4096)
			if _, err := backend.Read(buf); err != nil {
				return
			}
			_, _ = io.WriteString(backend, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			_, _ = io.Copy(io.Discard, backend)
		}()
		if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, 64)
		if _, err := io.ReadAtLeast(client, resp, 10); err != nil {
			t.Fatal(err)
		}
		// half a second request, then silence
		if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost"); err != nil {
			t.Fatal(err)
		}
		const waited = 24 * time.Hour
		ctx, cancel := context.WithTimeout(t.Context(), waited)
		defer cancel()
		select {
		case <-done:
			return // the agent ended the idle session
		case <-ctx.Done():
		}
		t.Errorf("a visitor silent in the middle of its second request head still holds its session and the backend's connection after %v (the first head's bound is %v, serveHTTPConn's idle bound %v)",
			waited, e2eeHeaderTimeout, e2eeIdleTimeout)
		_ = client.Close()
		_ = backend.Close()
		<-done
	})
}

// TestHostileE2EELastRequestEndsWithItsVisitor: a request with
// "Connection: close" and no body goes through the pooled backend transport
// (serveLastRequest); when its visitor leaves while the backend is quiet (a
// long poll, an event stream with no event), the backend's request ends too.
func TestHostileE2EELastRequestEndsWithItsVisitor(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		polling := make(chan struct{})
		gone := make(chan struct{})
		release := make(chan struct{}) // the test's end, when the handler outlived its client
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			close(polling)
			select {
			case <-r.Context().Done(): // no event: it ends with its client
				close(gone)
			case <-release:
			}
		}))
		client, server := newMemConns()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveE2EEStream(server, "backend:80", "", netip.Addr{}, slog.New(slog.DiscardHandler), e2eeHeaderTimeout, backend.DialContext)
		}()
		if _, err := io.WriteString(client, "GET /poll HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		<-polling
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("the visitor's response: %v, %v", resp, err)
		}
		_ = client.Close() // the visitor leaves
		const waited = 24 * time.Hour
		select {
		case <-gone:
		case <-bubbleAfter(waited):
			t.Errorf("the visitor left, and %v later the backend's handler still runs: the agent holds its connection and a goroutine until the backend writes", waited)
			close(release)
		}
		<-done
		bubbleSleep(10 * time.Minute)
	})
}
