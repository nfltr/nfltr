// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
)

// visitorSession is serveE2EEStream over an in-memory connection whose
// backend is app; done closes at its end. Call it in a bubble.
func visitorSession(t *testing.T, from netip.Addr, app func(net.Conn)) (*memConn, chan struct{}) {
	t.Helper()
	client, server := newMemConns()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveE2EEStream(server, "backend:80", "", from, slog.New(slog.DiscardHandler), e2eeHeaderTimeout,
			func(context.Context, string, string) (net.Conn, error) {
				agentEnd, b := newMemConns()
				go func() { app(b); _ = b.Close() }()
				return agentEnd, nil
			})
	}()
	return client, done
}

func mustWrite(t *testing.T, w io.Writer, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
}

// endsAfter is how long the session goes on from now, at most a day.
func endsAfter(t *testing.T, done chan struct{}) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-done:
	case <-bubbleAfter(24 * time.Hour):
		t.Fatal("the session goes on after a day")
	}
	return time.Since(start)
}

// The bounds on a quiet visitor never end a session in use, however long it
// takes or how quiet it is.
func TestE2EEStreamKeepsSessionsInUse(t *testing.T) {
	t.Parallel()
	const pieces = 30
	for _, tc := range []struct {
		name string
		app  func(net.Conn)
		run  func(*testing.T, *memConn, *bufio.Reader)
	}{
		{"a download with pauses past the idle bound", func(b net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(b))
			_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(pieces)+"\r\n\r\n")
			for range pieces {
				bubbleSleep(10 * time.Minute)
				_, _ = b.Write([]byte("x"))
			}
			_, _ = io.Copy(io.Discard, b)
		}, func(t *testing.T, c *memConn, br *bufio.Reader) {
			mustWrite(t, c, "GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
			wantBody(t, br, strings.Repeat("x", pieces))
		}},
		{"an answer that takes an hour, then the next request", func(b net.Conn) {
			br := bufio.NewReader(b)
			for {
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				bubbleSleep(time.Hour)
				_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}, func(t *testing.T, c *memConn, br *bufio.Reader) {
			for range 3 {
				mustWrite(t, c, "GET /poll HTTP/1.1\r\nHost: a\r\n\r\n")
				wantBody(t, br, "ok")
				bubbleSleep(e2eeIdleTimeout - time.Second)
			}
		}},
		{"an upload with pauses", func(b net.Conn) {
			req, err := http.ReadRequest(bufio.NewReader(b))
			if err != nil {
				return
			}
			n, _ := io.Copy(io.Discard, req.Body)
			_, _ = fmt.Fprintf(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n%02d", n)
			_, _ = io.Copy(io.Discard, b)
		}, func(t *testing.T, c *memConn, br *bufio.Reader) {
			mustWrite(t, c, "PUT /up HTTP/1.1\r\nHost: a\r\nContent-Length: "+strconv.Itoa(pieces)+"\r\n\r\n")
			for range pieces {
				bubbleSleep(bodyStallTimeout - time.Second)
				mustWrite(t, c, "x")
			}
			wantBody(t, br, strconv.Itoa(pieces))
		}},
		{"an upgrade answered after an hour, its first frame sent before", func(b net.Conn) {
			br := bufio.NewReader(b)
			_, _ = http.ReadRequest(br)
			bubbleSleep(time.Hour)
			_, _ = io.WriteString(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
			_, _ = io.Copy(b, br)
		}, func(t *testing.T, c *memConn, br *bufio.Reader) {
			mustWrite(t, c, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\nfirst")
			if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("%v, %v", resp, err)
			}
			mustWrite(t, c, "second")
			got := make([]byte, len("firstsecond"))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != "firstsecond" {
				t.Fatalf("the app's echo: %q, %v", got, err)
			}
		}},
		{"a WebSocket quiet for a day", func(b net.Conn) {
			br := bufio.NewReader(b)
			if req, err := http.ReadRequest(br); err == nil {
				_, _ = io.Copy(io.Discard, req.Body)
			}
			_, _ = io.WriteString(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_, _ = io.Copy(b, br)
		}, func(t *testing.T, c *memConn, br *bufio.Reader) {
			mustWrite(t, c, "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 2\r\n\r\nhi") // its body's bound ends with the body
			if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("%v, %v", resp, err)
			}
			for range 2 {
				bubbleSleep(24 * time.Hour)
				mustWrite(t, c, "ping")
				got := make([]byte, 4)
				if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
					t.Fatalf("the WebSocket's echo: %q, %v", got, err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, done := visitorSession(t, netip.Addr{}, tc.app)
				tc.run(t, c, bufio.NewReader(c))
				_ = c.Close()
				endsAfter(t, done)
			})
		})
	}
}

func wantBody(t *testing.T, br *bufio.Reader, want string) {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != want {
		t.Fatalf("body %q, %v; want %q", b, err, want)
	}
}

// Every state in which the visitor owes the session something ends it at
// that state's bound.
func TestE2EEStreamEndsAQuietVisitor(t *testing.T) {
	t.Parallel()
	answers := func(b net.Conn) {
		br := bufio.NewReader(b)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	}
	for _, tc := range []struct {
		name  string
		app   func(net.Conn)
		sends string
		read  int // bytes of the answer the visitor waits for
		half  bool
		want  time.Duration
	}{
		{"idle after its response", answers, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 10, false, e2eeIdleTimeout},
		{"half a second head", answers, "GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HT", 10, false, e2eeHeaderTimeout},
		{"half a body", answers, "PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nx", 0, false, bodyStallTimeout},
		{"after a refused upgrade", answers, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n", 10, false, e2eeIdleTimeout},
		{"an app that is not HTTP", func(b net.Conn) {
			_, _ = io.WriteString(b, "220 mail\r\n")
			_, _ = io.Copy(io.Discard, b)
		}, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 10, false, e2eeIdleTimeout},
		{"gone, and the app takes no notice", func(b net.Conn) {
			_, _ = io.Copy(io.Discard, b)
			bubbleSleep(48 * time.Hour)
		}, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0, true, goneQuietTimeout},
		{"gone before the answer to its upgrade", func(b net.Conn) {
			_, _ = io.Copy(io.Discard, b)
			bubbleSleep(48 * time.Hour)
		}, "PUT / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: x\r\nContent-Length: 2\r\n\r\nhi", 0, true, goneQuietTimeout},
		{"gone with more requests sent than are kept", func(b net.Conn) {
			_, _ = io.Copy(io.Discard, b)
			bubbleSleep(48 * time.Hour)
		}, strings.Repeat("GET / HTTP/1.1\r\nHost: a\r\n\r\n", watchQueue+9), 0, true, goneQuietTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, done := visitorSession(t, netip.Addr{}, tc.app)
				mustWrite(t, c, tc.sends)
				if tc.read > 0 {
					if _, err := io.ReadFull(c, make([]byte, tc.read)); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				if tc.half {
					bubbleSleep(bodyStallTimeout + time.Second) // its body's bound ended with the body
					_ = c.CloseWrite()
				}
				if got := endsAfter(t, done); got != tc.want {
					t.Errorf("the session ended after %v, want %v", got, tc.want)
				}
				_ = c.Close()
				if tc.half {
					bubbleSleep(48 * time.Hour) // the app's end
				}
			})
		})
	}
}

// A visitor that half-closed after its request still gets a response that
// keeps coming, on both backend paths.
func TestE2EEStreamHalfClosedVisitorGetsASlowResponse(t *testing.T) {
	t.Parallel()
	const pieces = 30
	for _, last := range []string{"", "Connection: close\r\n"} {
		t.Run("last="+strconv.FormatBool(last != ""), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, done := visitorSession(t, netip.Addr{}, func(b net.Conn) {
					_, _ = http.ReadRequest(bufio.NewReader(b))
					_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(pieces)+"\r\n\r\n")
					for range pieces {
						bubbleSleep(goneQuietTimeout - time.Second)
						_, _ = b.Write([]byte("x"))
					}
				})
				mustWrite(t, c, "GET / HTTP/1.1\r\nHost: a\r\n"+last+"\r\n")
				_ = c.CloseWrite()
				wantBody(t, bufio.NewReader(c), strings.Repeat("x", pieces))
				_ = c.Close()
				endsAfter(t, done)
				bubbleSleep(10 * time.Minute) // the pooled connection's idle bound
			})
		})
	}
}

// A request head up to the bound goes on, one past it is answered 431, and
// neither leaves its visitor charged.
func TestE2EEStreamRequestHeadBound(t *testing.T) {
	t.Parallel()
	from := netip.MustParseAddr("192.0.2.77")
	for _, tc := range []struct {
		size int
		want int
	}{{maxRequestHead - 8<<10, http.StatusOK}, {maxRequestHead + 8<<10, http.StatusRequestHeaderFieldsTooLarge}} {
		synctest.Test(t, func(t *testing.T) {
			c, done := visitorSession(t, from, func(b net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(b))
				if err == nil && len(req.Header.Get("X-Fill")) == tc.size {
					_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}
				_, _ = io.Copy(io.Discard, b)
			})
			go func() {
				_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a\r\nX-Fill: "+strings.Repeat("a", tc.size)+"\r\n\r\n")
			}()
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil || resp.StatusCode != tc.want {
				t.Fatalf("a head of %d bytes: %v, %v; want %d", tc.size, resp, err, tc.want)
			}
			_ = c.Close()
			endsAfter(t, done)
		})
	}
	requestHeads.mu.Lock()
	defer requestHeads.mu.Unlock()
	if n := requestHeads.held[sourceKey(from)]; n != 0 {
		t.Errorf("the visitor is still charged %d bytes", n)
	}
}

// A member's requests to a service that is told who calls (IdentityHTTP) have
// the same bound.
func TestRewrittenRequestHeadBound(t *testing.T) {
	t.Parallel()
	sw := newSwitchWatch(nil)
	defer sw.end()
	in := io.MultiReader(strings.NewReader("GET / HTTP/1.1\r\nHost: a\r\nX-Fill: "), repeatReader("a"))
	err := rewriteRequests(io.LimitReader(in, 64<<20), io.Discard, sw, func(http.Header) error { return nil })
	if !errors.Is(err, errHeadTooLarge) {
		t.Fatalf("an endless head: %v, want %v", err, errHeadTooLarge)
	}
}

func TestByteBudget(t *testing.T) {
	t.Parallel()
	b := newByteBudget(100, 40)
	for i, step := range []struct {
		source string
		n      int64
		want   bool
	}{
		{"a", 30, true}, {"a", 11, false}, {"a", 10, true}, {"a", 1, false}, // its share
		{"b", 50, true},  // one piece past its share
		{"b", 1, false},  // and nothing more
		{"c", 11, false}, // past all sources' limit
		{"c", 10, true},
	} {
		if got := b.take(step.source, step.n); got != step.want {
			t.Fatalf("step %d: take(%s, %d) = %v", i, step.source, step.n, got)
		}
	}
	b.give("a", 40)
	b.give("b", 50)
	b.give("c", 10)
	if b.total != 0 || len(b.held) != 0 {
		t.Fatalf("left after all was given back: %d, %v", b.total, b.held)
	}
}

func TestVisitorSourceKey(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"192.0.2.1":                "192.0.2.1",
		"::ffff:192.0.2.1":         "192.0.2.1",
		"2001:db8:1:2:3:4:5:6":     "2001:db8:1:2::/64",
		"192.0.2.1, 198.51.100.12": "192.0.2.1",
		"":                         "",
		"unknown":                  "",
	} {
		if got := forwardedSource(in); got != want {
			t.Errorf("forwardedSource(%q) = %q, want %q", in, got, want)
		}
	}
}

// Twenty visitors who read a large text body all get every byte, those past
// the budget included; a page is rewritten whatever large bodies are held;
// and once all are sent nothing stays charged.
func TestRewriteBudgetNeverCutsABody(t *testing.T) {
	t.Parallel()
	budget := newRewriteBudget()
	fwd := resolvedForward{targetBase: "http://localhost:8080", rewrites: budget}
	respond := func(size int, length int64) *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, ContentLength: length,
			Body: io.NopCloser(io.LimitReader(repeatReader("http://localhost:8080/ "), int64(size)))}
	}
	var releases []func()
	rewrittenLarge := 0
	for i := range 20 {
		size := 6<<20 + i
		length := int64(size)
		if i%2 == 1 {
			length = -1 // a body with no length is charged as it is read
		}
		resp := respond(size, length)
		body, _, rewritten, release, err := responseBody(resp, fwd, "", "198.51.100."+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
		if rewritten {
			rewrittenLarge++
			continue
		}
		if n, err := io.Copy(io.Discard, body); err != nil || n != int64(size) {
			t.Fatalf("body %d past the budget: %d of %d bytes, %v", i, n, size, err)
		}
	}
	if rewrittenLarge == 0 || rewrittenLarge == 20 {
		t.Fatalf("%d of 20 large bodies rewritten: the budget was not reached, or gave nothing", rewrittenLarge)
	}
	if left := budget.large.max - budget.large.total; !budget.large.take("198.51.100.200", left) {
		t.Fatalf("the last %d bytes of the budget were refused", left)
	}
	releases = append(releases, func() { budget.large.give("198.51.100.200", budget.large.held["198.51.100.200"]) })
	page, _, rewritten, release, err := responseBody(respond(200<<10, 200<<10), fwd, "", "203.0.113.9")
	if err != nil || !rewritten {
		t.Fatalf("a page beside them: rewritten=%v, %v", rewritten, err)
	}
	if b, _ := io.ReadAll(page); bytes.Contains(b, []byte("localhost")) {
		t.Fatal("the page still names the backend")
	}
	release()
	for _, r := range releases {
		r()
	}
	if budget.small.total != 0 || budget.large.total != 0 {
		t.Fatalf("still charged: %d small, %d large", budget.small.total, budget.large.total)
	}
}

type repeatReader string

func (r repeatReader) Read(p []byte) (int, error) {
	n := 0
	for n+len(r) <= len(p) {
		n += copy(p[n:], r)
	}
	if n == 0 {
		n = copy(p, r)
	}
	return n, nil
}

// A body past the budget reaches the relay as one chunked response: every
// byte once, one last chunk, for sizes around the chunk's.
func TestSendResponseOverBudgetBody(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, overBudgetChunk - 1, overBudgetChunk, overBudgetChunk + 1, 3 * overBudgetChunk} {
		budget := &rewriteBudget{small: newByteBudget(0, 0), large: newByteBudget(0, 0)}
		want := bytes.Repeat([]byte("ab\n"), size/3+1)[:size]
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			ContentLength: int64(size), Body: io.NopCloser(bytes.NewReader(want))}
		var got []byte
		lasts, chunks := 0, 0
		_, err := sendResponse(t.Context(), func(m *pb.HTTPProxyResponse) error {
			got = append(got, m.Response.Payload...)
			chunks++
			if !chunking.IsChunked(m.Response.Headers) || chunking.IsLastChunk(m.Response.Headers) {
				lasts++
			}
			return nil
		}, resp, newTestProxyRequest(http.MethodGet, "/x"), resolvedForward{targetBase: "http://b", rewrites: budget}, nil)
		if err != nil || !bytes.Equal(got, want) || lasts != 1 {
			t.Errorf("size %d: %d bytes in %d chunks, %d last, %v", size, len(got), chunks, lasts, err)
		}
	}
}
