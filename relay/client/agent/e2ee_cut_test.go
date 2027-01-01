// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/tlsend"
)

// cutEnd is how a backend's stream ended: what it read, and io.ReadAll's
// error (nil: a clean end of stream, the client's own half close as far
// as the backend can tell).
type cutEnd struct {
	got []byte
	err error
}

// The upload of a longer script, as far as the relay let it through.
const cutEndUpload = "BEGIN; DELETE FROM orders; -- "

// TestRelayCannotEndAnUpgradedE2EESessionCleanlyAtTheBackend: an E2EE
// HTTP session (a share's TLS ending at the agent, the relay passing its
// records) that the backend switched to a byte stream (101 to an Upgrade,
// 2xx to a CONNECT). The relay ends the visitor's direction between two
// TLS records, with no close_notify from the visitor. crypto/tls reads
// that end as io.EOF, as the visitor's own; the session's record of it
// (e2eeServerTLS, cutOf) resets the backend's connection on both paths,
// the stream path's own copy and the HTTP path's reverse proxy, where a
// half close would hand the backend the truncated stream and a clean end.
func TestRelayCannotEndAnUpgradedE2EESessionCleanlyAtTheBackend(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"stream", "http"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			e := upgradedEnd(t, path, func(_ *tls.Conn, visitor net.Conn) error {
				// The relay's cut: the visitor's direction ends under its
				// TLS, between two records, with no close_notify.
				return visitor.(*net.TCPConn).CloseWrite()
			})
			if e.err == nil {
				t.Fatalf("the relay ended the visitor's direction of an upgraded E2EE session after %d bytes, with no close_notify from the visitor, yet the backend read %q and then a clean end of its stream (a FIN: io.ReadAll returned nil): the agent's TLS read the cut as the visitor's end and half closed the backend",
					len(cutEndUpload), e.got)
			}
		})
	}
}

// TestVisitorsOwnEndHalfClosesAnUpgradedBackend: the visitor's own end of
// its stream (its close_notify) still reaches the backend as a clean end
// after every byte, on both paths: only a cut is a reset.
func TestVisitorsOwnEndHalfClosesAnUpgradedBackend(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"stream", "http"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			e := upgradedEnd(t, path, func(cl *tls.Conn, _ net.Conn) error { return cl.CloseWrite() })
			if e.err != nil || string(e.got) != cutEndUpload {
				t.Fatalf("the visitor ended its stream itself (close_notify) after %q; the backend read %q and %v, want all of it and a clean end", cutEndUpload, e.got, e.err)
			}
		})
	}
}

// upgradedEnd runs one E2EE HTTP session on path (stream: the stream
// path; http: the HTTP path) whose backend switches protocols, has the
// visitor send cutEndUpload and end its direction with end, and returns
// how the backend's stream ended.
func upgradedEnd(t *testing.T, path string, end func(cl *tls.Conn, visitor net.Conn) error) cutEnd {
	t.Helper()
	cert, _, err := generateSelfSignedCert("cutend")
	if err != nil {
		t.Fatal(err)
	}
	cfg := newE2EETLSConfig(cert, "cutend")
	var wrap func(http.Handler) http.Handler // nil: the stream path
	if path == "http" {
		wrap = func(h http.Handler) http.Handler { return h }
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	backend := make(chan cutEnd, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			backend <- cutEnd{nil, err}
			return
		}
		defer c.Close() //nolint:errcheck
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			backend <- cutEnd{nil, err}
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: sql\r\nConnection: Upgrade\r\n\r\n")
		got, err := io.ReadAll(br) // nil: a clean end (a FIN)
		backend <- cutEnd{got, err}
	}()

	visitor, agentEnd := tcpPair(t)
	t.Cleanup(func() { _ = visitor.Close(); _ = agentEnd.Close() })
	_ = visitor.SetDeadline(time.Now().Add(30 * time.Second))
	u, _ := url.Parse("http://" + ln.Addr().String())
	go serveE2EEConn(e2eeServerTLS(agentEnd, cfg.tlsConfig), u, false, netip.Addr{}, wrap, slog.New(slog.DiscardHandler), e2eeHeaderTimeout, nil)

	cl := tls.Client(visitor, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // test-only self-signed cert
	if _, err := io.WriteString(cl, "GET /load HTTP/1.1\r\nHost: x\r\nUpgrade: sql\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(cl), nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	if _, err := io.WriteString(cl, cutEndUpload); err != nil {
		t.Fatal(err)
	}
	if err := end(cl, visitor); err != nil {
		t.Fatal(err)
	}
	return <-backend
}

// TestCutSessionResetsOnlyTheBackendConnItHolds: the pooled backend
// connection a cut session's request holds is reset where the transport
// closes it, and takes no more bytes; one whose request ended before the
// cut went back to the pool and is the next session's, untouched.
func TestCutSessionResetsOnlyTheBackendConnItHolds(t *testing.T) {
	t.Parallel()
	took := func(bc *backendConn) http.Handler { // a round trip that takes bc from the pool
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{Conn: bc})
		})
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ended := func(far net.Conn) error { // how the backend's stream ends
		_ = far.SetDeadline(time.Now().Add(30 * time.Second))
		_, err := io.ReadAll(far)
		return err
	}

	// Held when its session is cut: no more bytes, and a reset at its close.
	near, far := tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	held, s := &backendConn{Conn: near}, &e2eeCut{}
	s.hold(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		took(held).ServeHTTP(w, r)
		s.cut.Store(true) // cut while its request runs
	}), nil, req)
	if _, err := held.Write([]byte("the rest")); err == nil {
		t.Error("a cut session's backend connection took more bytes")
	}
	_ = held.Close()
	if err := ended(far); err == nil {
		t.Error("a cut session's backend connection ended cleanly at its close, want a reset")
	}

	// Its request ended before the cut: the pool's again, closed cleanly;
	// and the next session's request takes it whatever the first one is.
	near, far = tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	pooled, first := &backendConn{Conn: near}, &e2eeCut{}
	first.hold(took(pooled), nil, req)
	first.cut.Store(true)
	if _, err := pooled.Write([]byte("next")); err != nil {
		t.Errorf("a pooled backend connection refused bytes after a session that no longer holds it was cut: %v", err)
	}
	(&e2eeCut{}).hold(took(pooled), nil, req)
	if err := pooled.CloseWrite(); err != nil {
		t.Errorf("half close of another session's backend connection: %v", err)
	}
	if err := ended(far); err != nil {
		t.Errorf("another session's backend connection ended with %v, want a clean end", err)
	}
}

// logLines collects a logger's output across goroutines.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestRelayCannotCutAUnixTargetsUploadUnreported: a tcp service whose
// target is a unix socket (forward: unix:/path, services.go) behind an
// end-to-end session. The agent's join sees the relay's cut
// (tlsend.ErrTruncated) and aborts the target, which for a TCP target is
// an RST; a unix socket has no reset (its close is a clean end of stream
// for the program on it, whatever this end does), so the serving
// machine's log says so, naming the socket and what to use instead.
func TestRelayCannotCutAUnixTargetsUploadUnreported(t *testing.T) {
	//serial: replaces the process's default logger
	var log logLines
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	dir, err := os.MkdirTemp("", "cut")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	backend := make(chan cutEnd, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			backend <- cutEnd{nil, err}
			return
		}
		defer c.Close() //nolint:errcheck
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		got, err := io.ReadAll(c)
		backend <- cutEnd{got, err}
	}()
	target, _, err := dialTarget(t.Context(), "unix", ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	notified := cutJoin(t, target)
	e := <-backend
	if <-notified {
		t.Fatal("the agent's TLS read a close_notify: the session was not cut, nothing was tested")
	}
	if string(e.got) != cutEndUpload {
		t.Fatalf("the unix: target read %q (%v), want what arrived before the cut, %q", e.got, e.err, cutEndUpload)
	}
	if got := log.String(); !strings.Contains(got, "a session to a unix socket target was cut before its end") || !strings.Contains(got, ln.Addr().String()) || !strings.Contains(got, "use a TCP target") {
		t.Fatalf("the relay cut the client's upload after %d bytes and the unix: target read them and its stream's end (%v); the serving machine's log does not say so: %q",
			len(cutEndUpload), e.err, got)
	}
}

// TestCleanUnixTargetSessionIsNotReported: a session the client ended
// itself logs nothing; neither does a cut one whose target is not a unix
// socket (it is reset).
func TestCleanUnixTargetSessionIsNotReported(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	logger := slog.New(slog.DiscardHandler)
	if reportUnreset(logger, &net.UnixConn{}, nil) {
		t.Error("a clean end of a unix target's session was reported as a cut")
	}
	if reportUnreset(logger, a, tlsend.ErrTruncated) {
		t.Error("a cut session whose target is no unix socket was reported")
	}
}

// cutJoin joins target, as the agent does for an admitted nf1 or
// organisation session (join: joinTarget, peerlink.Join), to an
// end-to-end TLS session whose client wrote cutEndUpload and whose
// carrier then ended the client's direction with no close_notify. Once
// the join returned, notified gets whether the agent's TLS read a
// close_notify (false: it knew the end for a cut).
func cutJoin(t *testing.T, target net.Conn) (notified <-chan bool) {
	t.Helper()
	cert, _, err := generateSelfSignedCert("cutjoin")
	if err != nil {
		t.Fatal(err)
	}
	client, agentEnd := tcpPair(t)
	t.Cleanup(func() { _ = client.Close(); _ = agentEnd.Close() })
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	_ = agentEnd.SetDeadline(time.Now().Add(30 * time.Second))
	tc := tlsend.Server(agentEnd, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13})
	n := make(chan bool, 1)
	go func() {
		if tc.Handshake() == nil {
			join(tc, nil, target)
		}
		n <- tc.Notified()
	}()
	cl := tls.Client(client, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test-only self-signed cert
	if _, err := io.WriteString(cl, cutEndUpload); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil { // the relay's cut
		t.Fatal(err)
	}
	return n
}

// failingBody is a request body that fails after its first bytes.
type failingBody struct{ sent bool }

func (b *failingBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, "a part"), nil
	}
	return 0, io.ErrUnexpectedEOF
}
func (*failingBody) Close() error { return nil }

// TestShortBodyResetsItsBackendConnAndNoOthers: a backend connection
// closed while its request's body is short of its declared end is reset,
// whoever closes it and whenever (the transport does, on its own
// goroutine, when the visitor's stream ended); the session's later
// requests run on, and a body read whole lets its connection end cleanly.
func TestShortBodyResetsItsBackendConnAndNoOthers(t *testing.T) {
	t.Parallel()
	s := &e2eeCut{}
	ended := func(far net.Conn) error {
		_ = far.SetDeadline(time.Now().Add(30 * time.Second))
		_, err := io.ReadAll(far)
		return err
	}
	serve := func(bc *backendConn, body io.ReadCloser, length int64, closeDuring bool) {
		req := httptest.NewRequest(http.MethodPost, "/", body)
		req.ContentLength = length
		s.hold(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{Conn: bc})
			if closeDuring {
				_ = bc.Close() // before the body's reader said anything
				return
			}
			_, _ = io.Copy(bc, r.Body)
		}), nil, req)
	}

	near, far := tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	serve(&backendConn{Conn: near}, &failingBody{}, 1000, true)
	if err := ended(far); err == nil {
		t.Error("a backend connection closed while its request's body was short ended cleanly, want a reset")
	}

	near, far = tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	short := &backendConn{Conn: near}
	serve(short, &failingBody{}, 1000, false)
	_ = short.Close() // the transport's, after the handler returned
	if err := ended(far); err == nil {
		t.Error("a backend connection closed after its request's body failed ended cleanly, want a reset")
	}
	if s.cut.Load() {
		t.Error("one request's short body cut its whole session: the visitor's later requests fail")
	}

	near, far = tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	whole := &backendConn{Conn: near}
	serve(whole, io.NopCloser(strings.NewReader("a whole body")), int64(len("a whole body")), false)
	_ = whole.Close()
	if err := ended(far); err != nil {
		t.Errorf("the session's next request, its body whole: its backend connection ended with %v, want a clean end", err)
	}
}

// scriptedConn is a transport whose reads return what the test scripts.
type scriptedConn struct {
	net.Conn
	reads []func(p []byte) (int, error)
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	r := c.reads[0]
	c.reads = c.reads[1:]
	return r(p)
}

// timeoutErr is a transport's own name for a passed deadline.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestCutWatchTellsAnEndFromADeadline: a passed read deadline (net/http
// ends its background reads with one between a session's requests) is
// not the transport's end, by either name for it; an end that comes with
// the last bytes is handed on after them, on a read of its own (they may
// hold the close_notify, after which crypto/tls reads no more); an end
// that is read is a cut.
func TestCutWatchTellsAnEndFromADeadline(t *testing.T) {
	t.Parallel()
	s := &e2eeCut{}
	w := &cutWatch{s: s, Conn: &scriptedConn{reads: []func([]byte) (int, error){
		func([]byte) (int, error) { return 0, os.ErrDeadlineExceeded },
		func([]byte) (int, error) { return 0, timeoutErr{} },
		func(p []byte) (int, error) { return copy(p, "tail"), io.EOF },
	}}}
	p := make([]byte, 8)
	for range 2 {
		if _, err := w.Read(p); err == nil || s.cut.Load() {
			t.Fatalf("a passed deadline: err %v, cut %v; want the error and no cut", err, s.cut.Load())
		}
	}
	if n, err := w.Read(p); n != 4 || err != nil || s.cut.Load() {
		t.Fatalf("the last bytes with the end: %d, %v, cut %v; want the 4 bytes alone", n, err, s.cut.Load())
	}
	if n, err := w.Read(p); n != 0 || err != io.EOF || !s.cut.Load() {
		t.Fatalf("the end, read after them: %d, %v, cut %v; want io.EOF and the cut", n, err, s.cut.Load())
	}
}

// TestCutSessionNeverHoldsAnHTTP2BackendConn: an https backend's HTTP/2
// connection carries the requests of every session at once, so a cut
// session never makes it its own: it would take the others' requests
// down with it.
func TestCutSessionNeverHoldsAnHTTP2BackendConn(t *testing.T) {
	t.Parallel()
	cert, _, err := generateSelfSignedCert("h2backend")
	if err != nil {
		t.Fatal(err)
	}
	near, far := tcpPair(t)
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	_ = near.SetDeadline(time.Now().Add(30 * time.Second))
	_ = far.SetDeadline(time.Now().Add(30 * time.Second))
	srv := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13})
	go func() { _ = srv.Handshake() }()
	bc := &backendConn{Conn: near}
	tc := tls.Client(bc, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // test-only self-signed cert
	if err := tc.Handshake(); err != nil || tc.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("handshake: %v, protocol %q", err, tc.ConnectionState().NegotiatedProtocol)
	}
	s := &e2eeCut{}
	var got atomic.Pointer[backendConn]
	ctx := (&held{s: s}).taking(t.Context(), &got)
	httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{Conn: tc})
	s.cut.Store(true)
	if got.Load() != nil || bc.isCut() {
		t.Fatal("a cut session holds an HTTP/2 backend connection: every other session's requests on it fail with it")
	}
}

// TestE2EEBackendsStillSpeakHTTP2: the shared transport has a dial of its
// own (its connections are backendConns), which turns net/http's HTTP/2
// off unless asked for: an https backend that speaks only h2 must still
// be reached.
func TestE2EEBackendsStillSpeakHTTP2(t *testing.T) {
	t.Parallel()
	if !e2eeBackendTransport.ForceAttemptHTTP2 {
		t.Fatal("the E2EE sessions' backend transport no longer attempts HTTP/2 to an https backend")
	}
}
