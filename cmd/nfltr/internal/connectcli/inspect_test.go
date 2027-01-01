// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// h2script writes one direction's frames for a test of the inspection.
type h2script struct {
	buf bytes.Buffer
	fr  *http2.Framer
	enc *hpack.Encoder
	hb  bytes.Buffer
}

func newScript(client bool) *h2script {
	s := &h2script{}
	if client {
		s.buf.WriteString(http2.ClientPreface)
	}
	s.fr = http2.NewFramer(&s.buf, nil)
	s.enc = hpack.NewEncoder(&s.hb)
	_ = s.fr.WriteSettings()
	return s
}

// take returns the frames written so far.
func (s *h2script) take() []byte {
	b := bytes.Clone(s.buf.Bytes())
	s.buf.Reset()
	return b
}

func (s *h2script) headers(stream uint32, end bool, kv ...string) {
	s.hb.Reset()
	for i := 0; i < len(kv); i += 2 {
		_ = s.enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	_ = s.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: s.hb.Bytes(), EndHeaders: true, EndStream: end})
}

// started is an inspected connection whose prefaces and a gRPC call on
// stream 1 (path, with or without grpc-timeout) passed at t0.
func started(t0 time.Time, path string, timeout bool) (*hints, *h2conn, *h2script, *h2script) {
	h := newHints("m")
	c := h.open(t0)
	cl, sv := newScript(true), newScript(false)
	kv := []string{":method", "POST", ":scheme", "http", ":path", path, ":authority", "x", "content-type", "application/grpc"}
	if timeout {
		kv = append(kv, "grpc-timeout", "1S")
	}
	cl.headers(1, false, kv...)
	c.feed(0, cl.take(), t0)
	c.feed(1, sv.take(), t0)
	return h, c, cl, sv
}

func kinds(h *hints, now time.Time) map[string]Hint {
	_, _, hs := h.status(now)
	out := map[string]Hint{}
	for _, x := range hs {
		out[x.Kind] = x
	}
	return out
}

func TestInspectDeadlinesAndStatus(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	h, c, cl, sv := started(t0, "/pkg.Svc/Get", false)
	cl.headers(3, true, ":method", "POST", ":scheme", "http", ":path", "/pkg.Svc/Put", ":authority", "x", "content-type", "application/grpc", "grpc-timeout", "500m")
	c.feed(0, cl.take(), t0)
	sv.headers(1, true, ":status", "200", "grpc-status", "14")
	sv.headers(3, true, ":status", "200", "grpc-status", "0")
	c.feed(1, sv.take(), t0)
	inspect, g, _ := h.status(t0)
	if inspect != "h2c" || g == nil || g.Calls != 2 || g.CallsWithoutDeadline != 1 || g.Status["UNAVAILABLE"] != 1 || g.Status["OK"] != 1 {
		t.Fatalf("inspect %q, grpc %+v", inspect, g)
	}
	nd, ok := kinds(h, t0)[hintNoDeadline]
	if !ok || nd.Share != 0.5 || len(nd.TopPaths) != 1 || nd.TopPaths[0].Path != "/pkg.Svc/Get" || nd.Evidence["calls"] != 2 || nd.Evidence["calls_without_deadline"] != 1 {
		t.Fatalf("no_deadline %+v", nd)
	}

	h, _, _, _ = started(t0, "/pkg.Svc/Get", true)
	if _, ok := kinds(h, t0)[hintNoDeadline]; ok {
		t.Fatal("no_deadline for a call with grpc-timeout")
	}
}

func TestInspectKeepalive(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	ping := func(c *h2conn, cl *h2script, at time.Time) {
		_ = cl.fr.WritePing(false, [8]byte{})
		c.feed(0, cl.take(), at)
	}
	// Idle pings 10 s apart (a 10 s client keepalive).
	h, c, cl, _ := started(t0, "/a/b", true)
	for i := 1; i <= 3; i++ {
		ping(c, cl, t0.Add(time.Duration(i)*10*time.Second))
	}
	if k := kinds(h, t0)[hintKeepalive]; k.Evidence["idle_pings_under_15s"] != 2 || !strings.Contains(k.Message, "≥ the server's enforcement minimum") {
		t.Fatalf("client_keepalive %+v", k)
	}
	// Pings beside traffic (BDP estimation) and idle pings 60 s apart: none.
	h, c, cl, sv := started(t0, "/a/b", true)
	for i := 1; i <= 5; i++ {
		at := t0.Add(time.Duration(i) * 100 * time.Millisecond)
		_ = sv.fr.WriteData(1, false, []byte("x"))
		c.feed(1, sv.take(), at)
		ping(c, cl, at)
	}
	ping(c, cl, t0.Add(60*time.Second))
	ping(c, cl, t0.Add(120*time.Second))
	_ = sv.fr.WritePing(false, [8]byte{}) // the server's own: not the application's
	c.feed(1, sv.take(), t0.Add(121*time.Second))
	if _, ok := kinds(h, t0)[hintKeepalive]; ok {
		t.Fatal("client_keepalive without fast idle pings")
	}
	// The server's GOAWAY ENHANCE_YOUR_CALM, too_many_pings.
	_ = sv.fr.WriteGoAway(0, http2.ErrCodeEnhanceYourCalm, []byte("too_many_pings"))
	c.feed(1, sv.take(), t0)
	if k := kinds(h, t0)[hintKeepalive]; k.Evidence["too_many_pings_goaway"] != 1 {
		t.Fatalf("client_keepalive after GOAWAY %+v", k)
	}
}

func TestInspectNotReading(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	fill := func() (*hints, *h2conn, *h2script) {
		h, c, cl, sv := started(t0, "/a/b", true)
		for range 3 {
			_ = sv.fr.WriteData(1, false, make([]byte, 16384))
		}
		_ = sv.fr.WriteData(1, false, make([]byte, 65535-3*16384))
		c.feed(1, sv.take(), t0) // the stream's 65535-byte window is spent
		return h, c, cl
	}
	h, c, _ := fill()
	if _, ok := kinds(h, t0.Add(4*time.Second))[hintNotReading]; ok {
		t.Fatal("app_not_reading before 5 s")
	}
	if k := kinds(h, t0.Add(6*time.Second))[hintNotReading]; k.Evidence["stalls"] != 1 {
		t.Fatalf("app_not_reading %+v", k)
	}
	c.close(t0.Add(7 * time.Second))
	if k := kinds(h, t0.Add(8*time.Second))[hintNotReading]; k.Evidence["stalls"] != 1 {
		t.Fatalf("a stall counted twice: %+v", k)
	}

	// The application reads (WINDOW_UPDATE) within a second: no stall.
	h, c, cl := fill()
	_ = cl.fr.WriteWindowUpdate(0, 65535)
	_ = cl.fr.WriteWindowUpdate(1, 65535)
	c.feed(0, cl.take(), t0.Add(time.Second))
	if _, ok := kinds(h, t0.Add(time.Minute))[hintNotReading]; ok {
		t.Fatal("app_not_reading for an application that read")
	}
}

func TestInspectConnectionPerCall(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	h := newHints("m")
	session := func(at time.Time, d time.Duration, calls int) {
		c := h.open(at)
		cl, sv := newScript(true), newScript(false)
		for i := range calls {
			cl.headers(uint32(2*i+1), true, ":method", "POST", ":scheme", "http", ":path", "/a/b", ":authority", "x", "content-type", "application/grpc", "grpc-timeout", "1S")
		}
		c.feed(0, cl.take(), at)
		c.feed(1, sv.take(), at)
		c.eof(at.Add(d)) // the application closed its side
		c.close(at.Add(d))
	}
	for i := range 12 { // one channel for many calls, reopened each minute
		session(t0.Add(time.Duration(i)*time.Minute), 50*time.Millisecond, 1)
	}
	for i := range 12 { // long sessions
		session(t0.Add(time.Duration(i)*time.Second), 5*time.Second, 1)
	}
	if _, ok := kinds(h, t0)[hintPerCall]; ok {
		t.Fatal("connection_per_call without a burst of one-call sessions")
	}
	for i := range 12 {
		session(t0.Add(time.Hour+time.Duration(i)*100*time.Millisecond), 50*time.Millisecond, 1)
	}
	if k := kinds(h, t0)[hintPerCall]; k.Evidence["short_sessions_in_burst"] != 3 || k.Evidence["sessions"] != 36 {
		t.Fatalf("connection_per_call %+v", k)
	}

	// On a slow path (a WAN, a starved machine) one call's session lasts
	// seconds; the application closing it right after the call's answer
	// is still a connection per call. One the remote ended is not.
	h = newHints("m")
	slow := func(at time.Time, appCloses bool) {
		c := h.open(at)
		cl, sv := newScript(true), newScript(false)
		cl.headers(1, true, ":method", "POST", ":scheme", "http", ":path", "/a/b", ":authority", "x", "content-type", "application/grpc")
		c.feed(0, cl.take(), at)
		c.feed(1, sv.take(), at)
		sv.headers(1, true, ":status", "200", "grpc-status", "0")
		c.feed(1, sv.take(), at.Add(3*time.Second))
		if appCloses {
			c.eof(at.Add(3*time.Second + 50*time.Millisecond))
		}
		c.close(at.Add(3*time.Second + 60*time.Millisecond))
	}
	for i := range 12 {
		slow(t0.Add(time.Duration(i)*time.Second), false)
	}
	if _, ok := kinds(h, t0)[hintPerCall]; ok {
		t.Fatal("connection_per_call for sessions the remote ended")
	}
	for i := range 12 {
		slow(t0.Add(time.Minute+time.Duration(i)*time.Second), true)
	}
	if k := kinds(h, t0)[hintPerCall]; k.Evidence["short_sessions_in_burst"] != 3 {
		t.Fatalf("slow one-call sessions: connection_per_call %+v", k)
	}
}

// An application that resets its connection (closing it with bytes
// unread, as grpc-go's channel Close can) closed its side too; the
// mapping closing it after the remote ended did not (TestInspectGRPC,
// starved Linux runner: three resets of twelve hid the burst).
func TestInspectApplicationReset(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	for _, tc := range []struct {
		err   error
		burst int64
	}{
		{&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, 1},
		{&net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed}, 0},
	} {
		h := newHints("m")
		for i := range perCallBurst {
			at := t0.Add(time.Duration(i) * 100 * time.Millisecond)
			c := h.open(at)
			cl, sv := newScript(true), newScript(false)
			cl.headers(1, true, ":method", "POST", ":scheme", "http", ":path", "/a/b", ":authority", "x", "content-type", "application/grpc")
			c.feed(0, cl.take(), at)
			sv.headers(1, true, ":status", "200", "grpc-status", "0")
			c.feed(1, sv.take(), at)
			if _, err := c.reader(iotest.ErrReader(tc.err)).Read(make([]byte, 1)); err != tc.err {
				t.Fatal(err)
			}
			c.close(at.Add(time.Millisecond))
		}
		if got := kinds(h, t0)[hintPerCall].Evidence["short_sessions_in_burst"]; got != tc.burst {
			t.Errorf("%v: short_sessions_in_burst %d, want %d", tc.err, got, tc.burst)
		}
	}
}

func TestInspectOpaque(t *testing.T) {
	t.Parallel()
	t0 := time.Now()
	for name, first := range map[string][]byte{
		"tls":          {0x16, 0x03, 0x01, 0x02, 0x00},
		"http/1.1":     []byte("GET / HTTP/1.1\r\n"),
		"server first": nil,
	} {
		h := newHints("m")
		c := h.open(t0)
		if first != nil {
			c.feed(0, first, t0)
		} else {
			c.feed(1, []byte("SSH-2.0-OpenSSH_9.6\r\n"), t0)
		}
		c.feed(0, []byte(http2.ClientPreface), t0) // too late: still opaque
		inspect, g, hs := h.status(t0)
		if inspect != "opaque" || g != nil || len(hs) != 0 {
			t.Errorf("%s: inspect %q, grpc %+v, hints %+v", name, inspect, g, hs)
		}
	}
}

// TestInspectGRPC runs grpc-go through an inspecting proxy: the counts
// match what the application did.
func TestInspectGRPC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		ln, err := n.Listen("grpc.sim:80")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer()
		healthpb.RegisterHealthServer(srv, healthServer{})
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(srv.Stop)
		h := newHints("m")
		addr := inspectingProxy(t, n, "grpc.sim:80", h)
		dial := grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) { return n.Dial(ctx, "tcp", a) })
		creds := grpc.WithTransportCredentials(insecure.NewCredentials())

		for range 12 { // a channel per call
			cc, err := grpc.NewClient("passthrough:///"+addr, creds, dial)
			if err != nil {
				t.Fatal(err)
			}
			_, err = healthpb.NewHealthClient(cc).Check(context.Background(), &healthpb.HealthCheckRequest{})
			_ = cc.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		cc, err := grpc.NewClient("passthrough:///"+addr, creds, dial)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close() //nolint:errcheck
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err = healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{Service: "missing"})
		if status.Code(err) != codes.NotFound {
			t.Fatal(err)
		}
		synctest.Wait() // the proxy counted every byte it carried
		inspect, g, _ := h.status(time.Now())
		k := kinds(h, time.Now())
		if g == nil || g.Status["NOT_FOUND"] != 1 || g.Status["OK"] != 12 {
			t.Fatalf("grpc status counts %+v, want 12 OK and 1 NOT_FOUND", g)
		}
		if inspect != "h2c" || g.Calls != 13 || g.CallsWithoutDeadline != 12 || k[hintNoDeadline].TopPaths[0].Path != "/grpc.health.v1.Health/Check" {
			t.Fatalf("inspect %q grpc %+v hints %+v", inspect, g, k)
		}
		if k[hintPerCall].Evidence["short_sessions_in_burst"] < 1 {
			t.Fatalf("hints %+v: want short sessions in a burst", k)
		}
	})
}

type healthServer struct {
	healthpb.UnimplementedHealthServer
}

func (healthServer) Check(_ context.Context, r *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	if r.Service != "" {
		return nil, status.Error(codes.NotFound, "no such service")
	}
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

// inspectingProxy forwards each connection to target on n through the
// inspection, as a mapping's sessions do.
func inspectingProxy(t *testing.T, n *memnettest.Net, target string, h *hints) string {
	ln, err := n.Listen("proxy.sim:80")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close() //nolint:errcheck
				up, err := n.Dial(context.Background(), "tcp", target)
				if err != nil {
					return
				}
				defer up.Close() //nolint:errcheck
				hc := h.open(time.Now())
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(up, hc.reader(c))
					_ = up.(interface{ CloseWrite() error }).CloseWrite()
					close(done)
				}()
				_, _ = io.Copy(hc.writer(c), up)
				_ = c.Close()
				<-done
				hc.close(time.Now())
			}()
		}
	}()
	return ln.Addr().String()
}

// BenchmarkInspect is the inspection's cost per byte of a gRPC stream's
// traffic: 16 KiB DATA frames in both directions, read in 32 KiB chunks
// (Pump's buffer), a HEADERS and trailers per 1 MiB message.
func BenchmarkInspect(b *testing.B) {
	t0 := time.Now()
	_, c, cl, sv := started(t0, "/a/b", true)
	for _, s := range []*h2script{cl, sv} {
		for range 64 {
			_ = s.fr.WriteData(1, false, make([]byte, 16384))
		}
		_ = s.fr.WriteWindowUpdate(0, 1<<20)
		_ = s.fr.WriteWindowUpdate(1, 1<<20)
	}
	up, down := cl.take(), sv.take()
	b.SetBytes(int64(len(up) + len(down)))
	b.ReportAllocs()
	for b.Loop() {
		for _, dir := range []struct {
			i int
			p []byte
		}{{0, up}, {1, down}} {
			for p := dir.p; len(p) > 0; {
				n := min(len(p), 32<<10)
				c.feed(dir.i, p[:n], t0)
				p = p[n:]
			}
		}
	}
}
