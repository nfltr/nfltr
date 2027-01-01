// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcfactory

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

type held struct {
	pb.UnimplementedDispatcherServer
	now, peak, all atomic.Int32
	free           chan struct{}
}

func (h *held) ConnectHTTP(pb.Dispatcher_ConnectHTTPServer) error { // a handler slower than the client's resets
	h.all.Add(1)
	n := h.now.Add(1)
	defer h.now.Add(-1)
	for p := h.peak.Load(); n > p && !h.peak.CompareAndSwap(p, n); p = h.peak.Load() {
	}
	<-h.free
	return nil
}

// rawClient is an HTTP/2 connection to a relay's gRPC server that reads all
// the server sends; closed is closed when the server ends it.
func rawClient(t *testing.T, srv pb.DispatcherServer) (fr *http2.Framer, closed chan error) {
	t.Helper()
	s := NewGRPCServer(testLogger())
	pb.RegisterDispatcherServer(s, srv)
	t.Cleanup(s.Stop)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr = http2.NewFramer(c, c)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	_ = stalltest.SetReadDeadline(c, 20*time.Second)
	closed = make(chan error, 1)
	go func() {
		for {
			if _, err := fr.ReadFrame(); err != nil {
				closed <- err
				return
			}
		}
	}()
	return fr, closed
}

// connectHTTP is the header block of a ConnectHTTP call, one that any
// decoder state reads (hpack: nothing indexed).
func connectHTTP() []byte {
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	enc.SetMaxDynamicTableSize(0)
	fields := []string{":method", "POST", ":scheme", "http", ":path", pb.Dispatcher_ConnectHTTP_FullMethodName, ":authority", "relay", "content-type", "application/grpc", "te", "trailers"}
	for f := append(fields, agentwire.Self().HelloPairs()...); len(f) > 1; f = f[2:] {
		if strings.HasSuffix(f[0], "-bin") {
			f[1] = base64.RawStdEncoding.EncodeToString([]byte(f[1]))
		}
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	return block.Bytes()
}

// A client that opens streams and resets each at once runs no more handlers
// than the streams it may have open (grpc.max_concurrent_streams).
func TestResetStreamsRunNoMoreHandlers(t *testing.T) {
	//realclock: grpc-go's server on a real socket
	//serial: reads the process-global viper config that other tests set
	defer viper.Reset()
	const streams = 8
	viper.Set("grpc.max_concurrent_streams", streams)
	h := &held{free: make(chan struct{})}
	fr, _ := rawClient(t, h)
	defer close(h.free)
	for i := range uint32(2000) {
		if fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 2*i + 1, BlockFragment: connectHTTP(), EndHeaders: true}) != nil ||
			fr.WriteRSTStream(2*i+1, http2.ErrCodeCancel) != nil {
			break // the server ended the connection: as good
		}
	}
	for end := time.Now().Add(5 * time.Second); h.all.Load() < streams && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	time.Sleep(100 * time.Millisecond) // more would have started by now
	if p := h.peak.Load(); p < 1 || p > streams {
		t.Fatalf("%d handlers at once, want 1 to %d", p, streams)
	}
}

// A client that sends only pings is told to calm down and closed: it holds
// the server's writer for no more than a few answers.
func TestPingFloodEndsTheConnection(t *testing.T) {
	//serial: reads the process-global viper config that other tests set
	defer viper.Reset()
	fr, closed := rawClient(t, pb.UnimplementedDispatcherServer{})
	for i := range 100_000 {
		if fr.WritePing(false, [8]byte{byte(i)}) != nil {
			break
		}
	}
	if err := <-closed; errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("still open after 100,000 pings")
	}
}

// A stream after login has no deadline: its connection's liveness is the
// relay's ping, and a client that answers none is gone, whatever it opened.
func TestSilentStreamEnds(t *testing.T) {
	//serial: reads the process-global viper config that other tests set
	defer viper.Reset()
	viper.Set("grpc.keepalive.server_parameters.time", time.Second)
	viper.Set("grpc.keepalive.server_parameters.timeout", time.Second)
	h := &held{free: make(chan struct{})}
	defer close(h.free)
	fr, closed := rawClient(t, h) // it reads, and answers nothing
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: connectHTTP(), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-closed; errors.Is(err, os.ErrDeadlineExceeded) || h.all.Load() != 1 {
		t.Fatalf("%d streams opened; the connection of one that answers no ping: %v", h.all.Load(), err)
	}
}
