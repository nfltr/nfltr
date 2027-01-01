// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcfactory

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/grpcclient"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// healthRig serves NewGRPCServer in memory, to a raw HTTP/2 client (one
// connection) and a gRPC one, neither with a credential.
type healthRig struct {
	raw    *http2.Transport
	client *grpc.ClientConn
}

func newHealthRig(t *testing.T) *healthRig {
	t.Helper()
	s := NewGRPCServer(testLogger())
	lis := bufconn.Listen(1 << 20)
	go func() { _ = s.Serve(lis) }()
	raw := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) { return lis.DialContext(ctx) }}
	client, err := grpc.NewClient("passthrough:///bufnet", append([]grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}, grpcclient.ClientIdentity()...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		raw.CloseIdleConnections()
		_ = client.Close()
		s.Stop()
	})
	return &healthRig{raw, client}
}

// stall calls Check declaring a message of declared bytes, sends sent of
// them and keeps the call open. The channel gets the call's gRPC status
// when the server ends it.
func (r *healthRig) stall(t *testing.T, declared, sent int) <-chan string {
	t.Helper()
	msg := make([]byte, 5+sent)
	binary.BigEndian.PutUint32(msg[1:], uint32(declared))
	return r.call(t, healthpb.Health_Check_FullMethodName, msg)
}

// call sends method's headers, then msg, and keeps the call open, as stall.
func (r *healthRig) call(t *testing.T, method string, msg []byte) <-chan string {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://bufnet"+method, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	for kv := agentwire.Self().HelloPairs(); len(kv) > 1; kv = kv[2:] {
		v := kv[1]
		if strings.HasSuffix(kv[0], "-bin") {
			v = base64.RawStdEncoding.EncodeToString([]byte(v))
		}
		req.Header.Set(kv[0], v)
	}
	req.Header.Set(agentwire.GenerationKey, strconv.Itoa(agentwire.Generation))
	if len(msg) > 0 {
		go func() { _, _ = pw.Write(msg) }()
	}
	ended := make(chan string, 1)
	go func() {
		resp, err := r.raw.RoundTrip(req)
		if err != nil {
			ended <- err.Error()
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if st := resp.Trailer.Get("Grpc-Status"); st != "" {
			ended <- st
			return
		}
		ended <- resp.Header.Get("Grpc-Status")
	}()
	return ended
}

// now is the status ended has, "open" while the call is held.
func now(ended <-chan string) string {
	synctest.Wait()
	select {
	case st := <-ended:
		return st
	default:
		return "open"
	}
}

const (
	statusDeadline  = "4"  // codes.DeadlineExceeded
	statusExhausted = "8"  // codes.ResourceExhausted
	statusUnserved  = "12" // codes.Unimplemented
)

// A health check that declares a message over healthMaxMessage is refused
// on its length alone, before the message arrives: the server's own limit
// (grpc.max_message_size, for body chunks) does not hold here.
func TestHealthRefusesALargeMessage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newHealthRig(t)
		if st := now(r.stall(t, 8<<20, 0)); st != statusExhausted {
			t.Fatalf("a check declaring 8 MiB: %s, want refused (%s)", st, statusExhausted)
		}
		if st := now(r.stall(t, healthMaxMessage+1, 0)); st != statusExhausted {
			t.Fatalf("a check declaring one byte over the cap: %s, want refused (%s)", st, statusExhausted)
		}
		if st := now(r.stall(t, healthMaxMessage, 0)); st != "open" {
			t.Fatalf("a check declaring the cap: %s, want its message awaited", st)
		}
	})
}

// One connection holds at most healthMaxStreams checks whose message has
// not arrived, each for at most healthReadTimeout; after that it is served
// again.
func TestHealthBoundsUnfinishedChecks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newHealthRig(t)
		var held []<-chan string
		for i := range healthMaxStreams {
			c := r.stall(t, 100, 99)
			if st := now(c); st != "open" {
				t.Fatalf("unfinished check %d: %s, want open", i+1, st)
			}
			held = append(held, c)
		}
		if st := now(r.stall(t, 100, 99)); st != statusExhausted {
			t.Fatalf("unfinished check %d: %s, want refused (%s)", healthMaxStreams+1, st, statusExhausted)
		}
		time.Sleep(healthReadTimeout)
		for i, c := range held {
			if st := now(c); st != statusDeadline {
				t.Fatalf("unfinished check %d after %v: %s, want ended (%s)", i+1, healthReadTimeout, st, statusDeadline)
			}
		}
		if st := now(r.stall(t, 0, 0)); st != "0" {
			t.Fatalf("a whole check after the unfinished ones ended: %s, want served (0)", st)
		}
	})
}

// A connection's every stream (grpc.max_concurrent_streams, 250 by default)
// opened as a health call and left there: a Watch, with its request or its
// headers alone, is ended at once, and Checks of headers alone are held to
// healthMaxStreams and healthReadTimeout.
func TestHealthHoldsNoStreamOpen(t *testing.T) {
	t.Parallel()
	const streams = 250
	for name, tc := range map[string]struct {
		method string
		msg    []byte
		ended  string
		held   int // left open until healthReadTimeout
	}{
		"watch":         {healthpb.Health_Watch_FullMethodName, make([]byte, 5), statusUnserved, 0},
		"watch-headers": {healthpb.Health_Watch_FullMethodName, nil, statusUnserved, 0},
		"check-headers": {healthpb.Health_Check_FullMethodName, nil, statusExhausted, healthMaxStreams},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newHealthRig(t)
				var open []<-chan string
				for range streams {
					c := r.call(t, tc.method, tc.msg)
					switch st := now(c); st {
					case "open":
						open = append(open, c)
					case tc.ended:
					default:
						t.Fatalf("a call ended %s, want %s", st, tc.ended)
					}
				}
				if len(open) != tc.held {
					t.Fatalf("%d of %d streams held open, want %d", len(open), streams, tc.held)
				}
				time.Sleep(healthReadTimeout)
				for _, c := range open {
					if st := now(c); st != statusDeadline {
						t.Fatalf("a held call after %v: %s, want ended (%s)", healthReadTimeout, st, statusDeadline)
					}
				}
			})
		})
	}
}

// Check answers as the standard service does; Watch and List, which
// nothing here calls, are not served (a Watch would hold its stream).
func TestHealthServesCheckOnly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := healthpb.NewHealthClient(newHealthRig(t).client)
		resp, err := c.Check(t.Context(), &healthpb.HealthCheckRequest{})
		if err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("check: %v %v, want SERVING", resp, err)
		}
		if _, err := c.Check(t.Context(), &healthpb.HealthCheckRequest{Service: "missing"}); status.Code(err) != codes.NotFound {
			t.Fatalf("check of an unknown service: %v, want NotFound", err)
		}
		if _, err := c.List(t.Context(), &healthpb.HealthListRequest{}); status.Code(err) != codes.Unimplemented {
			t.Fatalf("list: %v, want Unimplemented", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		w, err := c.Watch(ctx, &healthpb.HealthCheckRequest{})
		if err == nil {
			_, err = w.Recv()
		}
		if status.Code(err) != codes.Unimplemented {
			t.Fatalf("watch: %v, want Unimplemented", err)
		}
	})
}
