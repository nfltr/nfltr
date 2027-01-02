// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcfactory

import (
	"context"
	"encoding/binary"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The health check's limits. It is answered without a credential, so it
// has its own, far under the server's (grpc.max_message_size and
// grpc.max_concurrent_streams, sized for authenticated agents).
const (
	// healthMaxMessage: a request is one service name; a client's here is empty.
	healthMaxMessage = 4 << 10
	// healthMaxStreams is the checks one connection has open at once; a
	// client makes one and waits for its answer.
	healthMaxStreams = 8
	// healthReadTimeout is how long a check waits for its request, which a
	// client sends with the call (grpc.connection_timeout's default).
	healthReadTimeout = 10 * time.Second
)

// HealthMaxRequestBytes is the longest body a health check takes: one
// framed message (a server handing it calls over HTTP bounds them by it).
const HealthMaxRequestBytes = 5 + healthMaxMessage

// healthServer answers the standard health check within the limits above.
// grpc-go reads a unary call's whole message, under the server-wide limit,
// before any interceptor or handler runs, so Check is registered as a
// stream (the same bytes on the wire) and reads its one message itself.
// Watch and List are not served: a Watch holds its stream.
type healthServer struct {
	*health.Server
	mu   sync.Mutex
	open map[string]int // checks open, by connection (its remote address)
}

func registerHealth(s *grpc.Server) {
	h := &healthServer{Server: health.NewServer(), open: map[string]int{}}
	s.RegisterService(&grpc.ServiceDesc{
		ServiceName: healthpb.Health_ServiceDesc.ServiceName,
		HandlerType: healthpb.Health_ServiceDesc.HandlerType,
		Streams:     []grpc.StreamDesc{{StreamName: "Check", Handler: h.check}},
		Metadata:    healthpb.Health_ServiceDesc.Metadata,
	}, h)
}

func (h *healthServer) check(_ any, ss grpc.ServerStream) error {
	ctx := ss.Context()
	var conn string
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		conn = p.Addr.String()
	}
	if !h.enter(conn) {
		return status.Errorf(codes.ResourceExhausted, "health: over %d checks open on this connection", healthMaxStreams)
	}
	defer h.leave(conn)
	req, err := readHealthRequest(ctx)
	if err != nil {
		return err
	}
	resp, err := h.Check(ctx, req)
	if err != nil {
		return err
	}
	return ss.SendMsg(resp)
}

func (h *healthServer) enter(conn string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open[conn] >= healthMaxStreams {
		return false
	}
	h.open[conn]++
	return true
}

func (h *healthServer) leave(conn string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open[conn]--; h.open[conn] <= 0 {
		delete(h.open, conn)
	}
}

// messageReader is grpc-go's transport stream as its own message parser
// reads it: the only way to refuse a message by its length under a limit
// other than the server's.
type messageReader interface {
	ReadMessageHeader([]byte) error
	Read(n int) (mem.BufferSlice, error)
}

// readHealthRequest reads the call's one message within healthMaxMessage
// and healthReadTimeout. A read left waiting ends with the call.
func readHealthRequest(ctx context.Context) (*healthpb.HealthCheckRequest, error) {
	r, ok := grpc.ServerTransportStreamFromContext(ctx).(messageReader)
	if !ok {
		return nil, status.Error(codes.Internal, "health: the transport cannot bound a request")
	}
	type result struct {
		req *healthpb.HealthCheckRequest
		err error
	}
	got := make(chan result, 1)
	go func() {
		req, err := parseHealthRequest(r)
		got <- result{req, err}
	}()
	timeout := time.NewTimer(healthReadTimeout)
	defer timeout.Stop()
	select {
	case g := <-got:
		return g.req, g.err
	case <-timeout.C:
		return nil, status.Errorf(codes.DeadlineExceeded, "health: no request within %v", healthReadTimeout)
	}
}

func parseHealthRequest(r messageReader) (*healthpb.HealthCheckRequest, error) {
	var head [5]byte // compressed flag, length
	if err := r.ReadMessageHeader(head[:]); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "health: no request: %v", err)
	}
	if head[0] != 0 {
		return nil, status.Error(codes.Unimplemented, "health: a compressed request is not taken")
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n > healthMaxMessage {
		return nil, status.Errorf(codes.ResourceExhausted, "health: request larger than max (%d vs. %d)", n, healthMaxMessage)
	}
	data, err := r.Read(int(n))
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "health: request cut short: %v", err)
	}
	defer data.Free()
	req := &healthpb.HealthCheckRequest{}
	if err := proto.Unmarshal(data.Materialize(), req); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "health: malformed request: %v", err)
	}
	return req, nil
}
