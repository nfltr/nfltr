// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// A relay's frame that lacks any one field, or has only that one, empty or
// not, panics nowhere: the agent goes on to its next frame.
func TestRelayFramesWithMissingFields(t *testing.T) {
	t.Parallel()
	whole := &pb.HTTPProxyRequest{
		Request: &pb.HTTPRequest{Method: "POST", Url: "/x?y=1", Payload: []byte("body"), TransactionId: "t", Deadline: 1 << 50,
			Headers: map[string]*pb.HeaderValueList{"X-A": {HeaderValues: []string{"b"}}, "X-Empty": {}}},
		Timestamps: &pb.Timestamps{}, Routing: &pb.RoutingInfo{AgentId: "agent"}, Move: pb.Move_MOVE_DONE,
	}
	frames := []*pb.HTTPProxyRequest{{}, whole}
	// each is a frame without field f of the message at, and one with it alone.
	each := func(at func(*pb.HTTPProxyRequest) protoreflect.Message) {
		fields := at(whole).Descriptor().Fields()
		for i := range fields.Len() {
			f := fields.Get(i)
			without, alone := proto.CloneOf(whole), proto.CloneOf(whole)
			at(without).Clear(f)
			for j := range fields.Len() {
				if j != i {
					at(alone).Clear(fields.Get(j))
				}
			}
			frames = append(frames, without, alone)
			if f.Message() != nil && !f.IsMap() {
				empty := proto.CloneOf(whole)
				at(empty).Set(f, at(empty).NewField(f))
				frames = append(frames, empty)
			}
		}
	}
	each(func(m *pb.HTTPProxyRequest) protoreflect.Message { return m.ProtoReflect() })
	each(func(m *pb.HTTPProxyRequest) protoreflect.Message { return m.Request.ProtoReflect() })
	for i, f := range frames { // as they come off the wire
		b, err := proto.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		frames[i] = &pb.HTTPProxyRequest{}
		if err := proto.Unmarshal(b, frames[i]); err != nil {
			t.Fatal(err)
		}
	}

	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer backend.Close()
	routes, err := parseRoutes([]Route{{Backend: backend.URL}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{RequestTimeout: 5, Concurrency: len(frames)}
	for _, mv := range []*move{nil, {}} {
		var log bytes.Buffer // the request handlers recover: a panic of theirs is a line
		stream := &mockStream{requests: frames}
		err = processStream(t.Context(), stream, "agent", routes, cfg, newBackendClient(cfg), slog.New(slog.NewTextHandler(&log, nil)), mv, nil, nil)
		if stream.idx != len(frames) || err == nil {
			t.Errorf("the agent stopped at frame %d of %d: %v", stream.idx, len(frames), err)
		}
		if strings.Contains(log.String(), "panic") {
			t.Errorf("a request handler panicked:\n%s", log.String())
		}
	}
}
