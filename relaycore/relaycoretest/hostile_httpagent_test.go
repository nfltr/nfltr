// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/grpcclient"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/chunking"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const hostileChild = "HOSTILE_HTTPAGENT_CHILD"

// TestHostileAnonymousAgentFrameEndsTheRelay: a peer with no credential
// registers an nf1 address it minted itself (nf1.anon.enabled, as a share
// relay runs), then sends one ConnectHTTP frame that names a transaction
// and carries no timestamps. The relay must answer or drop it. It runs the
// relay in a child process, since the frame panics the session's receive
// loop (core/session processHTTPInput), a goroutine nothing recovers: the
// relay process ends, with every agent and client of it.
func TestHostileAnonymousAgentFrameEndsTheRelay(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	if os.Getenv(hostileChild) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHostileAnonymousAgentFrameEndsTheRelay$", "-test.count=1", "-test.timeout=120s")
		cmd.Env = append(os.Environ(), hostileChild+"=1")
		out, err := cmd.CombinedOutput()
		if err == nil && strings.Contains(string(out), "RELAY SURVIVED") {
			return
		}
		at := strings.Index(string(out), "panic:")
		if at < 0 {
			t.Fatalf("the child relay neither survived nor panicked: %v\n%s", err, out)
		}
		trace := string(out[at:])
		if len(trace) > 1500 {
			trace = trace[:1500]
		}
		t.Fatalf("one frame from a peer with no credential ended the relay process (%v):\n%s", err, trace)
	}

	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	// No key, no certificate: the declaration and its registration proof only.
	stream, err := pb.NewDispatcherClient(conn).ConnectHTTP(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Header(); err != nil {
		t.Fatalf("the anonymous registration was refused: %v", err)
	}
	if err := stream.Send(&pb.HTTPProxyResponse{Response: &pb.HTTPResponse{TransactionId: "x"}}); err != nil {
		t.Fatal(err)
	}
	// A frame after it is taken only by a relay that is still there; the
	// relay's answer to either is a heartbeat, a refusal or silence.
	if err := stream.Send(&pb.HTTPProxyResponse{Timestamps: &pb.Timestamps{}}); err != nil {
		t.Logf("second frame: %v", err)
	}
	wait, done := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	<-wait.Done()
	os.Stdout.WriteString("RELAY SURVIVED\n") //nolint:errcheck
}

// anonContext is ctx with the request metadata of a peer with no credential
// that declares the nf1 address l: its declaration and registration proof.
func anonContext(ctx context.Context, l *nf1.Listener) context.Context {
	return metadata.AppendToOutgoingContext(ctx,
		agentservices.Header, agentservices.Format([]agentservices.Decl{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: l.Address().RID}}),
		agentservices.RegHeader, agentservices.FormatReg(l.Address().RID, l.RegistrationProof()))
}

// TestHostileAnonymousAgentLateChunksThatReadNothing: a peer with no
// credential registers an nf1 address and sends, on its ConnectHTTP
// stream, response chunks of transactions nobody waits for, reading
// nothing. For each the relay starts a goroutine that tells the agent to
// stop sending it (httpingress cancelAgentRequest) and waits up to 5 s for
// room on the agent's own stream, which the peer never gives: the relay
// holds one goroutine per frame of the last 5 s, at whatever rate the peer
// sends.
func TestHostileAnonymousAgentLateChunksThatReadNothing(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads, and counts the process's goroutines
	const frames, bound = 30000, 1000
	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	stream, err := pb.NewDispatcherClient(conn).ConnectHTTP(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Header(); err != nil {
		t.Fatalf("the anonymous registration was refused: %v", err)
	}
	h := map[string]*pb.HeaderValueList{}
	chunking.SetChunkHeaders(h, 3, false) // a chunk in the middle of a response
	goroutines, peak := runtime.NumGoroutine(), 0
	began := time.Now()
	for i := range frames {
		frame := &pb.HTTPProxyResponse{Response: &pb.HTTPResponse{TransactionId: fmt.Sprintf("t%d", i), Headers: h}, Timestamps: &pb.Timestamps{}}
		if err := stream.Send(frame); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if i%1000 == 999 {
			peak = max(peak, runtime.NumGoroutine()-goroutines)
		}
	}
	took := time.Since(began)
	after := map[int]int{} // seconds since the last frame: goroutines more than before
	for i := 1; i <= 70; i++ {
		wait, done := context.WithTimeout(ctx, 100*time.Millisecond)
		<-wait.Done()
		done()
		n := runtime.NumGoroutine() - goroutines
		peak = max(peak, n)
		if i%10 == 0 {
			after[i/10] = n
		}
	}
	if peak > bound {
		t.Fatalf("a peer with no credential sent %d late response chunks in %v and read nothing: the relay held up to %d more goroutines at once (want at most %d); %d after 2 s, %d after 4 s, %d after 7 s",
			frames, took.Round(time.Millisecond), peak, bound, after[2], after[4], after[7])
	}
}

// TestHostileAnonymousAgentPaddedLabelUpdates: a peer with no credential
// registers an nf1 address and sends label updates padded to 1 MiB in a
// field the relay never reads. The relay applies 5 a second past a burst
// of 10 and must not take frames off the stream faster than it frees
// them beyond a bound in bytes: its receive loop queues up to
// rpc.recv_buffer_size frames (1000), whatever their size, so every frame
// here is taken at once and held (core/session
// TestHostileAgentFramesQueuedByCountNotBytes).
func TestHostileAnonymousAgentPaddedLabelUpdates(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads, and reads the process's heap
	const frames, padding, bound = 200, 1 << 20, 32 << 20
	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	stream, err := pb.NewDispatcherClient(conn).ConnectHTTP(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Header(); err != nil {
		t.Fatalf("the anonymous registration was refused: %v", err)
	}
	frame := &pb.HTTPProxyResponse{Labels: &pb.LabelUpdate{Labels: map[string]string{"a": "b"}}, Routing: &pb.RoutingInfo{AgentId: string(make([]byte, padding))}}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	began := time.Now()
	sent := make(chan error, 1)
	go func() {
		for range frames {
			if err := stream.Send(frame); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	// 5 s: the relay applies about 35 of the 200 in that time. A relay that
	// bounds what it holds leaves the rest with the sender.
	wait, done := stalltest.WithTimeout(ctx, 5*time.Second)
	defer done()
	all := false
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
		all = true
	case <-wait.Done():
	}
	took := time.Since(began)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); all && grew > bound {
		t.Fatalf("a peer with no credential sent %d label updates padded to %d bytes (%d bytes) in %v: the relay took them all off the stream and holds them (heap in use grew %d bytes, want at most %d) while it applies 5 a second",
			frames, padding, frames*padding, took.Round(time.Millisecond), grew, bound)
	}
}

// TestHostileAnonymousAgentRefusedCallsAreForgotten: a peer with no
// credential registers an nf1 address, opens the agent-to-agent stream
// (AgentTunnel) beside it, sends the first frame of call after call, never
// a last one, and reads every refusal. The relay remembers each refused
// call until its last frame comes: what it remembers must have a bound, in
// calls and in bytes. At most unanswered calls wait at once, so the heap
// holds what is remembered, not what so many goroutines at a time left.
func TestHostileAnonymousAgentRefusedCallsAreForgotten(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads, and reads the process's heap
	const calls, idLen, unanswered, bound = 20000, 2048, 256, 8 << 20
	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	client := pb.NewDispatcherClient(conn)
	reg, err := client.ConnectHTTP(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Header(); err != nil {
		t.Fatalf("the anonymous registration was refused: %v", err)
	}
	tunnel, err := client.AgentTunnel(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.Header(); err != nil {
		t.Fatalf("the anonymous peer's AgentTunnel was refused: %v", err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	pad := strings.Repeat("x", idLen-8)
	sent, open := make(chan error, 1), make(chan struct{}, unanswered)
	go func() {
		for i := range calls {
			frame := &pb.TunnelFrame{TransactionId: fmt.Sprintf("%08d%s", i, pad), Routing: &pb.RoutingInfo{TargetAgentId: "some-agent"}}
			select {
			case open <- struct{}{}:
			case <-ctx.Done():
				sent <- ctx.Err()
				return
			}
			if err := tunnel.Send(frame); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	for refused := 0; refused < calls; {
		f, err := tunnel.Recv()
		if err != nil {
			t.Fatalf("after %d refusals: %v", refused, err)
		}
		if f.GetMessageType() == "error" {
			refused++
			<-open
		}
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d heap bytes more after %d refused calls", int64(after.HeapAlloc)-int64(before.HeapAlloc), calls)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > bound {
		t.Fatalf("a peer with no credential had %d agent-to-agent calls refused, each answered and read: the relay holds %d more heap bytes for them (want at most %d) while the peer keeps its stream", calls, grew, bound)
	}
}

// TestHostileAnonymousAgentCallsThatReadNothing: a peer with no
// credential registers an nf1 address, opens the agent-to-agent stream
// (AgentTunnel) beside it and sends calls it never reads the answers of.
// The relay refuses each (an address with no account reaches no agent);
// what waits for the peer to read is bounded, and the relay takes no
// further call meanwhile.
func TestHostileAnonymousAgentCallsThatReadNothing(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads, and counts the process's goroutines
	const calls, bound = 20000, 100
	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	client := pb.NewDispatcherClient(conn)
	reg, err := client.ConnectHTTP(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Header(); err != nil {
		t.Fatalf("the anonymous registration was refused: %v", err)
	}
	tunnel, err := client.AgentTunnel(anonContext(ctx, l))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.Header(); err != nil {
		t.Fatalf("the anonymous peer's AgentTunnel was refused: %v", err)
	}
	goroutines := runtime.NumGoroutine()
	var sent atomic.Int64
	go func() {
		for i := range calls {
			// A whole call in one small frame; its answer is never read.
			frame := &pb.TunnelFrame{TransactionId: fmt.Sprintf("t%d", i), Eom: true, Routing: &pb.RoutingInfo{TargetAgentId: "some-agent"}}
			if tunnel.Send(frame) != nil {
				return // the relay ended the stream
			}
			sent.Add(1)
		}
	}()
	// Settled: neither the frames sent nor the goroutines moved for a second.
	for last, lastSent, same := -1, int64(-1), 0; same < 10; {
		wait, done := context.WithTimeout(ctx, 100*time.Millisecond)
		<-wait.Done()
		done()
		if ctx.Err() != nil {
			t.Fatal("the relay never settled")
		}
		if n, m := runtime.NumGoroutine(), sent.Load(); n == last && m == lastSent {
			same++
		} else {
			last, lastSent, same = n, m, 0
		}
	}
	grew := runtime.NumGoroutine() - goroutines
	t.Logf("%d frames sent, %d more goroutines", sent.Load(), grew)
	if grew > bound {
		t.Fatalf("a peer with no credential sent %d agent-to-agent frames and read nothing: the relay holds %d more goroutines, want at most %d", sent.Load(), grew, bound)
	}
}

// TestAnonymousSourceFramesBounded: five registrations of one source each
// send frames faster than the relay serves them: each alone is inside its
// stream's bound, together they pass the source's (nf1anon
// SourceFrameBytes), and a session that goes past it ends. The relay
// serves a session's label updates at 5 a second, so with 64 KiB frames it
// falls 32 MiB behind on any machine, and each frame it reads keeps the
// session's heartbeat: without the budget none ends.
func TestAnonymousSourceFramesBounded(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads
	const sessions, padding = 5, 64 << 10
	enableNF1Anon(t, anonSettings{})
	r := relaycoretest.New(t)
	ctx, cancel := stalltest.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	ended := make(chan error, sessions)
	for range sessions {
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := grpc.NewClient(r.GRPC, append(grpcclient.ClientIdentity(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck
		stream, err := pb.NewDispatcherClient(conn).ConnectHTTP(anonContext(ctx, l))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Header(); err != nil {
			t.Fatalf("the anonymous registration was refused: %v", err)
		}
		go func() {
			frame := &pb.HTTPProxyResponse{Labels: &pb.LabelUpdate{Labels: map[string]string{"a": "b"}}, Routing: &pb.RoutingInfo{AgentId: string(make([]byte, padding))}}
			for stream.Send(frame) == nil {
			}
			for {
				if _, err := stream.Recv(); err != nil {
					ended <- err
					return
				}
			}
		}()
	}
	select {
	case err := <-ended:
		t.Logf("a session ended: %v", err)
	case <-ctx.Done():
		t.Fatal("no session past the source's budget ended")
	}
}
