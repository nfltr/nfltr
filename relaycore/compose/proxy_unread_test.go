// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/compose"
	"github.com/nfltr/nfltr/relaycore/core/frontend"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/platform/config"
	flag "github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// anyone is a provider that takes every token, as its one machine.
type anyone struct{ machine identity.MachineID }

func (anyone) Name() string { return "test" }
func (a anyone) Authenticate(context.Context, identity.Credential) (identity.Principal, error) {
	return identity.Principal{Owner: "o", Subject: "s", Machine: a.machine}, nil
}

// endless is an HTTP ingress whose agent answers for as long as its answer
// is taken; ended is closed when it is not any more.
type endless struct{ ended chan struct{} }

func (endless) Name() string                 { return "endless" }
func (endless) Settings() []frontend.Setting { return nil }
func (e endless) Attach(_ context.Context, h frontend.Host) error {
	h.MountHTTP(frontend.AgentHTTP{Serve: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(e.ended)
		for b := make([]byte, 64<<10); ; {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})})
	return nil
}

// TestProxyEndsAnAnswerNobodyReads: a visitor that asks and never reads its
// answer is cut after http.server.write_timeout; its request, connection
// and what the agent still sends are not held for as long as it likes.
func TestProxyEndsAnAnswerNobodyReads(t *testing.T) {
	//serial: sets the process-global viper config compose.Serve reads (as do the relay packages under it) and os.Args for SetDefaultFlags
	if flag.CommandLine.Lookup(config.ProxyServerPort) == nil {
		args := os.Args
		os.Args = os.Args[:1]
		config.SetDefaultFlags()
		os.Args = args
	}
	prev := viper.Get("http.server.write_timeout")
	viper.Set("http.server.write_timeout", time.Second)
	t.Cleanup(func() { viper.Set("http.server.write_timeout", prev) })
	var ls compose.Ports
	for _, l := range []*net.Listener{&ls.Proxy, &ls.GRPC, &ls.Internal} {
		var err error
		if *l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	e := endless{make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- compose.Serve(ctx, slog.New(slog.DiscardHandler), ls, []frontend.Frontend{e}, anyone{identity.NewMachineID()})
	}()
	t.Cleanup(func() { stop(); <-done })
	c, err := net.Dial("tcp", ls.Proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() }) // before the relay's own end
	if _, err := io.WriteString(c, "GET /x HTTP/1.1\r\nHost: relay.test\r\nX-Agent-Id: web\r\nAuthorization: Bearer k\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("HTTP/1.1 200"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "HTTP/1.1 200" { // and nothing after it
		t.Fatalf("the relay answered %q, %v; want the agent's 200", got, err)
	}
	bound, cancel := stalltest.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-e.ended:
	case <-bound.Done():
		t.Fatal("an answer nobody reads is still being written 5 s on, http.server.write_timeout being 1 s")
	}
}
