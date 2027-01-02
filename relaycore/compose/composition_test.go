// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"google.golang.org/grpc"
)

// TestCompositionPortsUntilTheDrain: the internal and metrics ports (pprof
// with profiling.enabled) serve, and without an agent port both close when
// the drain starts; Run returns and runs After.
func TestCompositionPortsUntilTheDrain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		il, ml := newPipeListener("internal:80"), newPipeListener("metrics:80")
		tr := &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr == il.Addr().String() {
				return il.dial()
			}
			return ml.dial()
		}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		ready := http.NewServeMux()
		ready.HandleFunc("/ready", func(http.ResponseWriter, *http.Request) {})
		after := make(chan struct{})
		c := &Composition{Core: &session.Core{}, Internal: il, InternalHandler: ready, Metrics: ml, After: func() { close(after) }, metricsHandler: profiledMetrics(true)}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		for _, u := range []string{"http://internal/ready", "http://metrics/debug/pprof/", "http://metrics/metrics"} {
			res, err := client.Get(u)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: %d", u, res.StatusCode)
			}
		}
		cancel()
		wait, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-wait.Done():
			t.Fatal("Run did not return after the drain started")
		}
		<-after
		if _, err := client.Get("http://metrics/metrics"); err == nil {
			t.Fatal("the metrics port still serves after the run")
		}
	})
}

// TestCompositionServesOnceTheAgentPortIsSetUp: the proxy port and readiness
// wait for the agent port's setup, so a gRPC call that reaches the HTTP side
// in the relay's first moment finds the gRPC server (AgentPort.GRPC).
func TestCompositionServesOnceTheAgentPortIsSetUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		logger := slog.New(slog.DiscardHandler)
		d := session.NewDispatcher(ctx, logger, nil, nil, directory.NewNoOpInventory(), directory.NewNoOpInventory(), time.Second)
		// The setup reads the listener's address: it stops there.
		al := &gatedListener{pipeListener: newPipeListener("agents:443"), gate: make(chan struct{})}
		il := newPipeListener("internal:80")
		var grpcSet, served, ready atomic.Bool
		c := &Composition{
			Core: &session.Core{Dispatcher: d, DrainBy: time.Now}, Logger: logger,
			Internal: il, InternalHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ready.Store(true) }),
			Agents: func() *AgentPort {
				return &AgentPort{
					Core: &session.Core{Dispatcher: d, DrainBy: time.Now}, Logger: logger,
					Auth: identity.NewAuthenticator("accounts", refusingWith{errors.New("no")}), Listener: al,
					Grace: time.Second, WaitClients: func(time.Duration) time.Duration { return 0 },
					GRPC: func(*grpc.Server) { grpcSet.Store(true) },
				}
			},
			Serve: []func(context.Context) error{func(ctx context.Context) error {
				if !grpcSet.Load() {
					t.Error("the proxy port serves without the agent port's gRPC server")
				}
				served.Store(true)
				<-ctx.Done()
				return nil
			}},
		}
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return il.dial() }}
		defer tr.CloseIdleConnections()
		asked := make(chan error, 1)
		go func() {
			res, err := (&http.Client{Transport: tr}).Get("http://internal/ready")
			if err == nil {
				err = res.Body.Close()
			}
			asked <- err
		}()
		synctest.Wait()
		if served.Load() || ready.Load() {
			t.Errorf("before the agent port is set up: proxy port serves %v, relay ready %v, want neither", served.Load(), ready.Load())
		}
		close(al.gate)
		if err := <-asked; err != nil {
			t.Error(err)
		}
		synctest.Wait()
		if !served.Load() {
			t.Error("the proxy port does not serve after the agent port's setup")
		}
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

// gatedListener's Addr waits for gate.
type gatedListener struct {
	*pipeListener
	gate chan struct{}
}

func (l *gatedListener) Addr() net.Addr { <-l.gate; return l.pipeListener.Addr() }

// pipeListener is an in-memory listener: dial hands Accept one end of a
// net.Pipe.
type pipeListener struct {
	addr   pipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func newPipeListener(addr string) *pipeListener {
	return &pipeListener{addr: pipeAddr(addr), conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) dial() (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.conns <- s:
		return c, nil
	case <-l.closed:
		return nil, errors.New("connection refused")
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeListener) Addr() net.Addr { return l.addr }
