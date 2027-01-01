// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// muteAgent plays an agent that takes every frame and acks no session's
// end: it records the sessions the relay closed whole (a visitor's abort,
// an in-process conn's close) until stop closes.
type muteAgent struct {
	mu      sync.Mutex
	aborted map[string]bool
	stop    chan struct{}
	done    chan struct{}
}

func newMuteAgent(a *tcpAgentStream) *muteAgent {
	m := &muteAgent{aborted: map[string]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(m.done)
		for {
			select {
			case f := <-a.SendCh:
				if f.GetClose() && !f.GetHalf() {
					m.mu.Lock()
					m.aborted[f.GetSessionId()] = true
					m.mu.Unlock()
				}
			case <-m.stop:
				return
			}
		}
	}()
	return m
}

func (m *muteAgent) aborts() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.aborted)
}

func (m *muteAgent) end() { close(m.stop); <-m.done }

func sessionCount(a *tcpAgentStream) int {
	a.Mu.Lock()
	defer a.Mu.Unlock()
	return len(a.Sessions)
}

// closedInProc is an in-process session id on a whose app wrote, half-closed,
// took the agent's half close and closed the conn: its end waits for the
// agent's ack.
func closedInProc(t *testing.T, a *tcpAgentStream, id string) {
	t.Helper()
	sess := newTCPSession()
	a.addSession(id, sess)
	a.openCredit(id, sess)
	c := &inProcConn{agentStream: a, sessionID: id, sess: sess, cleanupFn: func() { a.removeSession(id); sess.markClosed() }}
	if _, err := c.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	a.Dispatch(&pb.TCPData{SessionId: id, Close: true, Half: true})
	_ = c.Close()
}

// TestTCPTunnelEndAckBoundedForMuteAgent: a connected agent that never
// acks a session's end pins neither the session nor a goroutine past the
// ack's idle bound (spec/AgentLink.tla GiveUp, mutant ack-forever): each
// session is closed toward the agent and forgotten, and past the
// stream's cap (AckCap, mutant no-ack-cap) at once. Before, an
// in-process conn's forgetOnceAcked and a visitor's handleLocalConn
// waited until the stream ended.
func TestTCPTunnelEndAckBoundedForMuteAgent(t *testing.T) {
	t.Parallel()
	const n = 4
	t.Run("in-process", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := NewTCPAgentStream()
			m := newMuteAgent(a)
			for i := range n {
				closedInProc(t, a, fmt.Sprint(i))
			}
			synctest.Wait()
			if got := sessionCount(a); got != n {
				t.Fatalf("%d sessions before the ack's idle bound, want %d", got, n)
			}
			time.Sleep(endAckIdle)
			synctest.Wait()
			if got := sessionCount(a); got != 0 {
				t.Fatalf("%d sessions held past the ack's idle bound, want 0", got)
			}
			if got := m.aborts(); got != n {
				t.Fatalf("%d sessions closed toward the agent, want %d", got, n)
			}
			if got := a.ackWaits.Load(); got != 0 {
				t.Fatalf("%d ack waits left, want 0", got)
			}
			m.end() // no goroutine of the sessions may remain: the bubble's check
		})
	})
	t.Run("endpoint", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := NewTCPAgentStream()
			m := newMuteAgent(a)
			d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
			var wg sync.WaitGroup
			for range n {
				client, relay := net.Pipe()
				wg.Go(func() { _ = d.handleLocalConn(relay, TCPEndpoint{AgentID: "agent"}, a) })
				_ = client.Close() // the client's half close (its only end on a pipe)
			}
			synctest.Wait()
			a.Mu.Lock()
			ids := slices.Collect(maps.Keys(a.Sessions))
			a.Mu.Unlock()
			for _, id := range ids {
				a.Dispatch(&pb.TCPData{SessionId: id, Close: true, Half: true}) // the agent's, never acked
			}
			synctest.Wait()
			if got := sessionCount(a); got != n {
				t.Fatalf("%d sessions before the ack's idle bound, want %d", got, n)
			}
			time.Sleep(endAckIdle)
			wg.Wait()
			synctest.Wait() // the agent took every frame
			if got := m.aborts(); got != n {
				t.Fatalf("%d sessions closed toward the agent, want %d", got, n)
			}
			if got := sessionCount(a); got != 0 {
				t.Fatalf("%d sessions held past the ack's idle bound, want 0", got)
			}
			m.end()
		})
	})
	t.Run("cap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := NewTCPAgentStream()
			a.ackWaitCap = 2
			m := newMuteAgent(a)
			for i := range n {
				closedInProc(t, a, fmt.Sprint(i))
			}
			synctest.Wait()
			if got := sessionCount(a); got != 2 {
				t.Fatalf("%d sessions wait for the ack, want the cap 2", got)
			}
			time.Sleep(endAckIdle)
			synctest.Wait()
			if got := sessionCount(a); got != 0 {
				t.Fatalf("%d sessions held past the ack's idle bound, want 0", got)
			}
			if got := m.aborts(); got != n {
				t.Fatalf("%d sessions closed toward the agent, want %d", got, n)
			}
			m.end()
		})
	})
}
