// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestMoveAskedAtDrainStart: a leaving replica asks an agent that moves
// to move as the drain starts, not at a jittered moment of the window
// (which kept the agent, and peers' sessions to it, on the leaving replica
// for up to half the window).
func TestMoveAskedAtDrainStart(t *testing.T) {
	//serial: the pod IP and relay config it sets are process-wide (directory.GetPodIP reads the environment; viper)
	synctest.Test(t, func(t *testing.T) {
		d, s, sink, _, inv, drain := movingSession(t)
		d.gracefulShutdownTimeout = 10 * time.Minute
		ctx, stop := context.WithCancel(t.Context())
		watched := make(chan struct{})
		go func() { defer close(watched); _ = d.WatchAgentSession(ctx, "agent-1", s, inv, make(chan error)) }()
		defer func() { stop(); <-watched }() // the watcher ends with the test
		drain()
		synctest.Wait() // no time passes: asked at the drain's start
		if len(sink.steps()) == 0 {
			t.Fatal("no MOVE_RECONNECT at the drain's start")
		}
		if got := sink.steps()[0]; got != pb.Move_MOVE_RECONNECT {
			t.Fatalf("sent %v, want MOVE_RECONNECT", got)
		}
	})
}

// TestAgentLinkRunsToDrainDeadline: an agent's sessions on its agent link,
// over TCP and over QUIC, run on when the relay's drain starts (Run's ctx
// ends: QUIC used to be drained at once there) and when its agent port
// closes (TCP used to be drained at once there), and are aborted
// CodeDrainDeadline at the drain's deadline, not before.
func TestAgentLinkRunsToDrainDeadline(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		ag        harnessAgent
		transport string
	}{{"tcp", agentCurrent, dataplane.AgentLinkTCP}, {"quic", agentQUIC, dataplane.AgentLinkQUIC}} {
		t.Run(tc.name, func(t *testing.T) {
			// Again if the machine stalled: the drain's deadline is a time,
			// which a stall uses up.
			if err := stalltest.Try(t, func() error { return runsToDrainDeadline(t, tc.ag, tc.transport) }); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func runsToDrainDeadline(t *testing.T, ag harnessAgent, transport string) error {
	t.Helper()
	h := startTunnelHarnessWith(t, startTarget(t), nil, "", 0, relayCurrent, ag)
	if err := linkUp(h, transport); err != nil { // the link comes up after the primary: a session before rides another path
		return err
	}
	c := h.Dial(t)
	t.Cleanup(func() { _ = c.Close() })
	echo := func(msg string) error {
		if _, err := c.Write([]byte(msg)); err != nil {
			return err
		}
		got := make([]byte, len(msg))
		_ = stalltest.SetReadDeadline(c, 5*time.Second)
		_, err := io.ReadFull(c, got)
		if err == nil && !bytes.Equal(got, []byte(msg)) {
			err = errors.New("echo " + string(got))
		}
		return err
	}
	if _, err := c.Write(targetHeader('e', 0)); err != nil {
		return err
	}
	if err := echo("before"); err != nil {
		return err
	}
	h.D.Link.Mu.Lock()
	var on bool
	for _, conns := range h.D.Link.Conns {
		for _, lc := range conns {
			on = on || lc.Transport == transport
		}
	}
	h.D.Link.Mu.Unlock()
	if !on {
		return fmt.Errorf("no %s agent-link connection bound", transport)
	}

	deadline := time.Now().Add(3 * time.Second)
	h.D.DrainBy = func() time.Time { return deadline }
	if h.StopQUIC != nil {
		h.StopQUIC() // the drain starts
	}
	time.Sleep(200 * time.Millisecond) //realclock: real-socket smoke: tcprig's relay and agent; the session must outlive the drain's start, which no event marks
	if err := echo("drain started"); err != nil {
		return fmt.Errorf("after the drain started: %w", err)
	}
	go h.Srv.GracefulStop() // the agent port closes
	//realclock: real-socket smoke: as above, for the port's close
	time.Sleep(200 * time.Millisecond)
	if err := echo("port closed"); err != nil {
		return fmt.Errorf("after the agent port closed, %v before the deadline: %w", time.Until(deadline), err)
	}
	_ = stalltest.SetReadDeadline(c, max(time.Until(deadline), 0)+5*time.Second)
	_, err := c.Read(make([]byte, 1))
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("the session outlived the drain's deadline: %v", err)
	}
	if early := time.Until(deadline); early > 100*time.Millisecond {
		return fmt.Errorf("the session ended %v before the deadline: %w", early, err)
	}
	return nil
}
