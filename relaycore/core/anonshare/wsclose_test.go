// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

// TestWSCloseFiresItsDeadlines: Close fires a WebSocket carrier's two
// deadline timers, not only stops them: a read and a write after it end
// at the deadline (coder/websocket's timers set that as they run), not at
// the closed connection. Only a fired timer is sure to have left the
// runtime's timer heap (TestWSCloseFreesConn). Mutant ws-deadlines-stopped
// is caught here, not by the garbage collector: the runtime also sweeps
// stopped timers out of a P's heap whenever another timer of that P was
// moved to an earlier time, so there the mutant's carrier was freed too
// now and then and the mutant missed.
func TestWSCloseFiresItsDeadlines(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		closed := make(chan wsConn, 1)
		srv, _ := memServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Error(err)
				close(closed)
				return
			}
			c := wsConn{websocket.NetConn(context.Background(), ws, websocket.MessageBinary), ws}
			_ = c.SetDeadline(time.Now().Add(writeLimit(Frame{Kind: FrameWord})))
			_ = c.Close()
			closed <- c
		}), (*httptest.Server).Start)
		ws, _, err := websocket.Dial(t.Context(), srv.URL, &websocket.DialOptions{HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		defer ws.CloseNow() //nolint:errcheck
		c, ok := <-closed
		if !ok {
			return
		}
		time.Sleep(time.Millisecond) // the bubble's: a timer due now has run after it
		synctest.Wait()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a read after Close: %v, want its deadline passed", err)
		}
		if _, err := c.Write([]byte{1}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a write after Close: %v, want its deadline passed", err)
		}
	})
}
