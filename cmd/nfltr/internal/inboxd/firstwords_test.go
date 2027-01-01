// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/push"
)

// A sender that reads none of the service's first words, or stops before the
// next one, has the session for no longer than those words may take.
func TestTheFirstWordsAreBounded(t *testing.T) {
	t.Parallel()
	for name, words := range map[string]func(c net.Conn){
		"the hello": func(net.Conn) {},
		"the link's": func(c net.Conn) {
			_, _ = io.ReadFull(c, make([]byte, len(push.RecvHello)))
			_ = push.WriteTransfer(c, push.Transfer{Link: true})
		},
		"the code's": func(c net.Conn) {
			_, _ = io.ReadFull(c, make([]byte, len(push.RecvHello)))
			_ = push.WriteTransfer(c, push.Transfer{Code: true})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				here, there := net.Pipe()
				defer here.Close() //nolint:errcheck
				ended := make(chan time.Duration, 1)
				began := time.Now()
				go func() {
					NewReceive(t.TempDir(), nil, nil, nil).Session(there)
					ended <- time.Since(began)
				}()
				words(here)
				select {
				case d := <-ended:
					if d > RecvTransferWait {
						t.Errorf("it ended after %v", d)
					}
				case <-time.After(10 * RecvTransferWait): //realclock: the bubble's clock
					t.Error("the session is open")
				}
			})
		})
	}
}
