// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// The legs of every party share the connections between two relays. A frame
// of one party that is empty, too large, of no kind, cut or no frame at all
// ends nothing of another's: the share beside it goes on, both ways.
func TestChainOddFrameEndsNoOtherShare(t *testing.T) {
	t.Parallel()
	rs, _ := testRelays(t, 2, anonshare.DefaultLimits, 0)
	home, entry := rs[1], rs[0]
	ctx, cancel := stalltest.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	snd, rcv, _ := share(t, ctx, home, entry)
	for name, frame := range map[string][]byte{
		"nothing":      {},
		"empty frames": bytes.Repeat([]byte{1, 0, 0, 0}, 100),
		"too large":    {1, 0xff, 0xff, 0xff, 'x'},
		"no such kind": {0xff, 0, 0, 1, 'x'},
		"a cut frame":  {1, 0, 0, 9, 'x'},
		"junk":         bytes.Repeat([]byte("GET / HTTP/1.1\r\n"), 4096),
	} {
		o, err := home.cl.Open(ctx, anonshare.KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.Dial("tcp", entry.srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- the test's own relay
		if err != nil {
			t.Fatal(err)
		}
		_ = stalltest.SetDeadline(c, 20*time.Second)
		req := claimRequest(claimBody(t, home.id, o.Channel))
		if err := req.Write(c); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("%s: the claim: %v %v", name, resp, err)
		}
		_, _ = c.Write(frame)
		_ = c.CloseWrite()
		_, _ = io.Copy(io.Discard, c) // until its leg ended
		_ = c.Close()
		_ = o.Mailbox.(*anonshare.HTTPMailbox).Close()
		if err := sendWords(ctx, snd, rcv, 1); err != nil {
			t.Fatalf("after another party's %s, a word to the receiver: %v", name, err)
		}
		if err := sendWords(ctx, rcv, snd, 1); err != nil {
			t.Fatalf("after another party's %s, a word to the sender: %v", name, err)
		}
	}
}
