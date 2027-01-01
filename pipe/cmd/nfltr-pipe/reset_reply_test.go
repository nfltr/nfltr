// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// A refusal written just before a reset reaches the peer: the listening
// end accepts the session (relayed or direct), writes its refusal (a line naming why,
// or a reply past the session's window) and resets at once, as many
// sites above link do (a reset is a failed end, which a refusal is). The
// dialer reads every byte of it, then the reset (CodeReset), never the
// reset alone: link's reset counts the bytes written before it, the
// relay passes them on before it, a direct path's (pathswitch's) counts
// them too, and the accepted conn's Reset leaves what it was given to
// send (TestStreamVersionByte's race: its refusal closed instead until
// resets delivered on both paths), its direct session cut only once
// they went on (TestQueueResetCutsAfterWhatItWrote).
func TestRefusalThenResetDeliversTheReply(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		for name, reply := range map[string][]byte{
			"line":         []byte("refused: this end speaks another stream; update the older end\n"),
			"past-windows": bytes.Repeat([]byte("refusal "), 40<<10),
		} {
			t.Run(p.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					tn := testRelay(t)
					ctx := tn.on(t.Context())
					l, _, err := nf1.Mint(tn.host)
					if err != nil {
						t.Fatal(err)
					}
					if p.direct != nfnet.DirectOff {
						if l, err = l.WithDirect(); err != nil {
							t.Fatal(err)
						}
					}
					cfg := listenCfg(tn, p.anon)
					cfg.Agent = "pipe-refusal"
					ln, err := nfnet.Listen(ctx, cfg, "pipe", nfnet.ListenOptions{Address: l, Direct: p.direct})
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close() //nolint:errcheck
					refused := make(chan error, 1)
					go func() {
						nc, err := ln.Accept()
						if err != nil {
							refused <- err
							return
						}
						_, err = nc.Write(reply)
						_ = nc.(*nfnet.Conn).Reset()
						refused <- err
					}()
					tg, err := nfnet.ParseTarget(ln.Address())
					if err != nil {
						t.Fatal(err)
					}
					d, err := nfnet.NewDialer(dialCfg(tn))
					if err != nil {
						t.Fatal(err)
					}
					defer d.Close() //nolint:errcheck
					c, err := d.DialTarget(ctx, tg, nfnet.DialOptions{Direct: p.direct})
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close() //nolint:errcheck
					if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
					got, rerr := io.ReadAll(c)
					if err := <-refused; err != nil {
						t.Fatalf("the listening end's accept or write: %v", err)
					}
					if !bytes.Equal(got, reply) {
						t.Fatalf("the dialer read %d of the refusal's %d bytes, then %v: want all of it, then the reset", len(got), len(reply), rerr)
					}
					if nfnet.CodeOf(rerr) != nfnet.CodeReset {
						t.Fatalf("the dialer's read after the refusal: %v, want the reset (CodeReset)", rerr)
					}
				})
			})
		}
	}
}
