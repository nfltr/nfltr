// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// The pipe stream's first byte each way is its version, 0x00, never
// stdin's: a peer that writes another (a newer stream form) is refused,
// exit 4 naming the update, with nothing of it on stdout; a peer that ends
// before writing one is refused the same way. The refusal resets the
// session after this end's version, which the reset delivers on the
// direct path as on the relayed one (counted resets): the peer reads the
// version, then the reset, promptly.
func TestStreamVersionByte(t *testing.T) {
	t.Parallel()
	for _, p := range paths {
		for name, first := range map[string][]byte{"newer": {0x01, 'h', 'i'}, "none": nil} {
			t.Run(p.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					tn := testRelay(t)
					lin, _ := stdin(t)
					lo := newOut()
					addr, lc := startListen(t, t.Context(), tn, p, lin, lo)
					tg, err := nfnet.ParseTarget(addr)
					if err != nil {
						t.Fatal(err)
					}
					d, err := nfnet.NewDialer(dialCfg(tn))
					if err != nil {
						t.Fatal(err)
					}
					defer d.Close() //nolint:errcheck
					c, err := d.DialTarget(tn.on(t.Context()), tg, nfnet.DialOptions{Direct: p.direct})
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close() //nolint:errcheck
					if _, err := c.Write(first); err != nil {
						t.Fatal(err)
					}
					_ = c.CloseWrite() // listen may have refused and closed already
					// the reads' bound: a listen that takes the stream as data
					// never ends it (its stdin stays open), and the bubble's
					// timers keep running, so only a deadline ends the read
					if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
						t.Fatal(err)
					}
					var b [1]byte
					if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != streamVersion {
						t.Errorf("listen's first byte %#02x (%v), want the version %#02x", b[0], err, streamVersion)
					}
					t0 := time.Now()
					if n, err := io.Copy(io.Discard, c); n != 0 || nfnet.CodeOf(err) != nfnet.CodeReset {
						t.Errorf("listen's stream after its version: %d bytes more, then %v; want none, then the reset (CodeReset)", n, err)
					}
					wait(t, "listen", lc, int(nfnet.CodeRefused))
					// promptly, never a detach bound's 30 s for an end
					// nobody acknowledges
					if d := time.Since(t0); d > 10*time.Second {
						t.Errorf("listen exited %v after its version was read, want promptly", d)
					}
					if got := lo.bytes(); len(got) != 0 {
						t.Errorf("listen's stdout got %q of a refused stream", got)
					}
				})
			})
		}
	}
	var other bytes.Buffer
	other.WriteByte(0x01)
	if err := readVersion(&other); nfnet.CodeOf(err) != nfnet.CodeRefused || !strings.Contains(err.Error(), "update nfltr-pipe") {
		t.Errorf("readVersion(0x01) = %v, want refused naming the update", err)
	}
	// no byte at all is refused as what it is, never as "version byte 0x00"
	// (this end's own), and names the next step
	if err := readVersion(bytes.NewReader(nil)); nfnet.CodeOf(err) != nfnet.CodeRefused || strings.Contains(err.Error(), "0x00") || !strings.Contains(err.Error(), "without sending a byte") || !strings.Contains(err.Error(), "run `nfltr-pipe version` on both ends and update the older one") {
		t.Errorf("readVersion(no byte) = %v, want refused saying the other end sent nothing, with the next step", err)
	}
	if err := readVersion(bytes.NewReader([]byte{streamVersion, 'x'})); err != nil {
		t.Errorf("readVersion(0x00) = %v", err)
	}
}
