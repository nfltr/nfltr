// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

// Parity: xfer
// over nfltr-send's own sessions (nfnet: the relay, the direct path) and
// over the in-memory ones of xfertest, the session contract alone, gives
// the same bytes, the same commit and the same resume.

const parityChunk = 256 << 10 // a data frame

// parityOffer is n random files of size bytes each.
func parityOffer(t *testing.T, n, size int) string {
	dir := filepath.Join(t.TempDir(), "offer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		b := make([]byte, size)
		_, _ = rand.Read(b)
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func treeDigest(t *testing.T, dir string) string {
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		_, _ = io.WriteString(h, rel+"\n")
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p) // #nosec G304,G122 -- the test's own files
			_, _ = h.Write(b)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// cutAfter is a session whose reads stop after n bytes: the session is
// reset there.
type cutAfter struct {
	xfer.Session
	n int
}

func (c *cutAfter) Read(p []byte) (int, error) {
	if c.n <= 0 {
		_ = c.Session.Reset()
		return 0, io.ErrUnexpectedEOF
	}
	k, err := c.Session.Read(p[:min(len(p), c.n)])
	c.n -= k
	return k, err
}

// A striped transfer (4 sessions) lands the same bytes over the direct
// path as over in-memory sessions.
func TestParityStriped(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay; no per-relay config to inject)
	src := parityOffer(t, 4, 3*parityChunk+7)
	r := anonRelay(t, true)
	addr, _ := serveAnon(t, r, src)
	viaNet := t.TempDir()
	if code := receiveFromK(t, r, addr, nfnet.DirectOn, viaNet, 4); code != 0 {
		t.Fatalf("receive exit %d", code)
	}
	s, err := xfer.NewSource([]string{src})
	if err != nil {
		t.Fatal(err)
	}
	mem := &xfertest.Sender{Source: s}
	viaMem := t.TempDir()
	a, err := mem.Receive(t.Context(), viaMem, 4)
	mem.Wait()
	if err != nil || !a.OK || a.Files != 4 {
		t.Fatalf("in memory: %+v, %v", a, err)
	}
	want := treeDigest(t, src)
	if treeDigest(t, filepath.Join(viaNet, "offer")) != want || treeDigest(t, filepath.Join(viaMem, "offer")) != want {
		t.Fatal("the landed files differ from the offer")
	}
}

// A transfer cut at the same byte of its session resumes the same over
// both: the next session's want holds the same verified bytes (one
// session, so the cut is at the same frame of the same stream).
func TestParityResume(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (anonRelay; no per-relay config to inject); swaps the package's receive
	src := parityOffer(t, 1, 16*parityChunk)
	cutAt := 8*parityChunk + 1000 // inside the ninth data frame
	// nfnet: receiveTo's tries resume the cut session.
	var held []int64
	defer func(f func(context.Context, xfer.Session, xfer.Receiving) (xfer.Answer, error)) { receive = f }(receive)
	receive = func(ctx context.Context, first xfer.Session, o xfer.Receiving) (xfer.Answer, error) {
		start := o.Start
		o.Start = func(total, h int64) {
			if start != nil {
				start(total, h)
			}
			held = append(held, h)
		}
		if len(held) == 0 {
			first = &cutAfter{Session: first, n: cutAt}
		}
		return xfer.ReceiveFrom(ctx, first, o)
	}
	r := anonRelay(t, true)
	addr, _ := serveAnon(t, r, src)
	viaNet := t.TempDir()
	if code := receiveFromK(t, r, addr, nfnet.DirectOn, viaNet, 1); code != 0 {
		t.Fatalf("receive exit %d", code)
	}
	// In memory: the same cut, then a fresh sender (another session).
	s, err := xfer.NewSource([]string{src})
	if err != nil {
		t.Fatal(err)
	}
	viaMem := t.TempDir()
	var memHeld []int64
	for i := range 2 {
		mem := &xfertest.Sender{Source: s}
		first, _ := mem.Open(t.Context())
		if i == 0 {
			first = &cutAfter{Session: first, n: cutAt}
		}
		a, err := xfer.ReceiveFrom(t.Context(), first, xfer.Receiving{Dir: viaMem, K: 1, Start: func(_, h int64) { memHeld = append(memHeld, h) }})
		mem.Wait()
		if (i == 0) == (err == nil) || (i == 1 && !a.OK) {
			t.Fatalf("in memory, run %d: %+v, %v", i+1, a, err)
		}
	}
	if len(held) != 2 || len(memHeld) != 2 || held[1] != memHeld[1] || held[1] == 0 {
		t.Fatalf("held at each start: nfnet %v, in memory %v: want the same, the second not 0", held, memHeld)
	}
	want := treeDigest(t, src)
	if treeDigest(t, filepath.Join(viaNet, "offer")) != want || treeDigest(t, filepath.Join(viaMem, "offer")) != want {
		t.Fatal("the landed files differ from the offer")
	}
}
