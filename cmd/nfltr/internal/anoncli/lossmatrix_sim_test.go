// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded test payload, not a secret
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// TestShareLossMatrix: a share completes on every path at every loss rate
// and size, each hop of the path losing that share of its packets for the
// whole share, the code's claim included (sharelab: direct, one relay over
// QUIC and over TCP, chained relays). Every cell ends within
// sharelab.Bound with both sides done, the received file the sent one's
// SHA-256, on the path the cell names, two more files whose names
// differ in case only beside all but the shortest, and no goroutine left.
//
// LOSSMATRIX_SEED and LOSSMATRIX_SEEDS pick the seeds, LOSSMATRIX_BIG=1
// adds a 70 MiB file (make test-lossmatrix); a failure prints its replay.
func TestShareLossMatrix(t *testing.T) {
	t.Parallel()
	first, n := sharelab.Seeds()
	for _, p := range sharelab.Paths {
		for _, loss := range sharelab.Losses {
			for _, size := range sharelab.Sizes() {
				t.Run(fmt.Sprintf("%s/loss-%g/%d", p, loss*100, size), func(t *testing.T) {
					t.Parallel()
					for seed := first; seed < first+n; seed++ {
						t.Run(fmt.Sprint(seed), func(t *testing.T) {
							t.Parallel()
							synctest.Test(t, func(t *testing.T) { shareLossRun(t, seed, p, loss, size) })
							if t.Failed() {
								t.Logf("replay: LOSSMATRIX_SEED=%d go test -count=1 -run '^%s$' ./cmd/nfltr/internal/anoncli/", seed, filepath.Dir(t.Name()))
							}
						})
					}
				})
			}
		}
	}
}

func shareLossRun(t *testing.T, seed uint64, p sharelab.Path, loss float64, size int64) {
	nf1Viper()
	l := sharelab.New(t, simNF1Host, seed, p, loss)
	e := Lab{HTTP: l.HTTP, List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver}.env()
	ctx, cancel := context.WithTimeout(withEnv(context.Background(), e), sharelab.Bound(size))
	defer cancel()
	b := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8)}).Read(b)
	src, dir := filepath.Join(t.TempDir(), "file.bin"), t.TempDir()
	must(t, os.WriteFile(src, b, 0o600))
	files, all, arrived := []string{src}, size, func(string) {}
	if size > 1<<10 { // the shortest share is one file: more take a round trip more to end than sharelab.EndSlack
		var photos []string
		photos, arrived = sharelab.CaseNames(t)
		files, all = append(files, photos...), size+sharelab.CaseNamesSize
	}

	start := time.Now()
	o, err := Share(ctx, l.Home, files)
	if err != nil {
		t.Fatalf("share: %v; %s", err, l.Stats())
	}
	done := make(chan error, 1)
	go func() { _, err := o.Run(ctx, nil, nil); l.Ended("send"); done <- err }()
	defer func() { cancel(); o.Close() }()
	tg, err := ParseTarget(l.Own, o.Code)
	must(t, err)
	in, err := Claim(ctx, tg)
	if err != nil {
		t.Fatalf("claim: %v; %s", err, l.Stats())
	}
	var got int64
	if _, err := in.Accept(ctx, dir, func(n int64) { got = n; l.Landed(n, all) }); err != nil {
		t.Fatalf("accept after %d of %d bytes and %v: %v; %s", got, size, time.Since(start), err, l.Stats())
	}
	l.Ended("receive")
	if err := <-done; err != nil {
		t.Fatalf("run: the receiver has every byte, the sender says %v; %s", err, l.Stats())
	}
	took := time.Since(start)
	r, err := os.ReadFile(filepath.Join(dir, "file.bin"))
	must(t, err)
	if sha256.Sum256(r) != sha256.Sum256(b) {
		t.Fatalf("the received file is not the sent one (%d bytes, want %d)", len(r), size)
	}
	arrived(dir)
	l.Check(t, size, loss)
	l.Row(t, "share", "send", loss, size, seed, took)
}
