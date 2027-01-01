// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manyFiles makes base/many: n one-byte files in one directory named
// dirLen bytes long, and returns base.
func manyFiles(t *testing.T, n, dirLen int) string {
	t.Helper()
	base := t.TempDir()
	d := filepath.Join(base, "many", strings.Repeat("d", dirLen))
	must(t, os.MkdirAll(d, 0o755))
	for i := range n {
		must(t, os.WriteFile(filepath.Join(d, fmt.Sprintf("f%06d", i)), []byte{byte(i)}, 0o644))
	}
	return base
}

// An offer whose manifest is larger than a control frame (16 MiB: about
// 95,000 files at 30-character paths) lands whole: the manifest goes in
// as many frames as it takes (docs/manifest.md).
func TestOfferLargerThanAFrameLands(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("50,000 files")
	}
	if traceOn {
		t.Skip("a trace per file (an open file and a TLC run each): TestManyFrames is the traced case")
	}
	base := manyFiles(t, 50_000, 220)
	s, err := NewSource([]string{filepath.Join(base, "many")})
	must(t, err)
	if b, _ := json.Marshal(s.Manifest); len(b) <= 16<<20 {
		t.Fatalf("the manifest is %d bytes, want more than one frame", len(b))
	}
	dst := t.TempDir()
	sr, rr := session(t, s, dst, 0)
	if sr.err != nil || rr.err != nil || !rr.a.OK || rr.a.Files != 50_000 {
		t.Fatalf("sender %+v %v, receiver %+v %v", sr.a, sr.err, rr.a, rr.err)
	}
	if digest(t, base) != digest(t, dst) {
		t.Fatal("what landed differs from the source")
	}
}

// With frames of a few hundred bytes every manifest and every striped
// want is many frames: a transfer, a cut and its resume, a striped
// receive and its resume, a commit finished after a crash and by the
// sweep land as with one frame each (the intent record keeps the frames).
func TestManyFrames(t *testing.T) {
	//serial: sets a package-level test hook (frameBudget); parallel once it is per receive
	frameBudget = 300
	defer func() { frameBudget = maxControl }()
	for name, f := range map[string]func(*testing.T){
		"lands":                   TestTransferLandsWhole,
		"cut resumes":             TestCutTransferResumes,
		"crash finished":          TestCommitStoppedByACrashIsFinished,
		"stale intent finished":   TestStaleStageWithIntentIsFinished,
		"striped once":            TestStripedReceiveSendsEachChunkOnce,
		"striped cut mid chunk":   TestStripedReceiveSurvivesAConnectionCutMidChunk,
		"striped resumes":         TestStripedReceiveResumesAfterAStop,
		"concurrent receive busy": TestConcurrentReceiveOfAnOfferIsBusy,
	} {
		t.Run(name, f)
	}
	t.Run("frames", func(t *testing.T) {
		s, err := NewSource([]string{tree(t, 1<<10)})
		must(t, err)
		x, y := net.Pipe()
		defer x.Close() //nolint:errcheck
		go func() { _, _, _ = s.Serve(x) }()
		frames, _, err := manifest(newConn(y), maxManifest)
		must(t, err)
		if len(frames) < 3 {
			t.Fatalf("%d frames, want a head and two or more entries frames", len(frames))
		}
		m, err := parseOffer(frames, maxEntries)
		must(t, err)
		if len(m.Entries) != len(s.Manifest.Entries) || m.Entries[len(m.Entries)-1] != s.Manifest.Entries[len(m.Entries)-1] {
			t.Fatalf("parsed %d entries, sent %d", len(m.Entries), len(s.Manifest.Entries))
		}
	})
}
