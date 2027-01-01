// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A receive that was cut goes on in the same process from the chunks a
// Streamer handed on (a browser's download, which cannot be read back):
// they are neither sent again nor read. The staged bytes are overwritten
// between the two receives, so a read of them would fail the check or show
// in the committed file.
func TestReceiveGoesOnFromWhatAStreamerHandedOn(t *testing.T) {
	t.Parallel()
	const n, first = 20 * maxData, 6 * maxData
	src := tree(t, n)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter { return &cutter{Conn: c, left: first} }}
	one, _ := x.open(t.Context())
	if a, err := ReceiveFrom(t.Context(), one, Receiving{Dir: dst}); err == nil || a.OK { // no Open: its one session's cut ends it
		t.Fatalf("the cut receive: %+v, %v", a, err)
	}
	x.wg.Wait()
	var big string
	for _, e := range s.Manifest.Entries {
		if e.Size == n {
			big = e.Path
		}
	}
	sum, err := s.Sum()
	must(t, err)
	staged := filepath.Join(dst, StagePrefix+sum[:16], filepath.FromSlash(big))
	fi, err := os.Stat(staged)
	must(t, err)
	had := fi.Size() / maxData * maxData
	if had == 0 {
		t.Fatal("the cut receive wrote no chunk of the large file")
	}
	junk := bytes.Repeat([]byte{0xAA}, int(had))
	must(t, os.WriteFile(staged, junk, 0o600))

	asked := map[string]bool{}
	x2 := &striped{t: t, s: s}
	one, _ = x2.open(t.Context())
	a, err := ReceiveFrom(t.Context(), one, Receiving{Dir: dst, Open: x2.open, streamed: func(name string) (int64, bool) {
		asked[name] = true
		return had, name == staged
	}})
	x2.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("the second receive: %+v, %v", a, err)
	}
	if !asked[staged] {
		t.Fatalf("the Streamer was asked of %v, not of %s", asked, staged)
	}
	if got := x2.total(); got >= n-had+maxData {
		t.Fatalf("%d bytes sent again; the %d handed on must not be", got, had)
	}
	got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(big)))
	must(t, err)
	want, err := os.ReadFile(filepath.Join(filepath.Dir(src), filepath.FromSlash(big)))
	must(t, err)
	if !bytes.Equal(got[:had], junk) || !bytes.Equal(got[had:], want[had:]) {
		t.Fatal("the bytes handed on were read or written again, or the rest differs from the source")
	}
}
