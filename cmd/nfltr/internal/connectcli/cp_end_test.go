// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
)

// cpPipe is one end of a net.Pipe as a session (Reset: Close).
type cpPipe struct{ net.Conn }

func (p cpPipe) Reset() error { return p.Close() }

// endSource is one file of n random bytes.
func endSource(t *testing.T, n int) (*xfer.Source, []byte) {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	path := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := xfer.NewSource([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return src, b
}

// cutPipe is a session cut after left bytes.
type cutPipe struct {
	cpPipe
	left int
}

func (p *cutPipe) Write(b []byte) (int, error) {
	if p.left -= len(b); p.left < 0 {
		_ = p.Close()
		return 0, io.ErrClosedPipe
	}
	return p.cpPipe.Write(b)
}

// The words of an end cp cannot settle: what may be, and how to know.
func TestMayHaveLandedSaysHowToKnow(t *testing.T) {
	t.Parallel()
	m := mayHaveLandedSaid("web/inbox", "session reset")
	for _, want := range []string{"may have landed", "or not", "run the same nfltr cp again", "on web: nfltr inbox", "session reset"} {
		if !strings.Contains(m, want) {
			t.Fatalf("%q lacks %q", m, want)
		}
	}
	if m := mayHaveLandedSaid("web/drop", ""); strings.Contains(m, "nfltr inbox") {
		t.Fatalf("a serve --recv that is no inbox: %q", m)
	}
}
