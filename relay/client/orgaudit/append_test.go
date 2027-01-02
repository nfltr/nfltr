// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

func holds(t *testing.T, x *crashfs.FS, path, want string) {
	t.Helper()
	b, err := x.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("%s holds %q (%v), want %q", path, b, err, want)
	}
}

// A last line a crash cut short is cut off before the append, and the
// append survives the next crash (mutant no-tail-repair).
func TestAppendLinesCutsATornLine(t *testing.T) {
	x := &crashfs.FS{}
	p := filepath.Join("d", "f.jsonl")
	x.WriteFile(p, []byte("a\n{\"partial"))
	if err := orgaudit.AppendLines(x, p, []byte("b\n")); err != nil {
		t.Fatal(err)
	}
	x.Crash()
	holds(t, x, p, "a\nb\n")
}

// A file the append made is still there after a crash: its directory was
// fsynced (mutant no-dir-sync-on-create).
func TestAppendLinesMadeFileSurvivesACrash(t *testing.T) {
	x := &crashfs.FS{}
	p := filepath.Join("d", "f.jsonl")
	if err := orgaudit.AppendLines(x, p, []byte("a\n")); err != nil {
		t.Fatal(err)
	}
	x.Crash()
	holds(t, x, p, "a\n")
}

// A write cut short or a failed sync is the caller's error and leaves
// the file as it was; the next append is whole after a crash (mutants
// write-error-ignored, no-truncate-back, no-file-sync).
func TestAppendLinesFailedWriteOrSync(t *testing.T) {
	failed := errors.New("no space left on device")
	for name, fail := range map[string]func(*crashfs.FS){
		"short write": func(x *crashfs.FS) { x.FailWrite(failed) },
		"sync":        func(x *crashfs.FS) { x.FailSync(failed) },
	} {
		t.Run(name, func(t *testing.T) {
			x := &crashfs.FS{}
			p := filepath.Join("d", "f.jsonl")
			x.WriteFile(p, []byte("a\n"))
			fail(x)
			if err := orgaudit.AppendLines(x, p, []byte("bbbbbbbb\n")); !errors.Is(err, failed) {
				t.Fatalf("the failed append: %v, want its error", err)
			}
			holds(t, x, p, "a\n")
			if err := orgaudit.AppendLines(x, p, []byte("c\n")); err != nil {
				t.Fatal(err)
			}
			x.Crash()
			holds(t, x, p, "a\nc\n")
		})
	}
}

// The same on the operating system's files.
func TestAppendLinesOS(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.jsonl")
	if err := os.WriteFile(p, []byte("a\n{\"partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := orgaudit.AppendLines(orgaudit.OS, p, []byte("b\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a\nb\n" {
		t.Fatalf("holds %q", b)
	}
}

// DropLines blanks the lines it is told, in place: every other line,
// and one appended after, is read as before.
func TestDropLinesKeepsTheRest(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "x.jsonl")
	drop := func(b []byte) bool { return string(b) == `{"a":2}` }
	if err := orgaudit.DropLines(path, drop); err != nil {
		t.Fatalf("no file: %v", err)
	}
	for _, l := range []string{`{"a":1}`, `{"a":2}`, `{"a":3}`} {
		if err := orgaudit.AppendLines(orgaudit.OS, path, []byte(l+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := orgaudit.DropLines(path, drop); err != nil {
		t.Fatal(err)
	}
	if err := orgaudit.AppendLines(orgaudit.OS, path, []byte("{\"a\":4}\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if got := strings.Fields(string(b)); err != nil || strings.Join(got, " ") != `{"a":1} {"a":3} {"a":4}` {
		t.Fatalf("the file holds %q (%v)", b, err)
	}
}

// A line that one process appends while another rewrites the file without its
// old lines stays: whoever held the file from before takes the new one.
func TestCompactLinesLosesNoAppendedLine(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "f")
	const n = 40
	stop := make(chan struct{})
	compacted := make(chan error, 1)
	go func() {
		var err error
		for err == nil {
			select {
			case <-stop:
				compacted <- nil
				return
			default:
				err = orgaudit.CompactLines(path, func(l []byte) bool { return bytes.HasPrefix(l, []byte("old")) })
			}
		}
		compacted <- err
	}()
	for i := range n {
		if err := orgaudit.AppendLines(orgaudit.OS, path, fmt.Appendf(nil, "old %d\nnew %d\n", i, i)); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	if err := <-compacted; err != nil {
		t.Fatal(err)
	}
	if err := orgaudit.AppendLines(orgaudit.OS, path, []byte("torn")); err != nil {
		t.Fatal(err)
	}
	if err := orgaudit.CompactLines(path, func(l []byte) bool { return bytes.HasPrefix(l, []byte("old")) }); err != nil {
		t.Fatal(err)
	}
	var want []byte
	for i := range n {
		want = fmt.Appendf(want, "new %d\n", i)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%d lines stay, want %d (%v)", bytes.Count(got, []byte("\n")), n, err)
	}
}
