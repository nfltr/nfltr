// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// receiveInto receives s into dst with o over pipes, and returns what the
// receiver answered and the answer its sender read last.
func receiveInto(t *testing.T, s *Source, dst string, o Receiving) (a, read Answer, err error) {
	t.Helper()
	x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter { return c }}
	x.ended = func(_ int, a Answer) { read = a }
	first, _ := x.open(t.Context())
	o.Dir, o.K = dst, 1
	a, err = ReceiveFrom(t.Context(), first, o)
	x.wg.Wait()
	return a, read, err
}

// Landing's refusal is told in a word, and nothing is put in place: neither by
// a commit nor by the end of one that stopped part way (spec InboxGrant.tla
// Land).
func TestLandingRefusesBeforeAFileIsInPlace(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 3*maxData)})
	must(t, err)
	dst := t.TempDir()
	no := &Refusal{Message: "the owner ended this", Word: "revoked"}
	a, read, _ := receiveInto(t, s, dst, Receiving{Landing: func() (func(), error) {
		if _, err := os.Stat(filepath.Join(dst, "data")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Landing ran after a file was in place: %v", err)
		}
		return nil, no
	}})
	if a.OK || a.Refused != "revoked" || read.Refused != "revoked" || read.Message != no.Message {
		t.Fatalf("answered %+v, the sender read %+v", a, read)
	}
	if _, err := os.Stat(filepath.Join(dst, "data")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was put in place: %v", err)
	}
	// The stage is whole: the same offer again lands with nothing sent.
	var ran []string
	note := func(s string) { ran = append(ran, s) }
	a, read, err = receiveInto(t, s, dst, Receiving{
		Landing:   func() (func(), error) { note("landing"); return func() { note("done") }, nil },
		Committed: func(*Answer, []string) { note("committed") },
		End:       func(Session) error { note("answered"); return nil }})
	if err != nil || !a.OK || !read.OK || !slices.Equal(ran, []string{"landing", "committed", "done", "answered"}) {
		t.Fatalf("the same offer again: %+v, %v, ran %q", a, err, ran)
	}
}

func TestLandingIsAskedWhenAStoppedCommitGoesOn(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 1000)})
	must(t, err)
	dst := t.TempDir()
	var st string
	done := 0
	a, _, _ := receiveInto(t, s, dst, Receiving{Landing: func() (func(), error) {
		es, _ := os.ReadDir(dst)
		st = es[0].Name()
		return func() { done++ }, os.WriteFile(filepath.Join(dst, "data"), nil, 0o600) // the name is taken under the commit
	}})
	if done != 1 {
		t.Fatalf("done ran %d times after a commit that failed", done)
	}
	if a.OK {
		t.Fatalf("%+v", a)
	}
	if _, err := os.Stat(filepath.Join(dst, st, intentName)); err != nil {
		t.Fatalf("no stopped commit to go on from: %v", err)
	}
	must(t, os.Remove(filepath.Join(dst, "data")))
	a, read, _ := receiveInto(t, s, dst, Receiving{Landing: func() (func(), error) { return nil, &Refusal{Message: "ended", Word: "revoked"} }})
	if a.OK || read.Refused != "revoked" {
		t.Fatalf("a stopped commit went on under an ended grant: %+v", a)
	}
	if _, err := os.Stat(filepath.Join(dst, "data")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file was put in place: %v", err)
	}
}

// Check's Refusal comes with its word, before a stage is made.
func TestCheckRefusesInAWord(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 1000)})
	must(t, err)
	dst := t.TempDir()
	a, read, err := receiveInto(t, s, dst, Receiving{Check: func(Manifest) error { return &Refusal{Message: "too much", Word: "too_big"} }})
	if a.OK || !errors.Is(err, ErrRefused) || read.Refused != "too_big" || read.Message != "too much" {
		t.Fatalf("%+v, %v; read %+v", a, err, read)
	}
	if es, _ := os.ReadDir(dst); len(es) != 0 {
		t.Errorf("a refused offer left %v", es)
	}
}

// RefuseWith's word reaches a sender that offers its files.
func TestRefuseWithAWord(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 1000)})
	must(t, err)
	a, b := net.Pipe()
	go func() {
		go io.Copy(io.Discard, b) //nolint:errcheck // ends with the pipe
		_ = RefuseWith(b, &Refusal{Message: "no", Word: "not_paired"})
	}()
	got, _, err := s.ServeWith(a, Serving{})
	_ = a.Close()
	if got.OK || got.Refused != "not_paired" || got.Message != "no" {
		t.Errorf("%+v, %v", got, err)
	}
}

// Private files are their owner's alone and are no programs.
func TestPrivateReceive(t *testing.T) {
	t.Parallel()
	d := tree(t, 3*maxData)
	must(t, os.Chmod(filepath.Join(d, "big.bin"), 0o755)) // #nosec G302 -- the test's program
	s, err := NewSource([]string{d})
	must(t, err)
	dst := t.TempDir()
	if a, _, err := receiveInto(t, s, dst, Receiving{Private: true}); err != nil || !a.OK {
		t.Fatalf("%+v, %v", a, err)
	}
	n := 0
	must(t, filepath.WalkDir(filepath.Join(dst, "data"), func(p string, e fs.DirEntry, err error) error {
		must(t, err)
		fi, err := e.Info()
		must(t, err)
		n++
		if fi.Mode().Perm()&0o077 != 0 || !e.IsDir() && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", p, fi.Mode())
		}
		return nil
	}))
	if n != 5 {
		t.Errorf("%d names landed, want 5", n)
	}
}

// A receipt set by Committed is what the sender reads.
func TestReceiptReachesTheSender(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 1000)})
	must(t, err)
	var offer Manifest
	a, read, err := receiveInto(t, s, t.TempDir(), Receiving{
		Check:     func(m Manifest) error { offer = m; return nil },
		Committed: func(a *Answer, _ []string) { a.Receipt = &Receipt{ID: "g2-1", Hash: offer.Hash()} }})
	if err != nil || !a.OK || read.Receipt == nil || *read.Receipt != (Receipt{"g2-1", s.Manifest.Hash()}) {
		t.Fatalf("%+v, %v; read %+v", a, err, read)
	}
}

// Manifest.Hash is what b3sum gives a person who checks it.
func TestManifestHash(t *testing.T) {
	t.Parallel()
	d := t.TempDir()
	one := filepath.Join(d, "one.txt")
	must(t, os.WriteFile(one, []byte("abc"), 0o600))
	s, err := NewSource([]string{one})
	must(t, err)
	// BLAKE3("abc"), the reference implementation's.
	if h := s.Manifest.Hash(); h != "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85" {
		t.Errorf("one file: %s", h)
	}
	h := strings.Repeat("a", 64)
	m := Manifest{Entries: []Entry{{Path: "b", BLAKE3: h}, {Path: "a", Dir: true}, {Path: "a/x\ny\\", BLAKE3: h}}}
	same := Manifest{Entries: []Entry{m.Entries[2], m.Entries[0]}}
	if m.Hash() != same.Hash() || m.Hash() == h {
		t.Error("the list's hash depends on the order of the entries or its directories")
	}
	if b3, err := exec.LookPath("b3sum"); err == nil {
		c := exec.Command(b3)
		c.Stdin = strings.NewReader("\\" + h + "  a/x\\ny\\\\\n" + h + "  b\n")
		if out, err := c.Output(); err != nil || !strings.HasPrefix(string(out), m.Hash()) {
			t.Errorf("b3sum: %s, %v; Hash %s", out, err, m.Hash())
		}
	}
}
