// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The sender of these tests is hostile: its manifest says what it likes.

// renamedTo is an offer of one small file, its name in the manifest n.
func renamedTo(t *testing.T, n string) *Source {
	t.Helper()
	s, _ := filesOf(t, 100, 1, "a")
	s.Manifest.Entries[0].Path = n
	return s
}

// refusedNames: a receive of s into a new directory is refused before a
// byte is asked for, both ends told of name, and leaves nothing.
func refusedNames(t *testing.T, s *Source, name string) {
	t.Helper()
	dst := t.TempDir()
	sr, rr := session(t, s, dst, 0)
	if !errors.Is(rr.err, ErrRefused) || sr.sent != 0 {
		t.Fatalf("%q: receiver %+v, sender %+v; want it refused before a byte", name, rr, sr)
	}
	said := hexless(name)
	if !strings.Contains(rr.err.Error(), said) || !strings.Contains(sr.a.Message, said) {
		t.Errorf("%q: the receiver says %v, the sender %q; want both with the name", name, rr.err, sr.a.Message)
	}
	if got := names(t, dst); len(got) != 0 {
		t.Errorf("%q: left there: %q", name, got)
	}
}

// hexless is the part of name every way of quoting it keeps.
func hexless(name string) string {
	if i := strings.IndexFunc(name, func(r rune) bool { return r > '~' || r < ' ' }); i >= 0 {
		name = name[:i]
	}
	return name[:min(len(name), 40)]
}

var oursSpelled = []string{".n\ufb02tr-send-intent", ".n\ufb02tr-send-lock", ".n\ufb02tr-\u017fend-tree-0", ".n\ufb02tr-send-0123456789abcdef/x"}

// A sent name that the disk takes for one of the stage's own files, or for a
// stage, is refused, whatever its spelling.
func TestNamesTheDiskTakesForOursAreRefused(t *testing.T) {
	t.Parallel()
	if !diskTakes(t, "fl", "\ufb02") {
		t.Skip("this disk keeps such names apart; the test with a disk that does not is beside")
	}
	for _, n := range oursSpelled {
		refusedNames(t, renamedTo(t, n), n)
	}
}

// The same on a disk that keeps the names apart, answered as by one that folds them.
func TestNamesADiskWouldTakeForOurs(t *testing.T) {
	//serial: sets a package-level test hook (probed)
	was := probed
	probed = func(n string) string { return strings.ReplaceAll(strings.ToLower(n), "\ufb02", "fl") }
	defer func() { probed = was }()
	for _, n := range oursSpelled[:2] {
		refusedNames(t, renamedTo(t, n), n)
	}
	s, content := filesOf(t, 100, 1, ".n\ufb02ow", ".n\u00e9", "a\ufb02")
	dst := t.TempDir()
	if _, rr := session(t, s, dst, 0); rr.err != nil {
		t.Fatalf("names that are not ours: %v", rr.err)
	}
	holds(t, dst, content, nil)
}

// A stage made by a sender, inside a folder it sends, is refused: received,
// the next receive into that folder would finish it, and put files there that
// nobody was asked about.
func TestSentStageIsNeverFinished(t *testing.T) {
	t.Parallel()
	evil, _ := filesOf(t, 100, 1, "unasked")
	offer, err := json.Marshal(evil.Manifest)
	must(t, err)
	d := sha256.Sum256(offer)
	sum := hex.EncodeToString(d[:])
	rec, err := json.Marshal(intent{Manifest: sum, Offer: offer})
	must(t, err)
	body := []byte(strings.Repeat("000000:", 15))[:100]
	s, err := NewSourceFiles([]Item{
		{Path: "docs/a", Mode: 0o644, File: &memFile{id: "i", b: rec, mtime: 1}},
		{Path: "docs/b", Mode: 0o644, File: &memFile{id: "u", b: body, mtime: 1}}}, "")
	must(t, err)
	stage := "docs/" + StagePrefix + sum[:16] + "/"
	s.Manifest.Entries[0].Path, s.Manifest.Entries[1].Path = stage+intentName, stage+"unasked"
	dst := t.TempDir()
	_, rr := session(t, s, dst, 0)
	if _, err := Left(filepath.Join(dst, "docs"), ""); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "docs", "unasked")); err == nil {
		t.Error("a stage the sender made was finished: a file nobody was asked about is there")
	}
	if !errors.Is(rr.err, ErrRefused) {
		t.Errorf("the receive: %+v; want it refused", rr)
	}
}

// A name the disk cannot hold is refused before a byte, by name, at the
// first try.
func TestNamesTheDiskCannotHoldAreRefused(t *testing.T) {
	t.Parallel()
	n := strings.Repeat("n", 300)
	refusedNames(t, renamedTo(t, n), n)
	refusedNames(t, renamedTo(t, "d/"+n+"/a"), "d/"+n)
}

// Windows' own rules, on any system: what it cannot hold, or holds under
// another name.
func TestWindowsNames(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"a.", "a ", "a. .", "...", "what?", "a:b", "a|b", "a<b", `a"b`, "a*", "a\x01", "con", "NUL.txt", "aux .c", "com1", "LPT\u00b9.x", "CONIN$",
		strings.Repeat("\u00e9", 256), strings.Repeat("\U0001F600", 128), "NFLTR-~1", "nflt~12.txt", "NF1A2B~1"} {
		if err := nameOn("windows", n); !errors.As(err, new(*NameError)) {
			t.Errorf("%q: %v; want it refused", n, err)
		}
		if err := nameOn("linux", n); err != nil {
			t.Errorf("%q on Linux: %v", n, err)
		}
	}
	for _, n := range []string{"a", ".a", "a.b", " a", "console", "com", "com10", "nullable.txt", "caf\u00e9", strings.Repeat("\u00e9", 255), "a~1", "NFLTR~x", "nf-notes~1.txt", "~$doc.docx"} {
		if err := nameOn("windows", n); err != nil {
			t.Errorf("%q: %v; want it taken", n, err)
		}
	}
	err := namesHere("windows", []Entry{{Path: "d/ok"}, {Path: "d/x./b"}})
	if no, ok := errors.AsType[*NameError](err); !ok || no.Name != "d/x." {
		t.Errorf("%v; want it to name d/x.", err)
	}
}

// A sender's own folder with what a cut transfer left in it is refused before
// a file of it is read, with what to do.
func TestALeftStageIsNotSent(t *testing.T) {
	t.Parallel()
	d := filepath.Join(t.TempDir(), "docs")
	must(t, os.MkdirAll(filepath.Join(d, StagePrefix+"0123456789abcdef"), 0o700))
	if _, err := NewSource([]string{d}); err == nil || !strings.Contains(err.Error(), "or delete it, then send again") {
		t.Errorf("%v; want it refused, with what to do", err)
	}
}
