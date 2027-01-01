// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// failRename makes the commit's rename of name fail with err for the test.
func failRename(t *testing.T, name string, err error) (undo func()) {
	rename = func(r *os.Root, old, new string) error {
		if new == name {
			return &os.LinkError{Op: "rename", Old: old, New: new, Err: err}
		}
		return renameNoReplace(r, old, new)
	}
	t.Cleanup(func() { rename = renameNoReplace })
	return func() { rename = renameNoReplace }
}

// finished: dst holds exactly the three names of threeTops, with their
// content.
func finished(t *testing.T, dst string) {
	t.Helper()
	if got := names(t, dst); !slices.Equal(got, []string{"a.txt", "b", "c.txt"}) {
		t.Fatalf("dst holds %q, want the three names and no stage", got)
	}
	for n, want := range map[string]string{"a.txt": "content of a", "b/in/f": "nested", "c.txt": "content of c"} {
		if b, err := os.ReadFile(filepath.Join(dst, n)); err != nil || string(b) != want {
			t.Fatalf("%s: %q, %v; want %q", n, b, err, want)
		}
	}
}

// stoppedWith: a says that the commit stopped with these names saved, left
// and gone, and its Message says so too.
func stoppedWith(t *testing.T, r result, saved, left, gone []string) *StoppedCommitError {
	t.Helper()
	s := r.a.Stopped
	if r.a.OK || s == nil {
		t.Fatalf("receiver %+v: want a stopped commit", r)
	}
	if !slices.Equal(s.Saved, saved) || !slices.Equal(s.Left, left) || !slices.Equal(s.Gone, gone) {
		t.Fatalf("saved %q, left %q, gone %q; want %q, %q, %q", s.Saved, s.Left, s.Gone, saved, left, gone)
	}
	if r.a.Message != s.Error() {
		t.Fatalf("the sender is told %q, the receiver %q", r.a.Message, s)
	}
	for _, n := range slices.Concat(saved, left, gone) {
		if !strings.Contains(r.a.Message, n) {
			t.Fatalf("%q does not name %s", r.a.Message, n)
		}
	}
	return s
}

// A commit that stops part way (the disk full, a file refused) says which
// names are saved and which are not, and the same offer received again
// finishes it with no byte sent and nothing saved written again (spec
// Commit.tla Say, Once).
func TestStoppedCommitSaysWhatIsSavedAndIsFinished(t *testing.T) {
	//serial: sets a package-level test hook (rename); parallel once it is per receive
	for _, c := range []struct {
		name, at    string
		err         error
		saved, left []string
	}{
		{"disk full at the first", "a.txt", syscall.ENOSPC, nil, []string{"a.txt", "b", "c.txt"}},
		{"disk full", "b", syscall.ENOSPC, []string{"a.txt"}, []string{"b", "c.txt"}},
		{"one refused", "c.txt", syscall.EACCES, []string{"a.txt", "b"}, []string{"c.txt"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dst, s := t.TempDir(), threeTops(t)
			undo := failRename(t, c.at, c.err)
			for range 2 { // the cause still there: the same again
				_, rr := session(t, s, dst, 0)
				if e := stoppedWith(t, rr, c.saved, c.left, nil); !errors.Is(e, c.err) {
					t.Fatalf("%v does not say %v", e, c.err)
				}
			}
			undo()
			old := time.Now().Add(-time.Hour)
			if len(c.saved) > 0 {
				must(t, os.Chtimes(filepath.Join(dst, "a.txt"), old, old))
			}
			sr, rr := session(t, s, dst, 0)
			if sr.err != nil || rr.err != nil || !rr.a.OK || sr.sent != 0 || rr.a.Files != 3 {
				t.Fatalf("received again: sender %+v, receiver %+v; want ok, nothing sent", sr, rr)
			}
			finished(t, dst)
			if fi, err := os.Stat(filepath.Join(dst, "a.txt")); len(c.saved) > 0 && (err != nil || !fi.ModTime().Equal(old)) {
				t.Fatalf("a.txt was written again: %v, %v", fi, err)
			}
		})
	}
}

// The same files with another time since are another offer; it finishes the
// stopped commit all the same, unless its content is another.
func TestStoppedCommitIsFinishedByTheSameFilesWithAnotherTime(t *testing.T) {
	//serial: sets a package-level test hook (rename); parallel once it is per receive
	for _, other := range []bool{false, true} {
		dst, paths := t.TempDir(), threePaths(t)
		s, err := NewSource(paths)
		must(t, err)
		crashAfter(t, s, dst, 1)
		src := paths[0]
		if other {
			must(t, os.WriteFile(src, []byte("CONTENT OF A"), 0o644))
		}
		later := time.Now().Add(time.Hour)
		must(t, os.Chtimes(src, later, later))
		s2, err := NewSource(paths)
		must(t, err)
		sr, rr := session(t, s2, dst, 0)
		if other {
			if rr.a.OK || !errors.Is(rr.err, ErrExists) || sr.sent != 0 {
				t.Fatalf("other files: sender %+v, receiver %+v; want refused, the name taken", sr, rr)
			}
			if b, err := os.ReadFile(filepath.Join(dst, "a.txt")); err != nil || string(b) != "content of a" {
				t.Fatalf("a.txt: %q, %v: replaced", b, err)
			}
			if got := StoppedCommits(dst); len(got) != 1 {
				t.Fatalf("stopped commits %v, want the first offer's kept", got)
			}
			continue
		}
		if sr.err != nil || rr.err != nil || !rr.a.OK || sr.sent != 0 {
			t.Fatalf("sender %+v, receiver %+v; want ok, nothing sent", sr, rr)
		}
		finished(t, dst)
	}
}

// A stopped commit another receive is finishing refuses the same files with
// another time, busy.
func TestStoppedCommitBeingFinishedIsBusy(t *testing.T) {
	//serial: sets a package-level test hook (rename); parallel once it is per receive
	dst, s := t.TempDir(), threeTops(t)
	crashAfter(t, s, dst, 1)
	at, resume := make(chan struct{}), make(chan struct{})
	rename = func(r *os.Root, old, new string) error {
		if new == "c.txt" {
			close(at)
			<-resume
		}
		return renameNoReplace(r, old, new)
	}
	defer func() { rename = renameNoReplace }()
	first := make(chan result, 1)
	go func() { _, rr := session(t, s, dst, 0); first <- rr }()
	<-at
	s2 := *s
	s2.Manifest.Entries = slices.Clone(s.Manifest.Entries)
	for i := range s2.Manifest.Entries {
		s2.Manifest.Entries[i].MTime++
	}
	_, rr := session(t, &s2, dst, 0)
	if busy := new(StageBusyError); !errors.As(rr.err, &busy) {
		t.Errorf("receiver %+v, want busy", rr)
	}
	close(resume)
	if rr := <-first; rr.err != nil || !rr.a.OK {
		t.Fatalf("the receive that finishes it: %+v", rr)
	}
	finished(t, dst)
}

// A file that someone moved away or changed after a stopped commit saved it
// does not keep the others from being saved, is not said to be saved, and is
// not received again unasked (spec Commit.tla Take, Settle; mutant
// refuse-gone).
func TestSavedFileMovedAwayDoesNotHoldTheOthers(t *testing.T) {
	//serial: sets a package-level test hook (rename); parallel once it is per receive
	dst, s := t.TempDir(), threeTops(t)
	crashAfter(t, s, dst, 2) // a.txt and b saved, c.txt staged
	must(t, os.WriteFile(filepath.Join(dst, "a.txt"), []byte("my own words"), 0o600))
	_, rr := session(t, s, dst, 0)
	if e := stoppedWith(t, rr, []string{"b"}, []string{"c.txt"}, []string{"a.txt"}); !errors.Is(e, ErrNotOurs) {
		t.Fatalf("%v: want it to say that a.txt is not the offer's", e)
	}
	must(t, os.Rename(filepath.Join(dst, "a.txt"), filepath.Join(t.TempDir(), "a.txt")))
	if traceOn {
		traceTake(dst, "a.txt")
	}
	must(t, os.Rename(filepath.Join(dst, "b"), filepath.Join(t.TempDir(), "b"))) // as the save left it
	sr, rr := session(t, s, dst, 0)
	stoppedWith(t, rr, []string{"c.txt"}, nil, []string{"a.txt", "b"})
	if got := names(t, dst); !slices.Equal(got, []string{"c.txt"}) || sr.sent != 0 {
		t.Fatalf("dst holds %q (%d bytes sent), want c.txt, no stage, nothing sent", got, sr.sent)
	}
	must(t, os.Remove(filepath.Join(dst, "c.txt")))
	if _, rr := session(t, s, dst, 0); rr.err != nil || !rr.a.OK { // nothing of it is left: received as new
		t.Fatalf("received as new: %+v", rr)
	}
	finished(t, dst)
}

// A sentence that names files names a few and counts the rest.
func TestNameListIsShort(t *testing.T) {
	t.Parallel()
	if got := NameList([]string{"a", "b"}); got != "a, b" {
		t.Errorf("two names: %q", got)
	}
	if got := NameList(strings.Split(strings.Repeat("n ", 11)+"n", " ")); !strings.HasSuffix(got, "n and 2 more") {
		t.Errorf("twelve names: %q", got)
	}
}

// killedIn names the directory TestReceiverKilledInItsCommit's own child
// process receives into.
const killedIn = "NFLTR_TEST_KILLED_IN"

// TestReceiverKilledInItsCommit: a receiver's process is killed, none of its
// code running after, as it moves the second of three names. The next
// receive finishes the commit with no byte sent.
func TestReceiverKilledInItsCommit(t *testing.T) {
	//serial: sets a package-level test hook (rename) in the process it starts; parallel once it is per receive
	if at := os.Getenv(killedIn); at != "" {
		src, dst, _ := strings.Cut(at, "|")
		rename = func(r *os.Root, old, new string) error {
			if new == "b" {
				p, _ := os.FindProcess(os.Getpid())
				_ = p.Kill()
				select {}
			}
			return renameNoReplace(r, old, new)
		}
		s, err := NewSource([]string{filepath.Join(src, "a.txt"), filepath.Join(src, "b"), filepath.Join(src, "c.txt")})
		must(t, err)
		_, _ = session(t, s, dst, 0)
		t.Fatal("not killed")
	}
	paths, dst := threePaths(t), t.TempDir()
	c := exec.Command(os.Args[0], "-test.run=^TestReceiverKilledInItsCommit$") // #nosec G204 G702 -- this test's own binary
	c.Env = append(os.Environ(), killedIn+"="+filepath.Dir(paths[0])+"|"+dst, "SENDTRACE=")
	if out, err := c.CombinedOutput(); err == nil || strings.Contains(string(out), "FAIL") {
		t.Fatalf("the child: %v, %s; want it killed", err, out)
	}
	if got := names(t, dst); len(got) != 2 || len(StoppedCommits(dst)) != 1 { // a.txt and the stage
		t.Fatalf("after the kill dst holds %q", got)
	}
	s, err := NewSource(paths)
	must(t, err)
	sr, rr := session(t, s, dst, 0)
	if sr.err != nil || rr.err != nil || !rr.a.OK || sr.sent != 0 {
		t.Fatalf("received again: sender %+v, receiver %+v; want ok, nothing sent", sr, rr)
	}
	finished(t, dst)
}
