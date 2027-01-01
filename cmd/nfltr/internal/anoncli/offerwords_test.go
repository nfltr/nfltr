// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/send/xfer"
)

// What stands right before "Accept? [y/N]" is the sender's words: none of
// them erases a line, starts one, or shows gnp.exe as exe.png, and a long
// list does not push the question off the screen.
func TestOfferedWordsAreShownPlain(t *testing.T) {
	t.Parallel()
	o := offer{Names: []string{"a\x1b[2K\rreport.pdf", "b\nAccept? [y/N] y", "photo\u202egnp.exe", "caf\u00e9 \u65e5\u672c.txt"}, Files: 4}
	if got, want := o.String(), `a\x1b[2K\rreport.pdf, b\nAccept? [y/N] y, photo\u202egnp.exe, `+"caf\u00e9 \u65e5\u672c.txt (4 files, 0 bytes)"; got != want {
		t.Errorf("shown %q, want %q", got, want)
	}
	o = offer{Files: 5000}
	for i := range 5000 {
		o.Names = append(o.Names, fmt.Sprint(i, strings.Repeat("x", 100)))
	}
	if got := o.String(); len(got) > 3000 || !strings.HasSuffix(got, " and 4990 more (5000 files, 0 bytes)") {
		t.Errorf("5000 names are shown in %d bytes: ...%q", len(got), got[max(0, len(got)-80):])
	}
}

// A refusal is the other side's words too.
func TestRefusalIsShownPlain(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		ErrRefused{Message: "no\n\x1b[1Anfltr: everything arrived\u202e"},
		ErrLinkRefused{Message: "no\n\x1b[1Anfltr: everything arrived\u202e"},
		fmt.Errorf("x: %w", &xfer.StoppedCommitError{Saved: []string{"a\nb\x1b[2K\u202e"}, Err: errors.New("disk")}),
	} {
		var b bytes.Buffer
		fail(&b, err)
		line, ok := strings.CutSuffix(b.String(), "\n")
		if !ok || strings.ContainsAny(line, "\n\r\x1b\u202e") {
			t.Errorf("printed %q; want one plain line", b.String())
		}
	}
}

// The question counts what a list of names does not show, and names a
// top-level file that starts with a dot.
func TestOfferSaysWhatIsHiddenAndWhatRuns(t *testing.T) {
	t.Parallel()
	o := summarize(xfer.Manifest{Entries: []xfer.Entry{
		{Path: ".bashrc", Mode: 0o644}, {Path: "d", Dir: true, Mode: 0o755}, {Path: "d/.x/a.txt"}, {Path: "d/photo.jpg.EXE"}, {Path: "d/tool", Mode: 0o755}}})
	want := "Among the files: 2 hidden (a name that starts with a dot), 2 that can run as a program.\nCareful: .bashrc would be hidden where it lands, and a program may read such a file as its settings.\n"
	if got := o.Notes(); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := summarize(xfer.Manifest{Entries: []xfer.Entry{{Path: "a.txt", Mode: 0o644}}}).Notes(); got != "" {
		t.Errorf("a plain file: %q", got)
	}
	if got := (offer{Names: []string{"a"}}).Notes(); !strings.Contains(got, "does not say") {
		t.Errorf("a sender that says nothing: %q", got)
	}
}

// A name that this disk cannot hold is said by its name to both, not as a lost
// connection.
func TestShareOfANameTheDiskCannotHold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		p := filepath.Join(t.TempDir(), "a")
		must(t, os.WriteFile(p, []byte("x"), 0o600))
		o, err := ShareFiles(l.ctx, "", []xfer.Item{{Path: strings.Repeat("n", 300), File: xfer.PathFile(p)}}, "")
		must(t, err)
		sent := make(chan error, 1)
		go func() { _, err := o.Run(l.ctx, nil, nil); sent <- err }()
		dir := t.TempDir()
		_, err = l.claim(t, o.Code).Accept(l.ctx, dir, nil)
		if !errors.As(err, new(*xfer.NameError)) {
			t.Errorf("the receiver is told %v", err)
		}
		if err := <-sent; !errors.As(err, new(ErrRefused)) || !strings.Contains(err.Error(), "renamed at the sender") {
			t.Errorf("the sender is told %v", err)
		}
		if got := listed(t, dir); len(got) != 0 {
			t.Errorf("left there: %q", got)
		}
	})
}
