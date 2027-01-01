// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/send/xfer"
)

// brought is one transfer of files (name: content) that landed in the inbox
// at path, by the inbox's own receive.
func brought(t *testing.T, path string, files map[string]string) (dir string, id int) {
	t.Helper()
	src, tops := t.TempDir(), []string{}
	for _, n := range slices.Sorted(maps.Keys(files)) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, n)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, n), []byte(files[n]), 0o600); err != nil {
			t.Fatal(err)
		}
		top, _, _ := strings.Cut(n, "/")
		if p := filepath.Join(src, top); !slices.Contains(tops, p) {
			tops = append(tops, p)
		}
	}
	s, err := xfer.NewSource(tops)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if r := serveAll(s, recvOver(t, recvSession(dir, nil, nil, &inboxLog{path: path}), transferOf(t, s, 1)))[0]; !r.a.OK {
		t.Fatalf("receive: %+v", r)
	}
	es, err := readInboxLog(path)
	if err != nil || len(es) == 0 {
		t.Fatalf("log %+v %v", es, err)
	}
	return dir, es[len(es)-1].ID
}

// filesIn are dir's files, name: content.
func filesIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wantFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	if got := filesIn(t, dir); !maps.Equal(got, want) {
		t.Fatalf("got %q, want %q", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
}

// chosenLab is three items and a link to what was chosen from them.
type chosenLab struct {
	*linkLab
	dirs [4]string // by item
}

func newChosenLab(t *testing.T, once bool, words ...string) *chosenLab {
	t.Helper()
	b := &chosenLab{linkLab: &linkLab{r: newRelayOfLinks(), path: filepath.Join(t.TempDir(), "inbox.log")}}
	b.s = itemsBeside(b.path)
	for i, files := range []map[string]string{
		{"report.pdf": "the report", "photos/one.jpg": "one", "photos/two.jpg": "two", "secret.txt": "not chosen"},
		{"photo.jpg": "of item 2"},
		{"photo.jpg": "of item 3", "trip/day/beach.jpg": "beach", "trip/plan.txt": "not chosen"},
	} {
		b.dirs[i+1], _ = brought(t, b.path, files)
	}
	b.id = b.choose(t, words...)
	b.stop = b.r.serving(b.s)
	x := b.s.give(b.id, hereRelay, once)
	if x.Error != "" || x.Item != b.id || x.Once != once {
		b.stop()
		t.Fatalf("link %+v", x)
	}
	b.link, _, _ = b.s.link(b.id, time.Now())
	return b
}

func (b *chosenLab) choose(t *testing.T, words ...string) int {
	t.Helper()
	o, err := readSending(words)
	if err != nil {
		t.Fatal(err)
	}
	c, err := b.s.choose(o.picks, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := (&inboxLog{path: b.path}).keepChoice(c)
	if err != nil || id == 0 {
		t.Fatalf("item %d, %v", id, err)
	}
	return id
}

// One link gives what was chosen from several items, and not the rest of
// them, nor what lies beside it: also after a restart of nfltr up. It is one
// download of one offer, the one nfltr send makes of the same files.
func TestChosenLinkGivesOnlyThat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newChosenLab(t, false, "1/photos", "2", "3/trip/day/beach.jpg", "1/report.pdf")
		defer func() { b.stop() }()
		if err := os.WriteFile(filepath.Join(b.dirs[1], "photos", "later.jpg"), []byte("put there later"), 0o600); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"photos/one.jpg": "one", "photos/two.jpg": "two", "report.pdf": "the report", "photo.jpg": "of item 2", "beach.jpg": "beach"}
		for i, claim := range []string{"", "another"} {
			got := t.TempDir()
			if a, err := b.r.downloadAs(t, b.link.Address, got, claim); err != nil || !a.OK || a.Files != len(want) {
				t.Fatalf("%+v %v", a, err)
			}
			wantFiles(t, got, want)
			synctest.Wait()
			if s, had := b.state(t); s != linkLive || had != i+1 {
				t.Fatalf("the link is %s with %d downloads, want live with %d", s, had, i+1)
			}
			b.again()
		}
		c, err := b.r.dial(b.link.Address)
		if err != nil {
			t.Fatal(err)
		}
		m, _, err := xfer.Look(c)
		_ = c.Close()
		if err != nil {
			t.Fatal(err)
		}
		plain, err := xfer.NewSource([]string{filepath.Join(b.dirs[1], "report.pdf"), filepath.Join(b.dirs[2], "photo.jpg"), filepath.Join(b.dirs[3], "trip/day/beach.jpg")})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range plain.Manifest.Entries {
			if !slices.Contains(m.Entries, e) {
				t.Errorf("nfltr send offers %+v, the link does not: %+v", e, m.Entries)
			}
		}
		if len(m.Entries) != 6 || m.Version != plain.Manifest.Version { // and photos with its two
			t.Fatalf("the offer: %+v", m)
		}
	})
}

// Files of one name: each of them lands in a folder of its item under its
// whole name there, none is dropped, and the others keep theirs. So does what
// a Mac or Windows would take for one name, and an item's own item-2.
func TestChosenFilesOfOneName(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "inbox.log")
	_, _ = brought(t, path, map[string]string{"photo.jpg": "1", "a/note.txt": "1a", "b/note.txt": "1b", "only.txt": "o"})
	_, _ = brought(t, path, map[string]string{"photo.jpg": "2"})
	_, _ = brought(t, path, map[string]string{"Photo.JPG": "3", "item-2/x": "x"})
	_, _ = brought(t, path, map[string]string{"caf\u00e9.txt": "4"})
	_, _ = brought(t, path, map[string]string{"cafe\u0301.txt": "5"})
	s := itemsBeside(path)
	for _, c := range []struct {
		picks []pick
		want  map[string]string
		moved int
	}{
		{[]pick{{1, "photo.jpg"}, {1, "only.txt"}, {2, ""}}, map[string]string{"item-1/photo.jpg": "1", "item-2/photo.jpg": "2", "only.txt": "o"}, 2},
		{[]pick{{2, ""}, {1, "only.txt"}, {1, "photo.jpg"}}, map[string]string{"item-1/photo.jpg": "1", "item-2/photo.jpg": "2", "only.txt": "o"}, 2},
		{[]pick{{1, "a/note.txt"}, {1, "b/note.txt"}}, map[string]string{"item-1/a/note.txt": "1a", "item-1/b/note.txt": "1b"}, 2},
		{[]pick{{2, ""}, {3, "Photo.JPG"}}, map[string]string{"item-2/photo.jpg": "2", "item-3/Photo.JPG": "3"}, 2},
		{[]pick{{2, ""}, {3, ""}}, map[string]string{"item-2/photo.jpg": "2", "item-3/Photo.JPG": "3", "item-3/item-2/x": "x"}, 3},
		{[]pick{{4, ""}, {5, ""}}, map[string]string{"item-4/caf\u00e9.txt": "4", "item-5/cafe\u0301.txt": "5"}, 2},
		{[]pick{{2, ""}, {3, "item-2"}}, map[string]string{"photo.jpg": "2", "item-2/x": "x"}, 0},
	} {
		ch, err := s.choose(c.picks, "")
		if err != nil {
			t.Fatalf("%v: %v", c.picks, err)
		}
		src, err := ch.source(s.dir)
		if err != nil {
			t.Fatalf("%v: %v", c.picks, err)
		}
		if len(ch.moved) != c.moved {
			t.Errorf("%v: said to be in folders: %q, want %d", c.picks, ch.moved, c.moved)
		}
		got := map[string]string{}
		for i, f := range ch.files("") {
			if f.File == nil {
				continue
			}
			b, err := os.ReadFile(f.File.ID())
			if err != nil {
				t.Fatal(err)
			}
			got[src.Manifest.Entries[i].Path] = string(b)
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("%v: %q, want %q", c.picks, got, c.want)
		}
		for name := range c.want { // a receiver shows the entries at the top alone
			if top, _, _ := strings.Cut(name, "/"); !slices.ContainsFunc(src.Manifest.Entries, func(e xfer.Entry) bool { return e.Path == top }) {
				t.Errorf("%v: %s is offered, and its folder %s is not", c.picks, name, top)
			}
		}
	}
}

// The limits are the link's, not each item's: 20 downloads of all the files
// together, one device with --once, and one end.
func TestChosenLinkEndsForAllOfIt(t *testing.T) {
	t.Parallel()
	refused := func(t *testing.T, b *chosenLab, claim, word string) {
		t.Helper()
		got := t.TempDir()
		if a, err := b.r.downloadAs(t, b.link.Address, got, claim); a.OK || xfer.RefusedWord(err) != word {
			t.Fatalf("%+v %v, want %q", a, err, word)
		}
		wantFiles(t, got, map[string]string{})
	}
	t.Run("downloads", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newChosenLab(t, false, "1/report.pdf", "2", "3/photo.jpg")
			defer func() { b.stop() }()
			for i := range linkDownloads {
				if a, err := b.r.download(t, b.link.Address, t.TempDir()); err != nil || !a.OK || a.Files != 3 {
					t.Fatalf("download %d: %+v %v", i+1, a, err)
				}
				synctest.Wait()
			}
			refused(t, b, "", "used_up")
		})
	})
	t.Run("one device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newChosenLab(t, true, "1/report.pdf", "2")
			defer func() { b.stop() }()
			if a, err := b.r.downloadAs(t, b.link.Address, t.TempDir(), "first"); err != nil || !a.OK || a.Files != 2 {
				t.Fatalf("%+v %v", a, err)
			}
			synctest.Wait()
			b.again()
			refused(t, b, "second", "claimed")
		})
	})
	t.Run("ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newChosenLab(t, false, "1/report.pdf", "2")
			defer func() { b.stop() }()
			c, err := b.r.dial(b.link.Address)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if err := b.s.end(b.id); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * linksPoll)
			if a, err := xfer.ReceiveFrom(t.Context(), memSession{c}, xfer.Receiving{Dir: t.TempDir(), K: 1}); a.OK {
				t.Fatalf("a download under way went on: %+v %v", a, err)
			}
			refused(t, b, "", "revoked")
		})
	})
}

// 5 GB are for all of it, not for each item.
func TestChosenLinkGivesAtMostItsLimit(t *testing.T) {
	//serial: linkBytes
	old := inboxd.LinkBytes
	inboxd.LinkBytes = 12 // each item alone is below it
	defer func() { inboxd.LinkBytes = old }()
	b := newChosenLabUnserved(t)
	id := b.choose(t, "1/report.pdf", "2")
	if x := b.s.give(id, hereRelay, false); x.Address != "" || !strings.Contains(x.Error, "a link serves at most 12 bytes, and this is 19 bytes") {
		t.Fatalf("%+v", x)
	}
}

func newChosenLabUnserved(t *testing.T) *chosenLab {
	t.Helper()
	b := &chosenLab{linkLab: &linkLab{path: filepath.Join(t.TempDir(), "inbox.log")}}
	b.s = itemsBeside(b.path)
	b.dirs[1], _ = brought(t, b.path, map[string]string{"report.pdf": "the report"})
	b.dirs[2], _ = brought(t, b.path, map[string]string{"photo.jpg": "of item 2"})
	return b
}

// A download that is cut in the second item's file goes on from there: what
// the receiver holds is not sent again.
func TestChosenDownloadGoesOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newChosenLabUnserved(t)
		const mb = 1 << 20
		one, two := strings.Repeat("a", 3*mb), strings.Repeat("b", 9*mb)
		_, _ = brought(t, b.path, map[string]string{"one.bin": one, "not-chosen.bin": "x"})
		_, _ = brought(t, b.path, map[string]string{"two.bin": two})
		b.r = newRelayOfLinks()
		b.id = b.choose(t, "3/one.bin", "4")
		b.stop = b.r.serving(b.s)
		defer func() { b.stop() }()
		x := b.s.give(b.id, hereRelay, true)
		if x.Error != "" {
			t.Fatal(x.Error)
		}
		got := t.TempDir()
		try := func(n int) (a xfer.Answer, held int64, err error) {
			c, err := b.r.dial(x.Address)
			if err != nil {
				t.Fatal(err)
			}
			a, err = xfer.ReceiveFrom(t.Context(), &lostSession{Conn: c, n: n}, xfer.Receiving{Dir: got, K: 1, Claim: claimOf("mine"), Start: func(_, h int64) { held = h }})
			return a, held, err
		}
		if a, held, err := try(8 * mb); a.OK || err == nil || held != 0 {
			t.Fatalf("the cut one: %+v %v, held %d", a, err, held)
		}
		b.again()
		a, held, err := try(1 << 30)
		if err != nil || !a.OK || held <= 3*mb || held >= 12*mb {
			t.Fatalf("the next: %+v %v; it held %d bytes, want more than the first file's and not all", a, err, held)
		}
		wantFiles(t, got, map[string]string{"one.bin": one, "two.bin": two})
	})
}

// One file that is not what arrived any more ends the whole link: its
// receiver gets nothing, and the owner reads which file of which item it is.
// A link that was put in a folder's place is not followed out of the item.
func TestChosenFileThatChanged(t *testing.T) {
	//serial: sets NFLTR_CONFIG for the process
	for name, c := range map[string]struct {
		do   func(b *chosenLab) error
		says string
	}{
		"changed": {func(b *chosenLab) error {
			return os.WriteFile(filepath.Join(b.dirs[3], "photo.jpg"), []byte("another photo"), 0o600)
		}, "item 3: photo.jpg was changed since it arrived"},
		"deleted":                   {func(b *chosenLab) error { return os.Remove(filepath.Join(b.dirs[3], "photo.jpg")) }, "item 3: photo.jpg was moved or deleted since it arrived"},
		"its item's folder is gone": {func(b *chosenLab) error { return os.RemoveAll(b.dirs[3]) }, "item 3: photo.jpg was moved or deleted since it arrived"},
		"a link out of the item": {func(b *chosenLab) error {
			in, out := filepath.Join(b.dirs[1], "photos"), filepath.Join(b.dirs[2], "elsewhere")
			return errors.Join(os.Rename(in, out), os.Symlink(out, in)) // the same files, by the same times
		}, "item 1: photos/one.jpg cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newChosenLab(t, false, "1/photos/one.jpg", "2", "3/photo.jpg")
				t.Setenv("NFLTR_CONFIG", filepath.Join(filepath.Dir(b.path), "nfltr.json")) // the commands' list is this one
				defer func() { b.stop() }()
				if err := c.do(b); err != nil {
					t.Fatal(err)
				}
				b.again()
				got := t.TempDir()
				if _, err := b.r.download(t, b.link.Address, got); xfer.RefusedWord(err) != "changed" {
					t.Fatalf("%v, want changed", err)
				}
				wantFiles(t, got, map[string]string{})
				for _, args := range [][]string{{"send", strconv.Itoa(b.id)}, {"send", "1/photos/one.jpg", "2", "3/photo.jpg"}, {"send", "1/photos/one.jpg", "2", "3/photo.jpg", "nas"}} {
					if code, out, errb := inboxRun(args...); code != 1 || out != "" || !strings.Contains(errb, c.says) {
						t.Errorf("%v: exit %d %q, want %q", args, code, errb, c.says)
					}
				}
			})
		})
	}
	// Only what was chosen counts: the rest of an item may be gone.
	b := newChosenLabUnserved(t)
	dir, id := brought(t, b.path, map[string]string{"keep.txt": "k", "gone.txt": "g"})
	if err := os.Remove(filepath.Join(dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	c, err := b.s.choose([]pick{{id, "keep.txt"}, {1, ""}}, "")
	if err == nil {
		err = c.check()
	}
	if err != nil {
		t.Fatalf("keep.txt of an item whose gone.txt is gone: %v", err)
	}
}

// Which word is an item, a file in it, or the machine; and what is refused,
// before anything is sent, with what to type.
func TestInboxSendWords(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	path := inboxLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	brought(t, path, map[string]string{"a.txt": "a", "sub/b.txt": "b"})
	brought(t, path, map[string]string{"c.txt": "c"})
	brought(t, path, map[string]string{"inbox": "a file of that name"})
	brought(t, path, map[string]string{"\x1b[2Jevil": "e"})
	var got []string
	old := cpSource
	t.Cleanup(func() { cpSource = old })
	cpSource = func(s *xfer.Source, args []string) int {
		var files []string
		for _, e := range s.Manifest.Entries {
			if !e.Dir {
				files = append(files, e.Path)
			}
		}
		got = append([]string{strings.Join(files, " ")}, args...)
		return 0
	}
	for _, c := range []struct {
		args string
		want []string // the files, then nfltr cp's arguments
	}{
		{"1 laptop", []string{"a.txt sub/b.txt", "laptop/inbox"}},
		{"1 2 laptop", []string{"a.txt sub/b.txt c.txt", "laptop/inbox"}},
		{"2 1/sub/b.txt laptop/in --direct=off", []string{"b.txt c.txt", "laptop/in", "--direct=off"}},
		{"1/sub laptop --code", []string{"sub/b.txt", "laptop/inbox", "--code"}},
		{"#1 #2/c.txt 3d", []string{"a.txt sub/b.txt c.txt", "3d/inbox"}},
		{"1 2/inbox", []string{"a.txt sub/b.txt", "2/inbox"}}, // the machine that is named 2
		{"1/ 7/inbox --k 4", []string{"a.txt sub/b.txt", "7/inbox", "--k", "4"}},
		{"1 #3/inbox laptop", []string{"a.txt sub/b.txt inbox", "laptop/inbox"}},
		{"3/inbox laptop", []string{"inbox", "laptop/inbox"}},
	} {
		got = nil
		if code, _, errb := inboxRun(append([]string{"send"}, strings.Fields(c.args)...)...); code != 0 || !slices.Equal(got, c.want) {
			t.Errorf("%s: exit %d, %q, want %q; %s", c.args, code, got, c.want, errb)
		}
	}
	got = nil
	for args, says := range map[string]string{
		"1 9":                  "there is no item 9: nfltr inbox lists them. A machine that is named 9 is written 9/inbox here",
		"1 9 laptop":           "there is no item 9",
		"1 2/docs":             `item 2 brought no "docs": it brought c.txt. For a service of a machine that is named 2: nfltr cp <file>... 2/docs`,
		"1 3/inbox":            "3/inbox may be a file of item 3 or the inbox of a machine named 3: for the file write #3/inbox; to send to that machine, use nfltr cp <file>... 3/inbox",
		"1 laptop 2":           "the machine comes last, after every item: nfltr inbox send 1 2 laptop",
		"laptop 1":             `"laptop" is no item`,
		"1/../2/c.txt":         "names nothing inside item 1",
		"1//etc/passwd laptop": "names nothing inside item 1",
		"1/.. laptop":          "names nothing inside item 1",
		"1/sub/c.txt laptop":   `item 1 brought no "sub/c.txt": it brought a.txt, sub`,
		"1/su laptop":          `item 1 brought no "su"`,
		"4/x":                  `it brought \x1b[2Jevil`,
		"1 1":                  "1 is named twice",
		"1 #1 laptop":          "1 is named twice",
		"1/a.txt 1":            "1/a.txt is in 1 already",
		"1/sub/b.txt 1/sub":    "1/sub/b.txt is in 1/sub already",
		"0 1":                  `"0" is no item`,
		"1 2 --once laptop":    "--once is for a link, with no machine: nfltr inbox send 1 2 --once",
		"1 2 --code laptop":    "the machine comes before --code: nfltr inbox send 1 2 laptop --code",
		"1 2 --relay laptop":   "the machine comes before --relay: nfltr inbox send 1 2 <machine> --relay",
		"1 2 --once --code":    "give --code alone",
		"1 2":                  "nothing on this machine would serve the link",
	} {
		code, out, errb := inboxRun(append([]string{"send"}, strings.Fields(args)...)...)
		if code != 1 || out != "" || got != nil || !strings.Contains(errb, says) || strings.Contains(errb, "\x1b") {
			t.Errorf("%s: exit %d, stdout %q, sent %q; %q lacks %q", args, code, out, got, errb, says)
		}
	}
	if es, _ := readInboxLog(path); len(es) != 4 {
		t.Fatalf("a refused send, or one to a machine, is listed: %+v", es)
	}
	// The list says which part of an item went where.
	brought(t, path, map[string]string{"x.txt": "x", "y.txt": "y"})
	if code, _, errb := inboxRun("send", "5/x.txt", "2", "tower"); code != 0 {
		t.Fatal(errb)
	}
	_, out, _ := inboxRun("--json")
	var es []inboxEntry
	if err := json.Unmarshal([]byte(out), &es); err != nil || len(es[0].Sent) != 1 || !slices.Equal(es[0].Sent[0].Files, []string{"x.txt"}) || es[0].Sent[0].To != "tower" {
		t.Fatalf("%v %s", err, out)
	}
	if last := es[3].Sent[len(es[3].Sent)-1]; last.To != "tower" || last.Files != nil {
		t.Fatalf("item 2 went whole: %+v", last)
	}
	if _, list, _ := inboxRun(); !strings.Contains(list, "x.txt to tower ") {
		t.Fatalf("the list:\n%s", list)
	}
}

// By hand: one link, one line of the list, one end. The same choice gives
// the same link again; ending an item's own link says that the choice still
// gives its file.
func TestInboxChosenByHand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	old := linkHost
	linkHost = hereRelay
	t.Cleanup(func() { linkHost = old })
	path := inboxLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	brought(t, path, map[string]string{"photo.jpg": "one", "other.txt": "not chosen"})
	brought(t, path, map[string]string{"photo.jpg": "two"})
	brought(t, path, map[string]string{"report.pdf": "three"})
	release, err := agenthold.Hold(inboxRelay(), linksHold, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	r := newRelayOfLinks()
	defer r.serving(itemsBeside(path))()
	code, link, errb := inboxRun("send", "1/photo.jpg", "2", "3", "--address")
	link = strings.TrimSuffix(link, "\n")
	if _, perr := capaddr.Parse(link); code != 0 || perr != nil || strings.Contains(link, "\n") {
		t.Fatalf("exit %d, %v, %s", code, perr, errb)
	}
	for _, says := range []string{
		"the same name", "item-1/photo.jpg, item-2/photo.jpg", "End it with: nfltr inbox revoke 4",
		"It gives 3 files, 11 B, and nothing else of these items: item-1, item-2, report.pdf. nfltr inbox lists it as item 4",
	} {
		if !strings.Contains(errb, says) {
			t.Errorf("%q lacks %q", errb, says)
		}
	}
	got := t.TempDir()
	if a, err := r.download(t, link, got); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	wantFiles(t, got, map[string]string{"item-1/photo.jpg": "one", "item-2/photo.jpg": "two", "report.pdf": "three"})
	for _, again := range [][]string{{"3", "2", "1/photo.jpg"}, {"4"}} {
		if code, out, errb := inboxRun(append(append([]string{"send"}, again...), "--address")...); code != 0 || out != link+"\n" {
			t.Fatalf("%v: exit %d, another link: %v; %s", again, code, out != link+"\n", errb)
		}
	}
	if code, _, errb := inboxRun("send", "1/photo.jpg", "2", "3", "--once"); code != 1 || !strings.Contains(errb, "item 4 has a link already, for 20 downloads; end it first: nfltr inbox revoke 4") {
		t.Fatalf("--once beside it: exit %d, %s", code, errb)
	}
	if code, _, errb := inboxRun("send", "2"); code != 0 { // item 2's own
		t.Fatal(errb)
	}
	list := func() []inboxEntry {
		t.Helper()
		_, out, _ := inboxRun("--json")
		var es []inboxEntry
		if err := json.Unmarshal([]byte(out), &es); err != nil || strings.Contains(out, link[len(link)/2:]) {
			t.Fatalf("%v: %s", err, out)
		}
		return es
	}
	es := list()
	if len(es) != 4 || es[0].Status != "chosen" || es[0].Bytes != 11 || es[0].Link == nil || es[0].Link.State != linkLive || !slices.Equal(es[0].Chosen, []string{"1/photo.jpg", "2", "3"}) {
		t.Fatalf("the list: %+v", es)
	}
	_, text, _ := inboxRun()
	if line := strings.Split(text, "\n")[1]; !strings.HasPrefix(line, "4 ") || !strings.Contains(line, "item-1, item-2, report.pdf") || !strings.Contains(line, "chosen from 1, 2, 3") || !strings.Contains(line, "link live") {
		t.Fatalf("the list:\n%s", text)
	}
	const still = "Files of item %d were also chosen for another link or code, which still gives them. End that with: nfltr inbox revoke 4"
	if code, out, _ := inboxRun("revoke", "2"); code != 0 || !strings.Contains(out, "Ended: the link of item 2") || !strings.Contains(out, fmt.Sprintf(still, 2)) {
		t.Fatalf("revoke 2: exit %d %s", code, out)
	}
	if code, _, errb := inboxRun("revoke", "3"); code != 1 || !strings.Contains(errb, "item 3 has no link and no code of its own out. "+fmt.Sprintf(still, 3)) {
		t.Fatalf("revoke 3: exit %d %s", code, errb)
	}
	if code, out, _ := inboxRun("revoke", "4"); code != 0 || !strings.Contains(out, "Ended: the link of item 4") || strings.Contains(out, "still") {
		t.Fatalf("revoke 4: exit %d %s", code, out)
	}
	if a, err := r.download(t, link, t.TempDir()); a.OK || xfer.RefusedWord(err) != "revoked" {
		t.Fatalf("after the end: %+v %v", a, err)
	}
	if code, _, errb := inboxRun("revoke", "3"); code != 1 || strings.Contains(errb, "still") {
		t.Fatalf("revoke 3 after it: exit %d %s", code, errb)
	}
	if es := list(); len(es) != 4 || es[0].Link.State != linkEnded {
		t.Fatalf("the list: %+v", es)
	}
}

// A code gives the choice as a link does, under the same number.
func TestInboxChosenCodeByHand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	path := inboxLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	brought(t, path, map[string]string{"photo.jpg": "one", "other.txt": "not chosen"})
	brought(t, path, map[string]string{"report.pdf": "two"})
	l := &codeLab{f: newFakeShares(), s: itemsBeside(path), id: 3}
	var offered []string
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		codeServer{s: l.s, every: linksPoll, open: func(ctx context.Context, files []xfer.Item, cache string) (*codeShare, error) {
			for _, f := range files {
				offered = append(offered, f.Path)
			}
			return l.f.share(ctx, files, cache)
		}}.run(ctx)
	}()
	defer func() { cancel(); <-done }()
	code, out, errb := inboxRun("send", "1/photo.jpg", "2", "--code")
	if code != 0 || !strings.HasPrefix(out, "20103-memory-toast-beyond\n") || !strings.Contains(errb, "nfltr inbox revoke 3") || !strings.Contains(errb, "It gives 2 files") {
		t.Fatalf("exit %d, %q, %s", code, out, errb)
	}
	if !slices.Equal(offered, []string{"photo.jpg", "report.pdf"}) {
		t.Fatalf("the share is of %q", offered)
	}
	if code, out, _ := inboxRun("revoke", "3"); code != 0 || !strings.Contains(out, "Ended: the code of item 3") {
		t.Fatalf("revoke: exit %d %s", code, out)
	}
}
