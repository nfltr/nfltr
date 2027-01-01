// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These tests run on the disk of the temporary directory, whatever it takes
// for one name: TMPDIR on a case-keeping volume runs the other half.

// diskTakes is whether t's disk takes a for b, probed without the engine.
func diskTakes(t *testing.T, a, b string) bool {
	t.Helper()
	d := t.TempDir()
	must(t, os.WriteFile(filepath.Join(d, a), nil, 0o600))
	_, err := os.Lstat(filepath.Join(d, b))
	return err == nil
}

const nfc, nfd = "caf\u00e9.txt", "cafe\u0301.txt"

// filesOf is an offer of files at paths (one ending in "/": a directory),
// each with content of its own, size bytes and its index more.
func filesOf(t *testing.T, size int, mtime int64, paths ...string) (s *Source, content map[string][]byte) {
	t.Helper()
	content = map[string][]byte{}
	var items []Item
	for i, p := range paths {
		if d, ok := strings.CutSuffix(p, "/"); ok {
			items = append(items, Item{Path: d, Mode: 0o755})
			continue
		}
		b := bytes.Repeat([]byte(fmt.Sprintf("%06d:", i)), (size+i)/7+1)[:size+i]
		content[p] = b
		items = append(items, Item{Path: p, Mode: 0o644, File: &memFile{id: fmt.Sprint(i), b: b, mtime: mtime}})
	}
	s, err := NewSourceFiles(items, "")
	must(t, err)
	return s, content
}

// filesIn is every file under dir, by its path, and no stage may be there.
func filesIn(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	got := map[string][]byte{}
	must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil && strings.HasPrefix(d.Name(), StagePrefix) {
				t.Errorf("a stage is left: %s", d.Name())
			}
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		got[filepath.ToSlash(rel)], err = os.ReadFile(p)
		return err
	}))
	return got
}

// holds: dir holds exactly the offered files, each whole, under its own
// name or the one as gives.
func holds(t *testing.T, dir string, content map[string][]byte, as map[string]string) {
	t.Helper()
	got := filesIn(t, dir)
	for p, want := range content {
		if n := as[p]; n != "" {
			p = n
		}
		if b, ok := got[p]; !ok || !bytes.Equal(b, want) {
			t.Errorf("%q: there %v, %d bytes, %.14q; want %d, %.14q", p, ok, len(b), b, len(want), want)
		}
		delete(got, p)
	}
	for p := range got {
		t.Errorf("%q is there too", p)
	}
}

// Files and folders whose names the disk takes for one all arrive, each
// whole: the first keeps its name, the next stand beside it.
func TestNamesTheDiskTakesForOneAllArrive(t *testing.T) {
	t.Parallel()
	allArrive(t, diskTakes(t, "Aa", "aa"), diskTakes(t, nfc, nfd))
}

// The same rules where the disk keeps case and form (Linux): the engine is
// answered as by one that ignores both, and lands the files under the names
// it chose for that one.
func TestNamesADiskWouldTakeForOne(t *testing.T) {
	//serial: sets a package-level test hook (probed)
	was := probed
	probed = func(n string) string { return strings.ReplaceAll(strings.ToLower(n), "e\u0301", "\u00e9") }
	defer func() { probed = was }()
	t.Run("arrive", func(t *testing.T) { allArrive(t, true, true) })
	t.Run("resume", func(t *testing.T) { allResume(t, true) })
	t.Run("stopped", func(t *testing.T) { allFinished(t, true) })
	t.Run("taken", func(t *testing.T) { neverReplaced(t, true, diskTakes(t, "Aa", "aa")) })
}

func allArrive(t *testing.T, byCase, byForm bool) {
	for _, c := range []struct {
		name  string
		on    bool // the disk takes them for one
		paths []string
		as    map[string]string
	}{
		{"two files", byCase, []string{"Photo.jpg", "photo.jpg"}, map[string]string{"photo.jpg": "photo (1).jpg"}},
		{"three files", byCase, []string{"a.txt", "A.txt", "A.TXT"}, map[string]string{"A.txt": "A (1).txt", "A.TXT": "A (2).TXT"}},
		{"two forms", byForm, []string{nfc, nfd}, map[string]string{nfd: "cafe\u0301 (1).txt"}},
		{"two forms and case", byForm && byCase, []string{nfc, "CAFE\u0301.txt"}, map[string]string{"CAFE\u0301.txt": "CAFE\u0301 (1).txt"}},
		{"a number that is offered", byCase, []string{"P.jpg", "p.jpg", "P (1).jpg"}, map[string]string{"p.jpg": "p (2).jpg"}},
		{"no extension", byCase, []string{".Profile", ".profile", "README", "readme"}, map[string]string{".profile": ".profile (1)", "readme": "readme (1)"}},
		{"two folders", byCase, []string{"Docs/", "Docs/a", "docs/", "docs/a", "docs/b"}, map[string]string{"docs/a": "docs (1)/a", "docs/b": "docs (1)/b"}},
		{"folders by their files alone", byCase, []string{"v1.D/a", "V1.d/b"}, map[string]string{"V1.d/b": "V1.d (1)/b"}},
		{"a file and a folder", byCase, []string{"x.d", "X.d/a"}, map[string]string{"X.d/a": "X.d (1)/a"}},
		{"in a folder", byCase, []string{"net/xt_DSCP.h", "net/xt_dscp.h", "xt_dscp.h"}, map[string]string{"net/xt_dscp.h": "net/xt_dscp (1).h"}},
		{"in two folders", byCase, []string{"D/F", "d/f", "d/F"}, map[string]string{"d/f": "d (1)/f", "d/F": "d (1)/F (1)"}},
		{"none of one name", false, []string{"a", "b/a", "\u00e9", "e", "z/\u00e9"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, content := filesOf(t, 100, 1, c.paths...)
			dst := t.TempDir()
			x, y := net.Pipe()
			go func() { _, _, _ = s.Serve(x); _ = x.Close() }()
			var shown []string // to the caller, before a byte
			var tops []string
			a, err := ReceiveFrom(t.Context(), one{y}, Receiving{Dir: dst,
				Manifest: func(m Manifest) {
					for _, e := range m.Entries {
						if !e.Dir {
							shown = append(shown, e.Path)
						}
					}
				},
				Committed: func(_ *Answer, names []string) { tops = slices.Clone(names) }})
			if err != nil || !a.OK {
				t.Fatalf("%+v, %v", a, err)
			}
			as := c.as
			if !c.on {
				as = nil
			}
			holds(t, dst, content, as)
			if (len(a.Renamed) > 0) != (len(as) > 0) || (RenamedLine(a.Renamed) != "") != (len(as) > 0) {
				t.Errorf("renamed %q; want it told of %q", a.Renamed, as)
			}
			for _, p := range shown {
				if _, err := os.Lstat(filepath.Join(dst, p)); err != nil {
					t.Errorf("the caller was shown %q: %v", p, err)
				}
			}
			slices.Sort(tops)
			if got := names(t, dst); !slices.Equal(got, tops) {
				t.Errorf("told of %q, there are %q", tops, got)
			}
		})
	}
}

// A receive that was cut goes on under the same names, each verified part
// kept, also when the sender's copies have another time since (adopt).
func TestNamesTheDiskTakesForOneResume(t *testing.T) {
	t.Parallel()
	allResume(t, diskTakes(t, "Aa", "aa"))
}

func allResume(t *testing.T, byCase bool) {
	const size = 5 * maxData
	as := map[string]string{}
	if byCase {
		as = map[string]string{"photo.jpg": "photo (1).jpg", "docs/a": "docs (1)/a"}
	}
	for _, later := range []int64{0, 1} {
		for _, cut := range []int64{size / 2, size + size/2, 3*size + size/2} {
			t.Run(fmt.Sprintf("cut at %d, time +%d", cut, later), func(t *testing.T) {
				t.Parallel()
				paths := []string{"Photo.jpg", "photo.jpg", "Docs/a", "docs/a"}
				s, content := filesOf(t, size, 1, paths...)
				dst := t.TempDir()
				if _, rr := session(t, s, dst, cut); rr.err == nil {
					t.Fatalf("the cut receive: %+v", rr)
				}
				s, _ = filesOf(t, size, 1+later, paths...)
				sr, rr := session(t, s, dst, 0)
				if sr.err != nil || rr.err != nil || !rr.a.OK {
					t.Fatalf("sender %+v, receiver %+v", sr, rr)
				}
				if most := 4*size + 10 - cut + 2*maxData; sr.sent > most {
					t.Errorf("sent %d again, want at most %d", sr.sent, most)
				}
				holds(t, dst, content, as)
			})
		}
	}
}

// A commit that stopped after any of its renames is finished under the
// names it began with: by the same offer (nothing sent), by the same files
// with another time, and by the sweep.
func TestNamesTheDiskTakesForOneStoppedCommit(t *testing.T) {
	//serial: sets a package-level test hook (rename); parallel once it is per receive
	allFinished(t, diskTakes(t, "Aa", "aa"))
}

func allFinished(t *testing.T, byCase bool) {
	paths := []string{"Photo.jpg", "photo.jpg", "Docs/a", "docs/b"}
	as := map[string]string{}
	if byCase {
		as = map[string]string{"photo.jpg": "photo (1).jpg", "docs/b": "docs (1)/b"}
	}
	for moved := range 5 {
		for _, by := range []string{"the offer", "another time", "the sweep"} {
			t.Run(fmt.Sprintf("%d moved, %s", moved, by), func(t *testing.T) {
				s, content := filesOf(t, 100, 1, paths...)
				dst := t.TempDir()
				crashAfter(t, s, dst, moved)
				if moved < 4 {
					for _, tops := range StoppedCommits(dst) {
						for _, n := range []string{"Photo.jpg", "photo.jpg", "Docs", "docs"} {
							if !slices.Contains(tops, n) {
								t.Errorf("the stopped commit is of %q, without %q", tops, n)
							}
						}
					}
				}
				switch by {
				case "the sweep":
					if _, err := Left(dst, ""); err != nil {
						t.Fatal(err)
					}
				default:
					if moved == 4 { // all in place, the stage gone: the names are taken
						break
					}
					if by == "another time" {
						s, _ = filesOf(t, 100, 2, paths...)
					}
					sr, rr := session(t, s, dst, 0)
					if rr.err != nil || !rr.a.OK || sr.sent != 0 || (len(rr.a.Renamed) > 0) != (len(as) > 0) {
						t.Fatalf("sender %+v, receiver %+v; want ok, nothing sent", sr, rr)
					}
				}
				holds(t, dst, content, as)
			})
		}
	}
}

// A name that was there before is refused, before a byte, by the name that
// is in the way, and stays as it was: also the one a second file would get.
func TestNamesTheDiskTakesForOneNeverReplace(t *testing.T) {
	t.Parallel()
	byCase := diskTakes(t, "Aa", "aa")
	neverReplaced(t, byCase, byCase)
}

// numbered: photo.jpg becomes "photo (1).jpg"; byCase: the disk ignores case.
func neverReplaced(t *testing.T, numbered, byCase bool) {
	for there, want := range map[string]bool{"Photo.jpg": true, "PHOTO.jpg": byCase, "photo (1).jpg": numbered, "PHOTO (1).jpg": byCase, "photo (2).jpg": false} {
		t.Run(there, func(t *testing.T) {
			t.Parallel()
			s, _ := filesOf(t, 100, 1, "Photo.jpg", "photo.jpg")
			dst := t.TempDir()
			must(t, os.WriteFile(filepath.Join(dst, there), []byte("mine"), 0o600))
			sr, rr := session(t, s, dst, 0)
			ex, ok := errors.AsType[*ExistsError](rr.err)
			if ok != want || !ok && !rr.a.OK || ok && (sr.sent != 0 || !strings.EqualFold(ex.Name, there) || !strings.Contains(sr.a.Message, ex.Name)) {
				t.Fatalf("sender %+v, receiver %+v; want refused %v", sr, rr, want)
			}
			if b, err := os.ReadFile(filepath.Join(dst, there)); err != nil || string(b) != "mine" {
				t.Fatalf("%s: %q, %v", there, b, err)
			}
			if got := names(t, dst); ok && len(got) != 1 {
				t.Fatalf("%q are there after the refusal", got)
			}
		})
	}
}

// A name that a disk ignoring case takes for the stage's own files is
// refused as theirs is.
func TestStageNamesAreRefusedInAnyCase(t *testing.T) {
	t.Parallel()
	for _, n := range []string{".NFLTR-SEND-lock", ".nfltr-Send-intent", ".nfltr-\u017fend-lock"} {
		if _, err := NewSourceFiles([]Item{{Path: n, File: &memFile{id: n, b: []byte("x")}}}, ""); err == nil {
			t.Errorf("%q is taken", n)
		}
	}
}

// Hundreds of names of one each arrive.
func TestHundredsOfOneName(t *testing.T) {
	t.Parallel()
	var paths []string
	for i := range 400 {
		n := []byte("abcdefghijkl")
		for b := range n {
			if i>>b&1 == 1 {
				n[b] -= 'a' - 'A'
			}
		}
		paths = append(paths, "d/"+string(n))
	}
	s, content := filesOf(t, 1, 1, paths...)
	dst := t.TempDir()
	_, rr := session(t, s, dst, 0)
	if rr.err != nil || !rr.a.OK {
		t.Fatalf("%+v", rr)
	}
	if got := filesIn(t, dst); len(got) != len(content) {
		t.Fatalf("%d files, want %d", len(got), len(content))
	}
}
