// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Two names of an offer can be one name to the receiver's disk: Photo.jpg
// and photo.jpg where case is ignored, one name in two Unicode forms (NFC,
// NFD). The first keeps its name; each later one lands beside it as
// "photo (1).jpg" (Numbered). Which names are one is probed of the disk
// itself, in the stage, so no table here has to match its rules; the same
// offer on the same disk gets the same names each time, which is how a
// resume finds its parts. A commit's intent record carries them (intent.As).

// probeName is the directory in the stage where the disk is probed.
const probeName = StagePrefix + "names"

// probed is name as the disk is probed for it (a test's disk that takes more
// names for one than its own does).
var probed = func(name string) string { return name }

// ExistsError is ErrExists with the name that is taken.
type ExistsError struct{ Name string }

func (e *ExistsError) Error() string { return fmt.Sprintf("%q %v", e.Name, ErrExists) }
func (e *ExistsError) Unwrap() error { return ErrExists }

// Renamed is an offered file or folder that landed under another name,
// because the disk takes its own for that of another of the offer.
type Renamed struct{ Offered, As string }

// RenamedLine tells a person of rs; "": none.
func RenamedLine(rs []Renamed) string {
	if len(rs) == 0 {
		return ""
	}
	var each []string
	for _, r := range rs {
		each = append(each, fmt.Sprintf("%q as %q", r.Offered, r.As))
	}
	return "This disk takes two of the sent names for one, so nothing was replaced and these have a new name: " + NameList(each) + "."
}

// folder is a directory of the offer: its names, in the offer's order.
type folder struct {
	path  string // as offered; "": the top
	names []string
	lower map[string]bool // the names, ASCII case ignored
	ask   bool            // two of them may be one name to a disk (FAT drops a dot at the end)
}

// apart is where the entries of es land that cannot have their own name on
// the disk of root's stage, by index; nil: each has its own.
func apart(root *os.Root, stage string, es []Entry) (as map[int]string, err error) {
	dirs, folders := layout(es)
	folders = slices.DeleteFunc(folders, func(f *folder) bool { return !f.ask })
	if len(folders) == 0 {
		return nil, nil
	}
	at := path.Join(stage, probeName)
	if err := root.RemoveAll(at); err != nil { // of a receive that died here
		return nil, err
	}
	if err := root.Mkdir(at, 0o700); err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.RemoveAll(at)) }()
	if !folds(root, at) {
		return nil, nil
	}
	named := map[string]string{} // an offered path -> its last name here
	for i, f := range folders {
		in := path.Join(at, strconv.Itoa(i))
		if err := root.Mkdir(in, 0o700); err != nil {
			return nil, err
		}
		var second []string
		for _, n := range f.names { // first every name as it is: one that is free is nobody's number
			if err := root.Mkdir(path.Join(in, probed(n)), 0o700); errors.Is(err, fs.ErrExist) {
				second = append(second, n)
			} else if err != nil {
				return nil, err
			}
		}
		many := 9 // past it the folder's names count on together, or thousands of one name cost their square
		for _, n := range second {
			p := path.Join(f.path, n)
			for k := 1; ; k++ {
				if k > 9 {
					many++
					k = many
				}
				free := Numbered(n, k, dirs[p])
				err := root.Mkdir(path.Join(in, probed(free)), 0o700)
				if err == nil {
					named[p] = free
					break
				}
				if !errors.Is(err, fs.ErrExist) {
					return nil, err
				}
			}
		}
	}
	if len(named) == 0 {
		return nil, nil
	}
	as = map[int]string{}
	for i, e := range es {
		parts := strings.Split(e.Path, "/")
		for j, end := 0, 0; j < len(parts); j++ {
			end += len(parts[j])
			if n, ok := named[e.Path[:end+j]]; ok {
				parts[j] = n
			}
		}
		if p := strings.Join(parts, "/"); p != e.Path {
			as[i] = p
		}
	}
	return as, nil
}

// layout is the offer's directories, each with its names, and which of the
// offered paths are directories.
func layout(es []Entry) (dirs map[string]bool, folders []*folder) {
	dirs = make(map[string]bool, len(es))
	by := map[string]*folder{}
	for _, e := range es {
		dir := e.Dir
		for p := e.Path; p != "."; p = path.Dir(p) {
			was, known := dirs[p]
			dirs[p] = was || dir
			if known {
				break
			}
			d, n := path.Split(p)
			d = strings.TrimSuffix(d, "/")
			f := by[d]
			if f == nil {
				f = &folder{path: d, lower: map[string]bool{}}
				by[d], folders = f, append(folders, f)
			}
			low := strings.ToLower(n)
			f.ask = f.ask || f.lower[low] || strings.TrimRight(n, ". ") != n || strings.ContainsFunc(n, func(r rune) bool { return r >= utf8.RuneSelf })
			f.lower[low], f.names = true, append(f.names, n)
			dir = true
		}
	}
	for _, f := range folders {
		f.ask = f.ask && len(f.names) > 1
		f.lower = nil
	}
	return dirs, folders
}

// folds is whether the disk takes any two names for one: by case, or by
// Unicode form.
func folds(root *os.Root, at string) bool {
	for _, n := range [][2]string{{"a", "A"}, {"\u00e9", "e\u0301"}} {
		if err := root.Mkdir(path.Join(at, probed(n[0])), 0o700); err != nil {
			return true // the names themselves are probed
		}
		if _, err := root.Lstat(path.Join(at, probed(n[1]))); err == nil {
			return true
		}
		_ = root.Remove(path.Join(at, probed(n[0])))
	}
	return false
}

// landed is m with the names as gives.
func landed(m Manifest, as map[int]string) Manifest {
	if len(as) == 0 {
		return m
	}
	m.Entries = slices.Clone(m.Entries)
	for i, p := range as {
		if i >= 0 && i < len(m.Entries) {
			m.Entries[i].Path = p
		}
	}
	return m
}

// renamed is what of sent landed under another name in m, a folder once.
func renamed(sent, m Manifest) (out []Renamed) {
	told := map[string]bool{}
	for i, e := range sent.Entries {
		if e.Path == m.Entries[i].Path {
			continue
		}
		was, is := strings.Split(e.Path, "/"), strings.Split(m.Entries[i].Path, "/")
		for j := range was {
			p := strings.Join(was[:j+1], "/")
			if was[j] != is[j] && !told[p] {
				told[p] = true
				out = append(out, Renamed{p, strings.Join(is[:j+1], "/")})
			}
		}
	}
	return out
}

// maxName is the bytes one file name may have (Linux's bound; macOS and
// Windows allow 255 UTF-16 units, never fewer bytes).
const maxName = 255

// Numbered is name as its nth other: "name (1).ext", a directory's
// "name (1)". A name too long for the number is cut before it, its
// extension kept.
func Numbered(name string, n int, dir bool) string {
	ext := filepath.Ext(name)
	if dir || ext == name || len(ext) > maxName/2 { // no extension anyone reads
		ext = ""
	}
	base, num := strings.TrimSuffix(name, ext), fmt.Sprintf(" (%d)", n)
	if most := maxName - len(num) - len(ext); len(base) > most {
		for most > 0 && !utf8.RuneStart(base[most]) {
			most--
		}
		base = base[:most]
	}
	return base + num + ext
}
