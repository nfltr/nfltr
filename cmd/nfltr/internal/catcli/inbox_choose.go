// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/send/xfer"
)

// What a person chooses from several items, or from inside one, is an item of
// its own: it has a number, and
// so a link, a code and an end as any other. It keeps where each file lies
// and copies none.

// pick is one word of a choice: item n, or what lies at path in it.
type pick struct {
	n    int
	path string // "": the whole item
}

func (p pick) String() string {
	if p.path == "" {
		return strconv.Itoa(p.n)
	}
	return strconv.Itoa(p.n) + "/" + p.path
}

// itemWord is whether arg is written as an item, #3, 3 or 3/photo.jpg are: a
// number is never a machine here.
func itemWord(arg string) bool {
	n, _, _ := strings.Cut(strings.TrimPrefix(arg, "#"), "/")
	return n != "" && strings.Trim(n, "0123456789") == ""
}

// readPick reads such a word.
func readPick(arg string) (pick, error) {
	num, in, _ := strings.Cut(arg, "/")
	n, err := itemNumber(num)
	if err != nil || in == "" {
		return pick{n: n}, err
	}
	p := path.Clean(in)
	if !filepath.IsLocal(filepath.FromSlash(p)) {
		return pick{}, fmt.Errorf("%s names nothing inside item %d: give a file or a folder as the item brought it, such as %[2]d/photo.jpg", termtext.Safe(arg), n)
	}
	if p == "." {
		p = ""
	}
	return pick{n, p}, nil
}

// numberedInbox is the item N when arg is N/inbox: the inbox of a machine
// that is named N, or a file named inbox in item N.
func numberedInbox(arg string) (n int, ok bool) {
	num, in, _ := strings.Cut(arg, "/")
	n, err := strconv.Atoi(num)
	return n, err == nil && in == inboxService
}

// part is what a choice has of one item: those entries, each under its name
// in the offer.
type part struct {
	Item int `json:"item"`
	item
	Names []string `json:"names"`
}

// take adds entry i of it, item n, to the choice c under name. Whatever an
// item keeps of each entry is taken along here.
func (c *item) take(n int, it item, i int, name string) {
	last := len(c.Parts) - 1
	if last < 0 || c.Parts[last].Item != n || c.Parts[last].Dir != it.Dir {
		c.Parts = append(c.Parts, part{Item: n, item: item{Dir: it.Dir}})
		last++
	}
	p, e := &c.Parts[last], it.Entries[i]
	p.Entries, p.Names = append(p.Entries, e), append(p.Names, name)
	if it.Stored != nil {
		p.Stored = append(p.Stored, it.Stored[i])
	}
	e.Path = name
	c.Entries = append(c.Entries, e)
}

// each calls f with every entry of it, item n: the item it came with, its
// place there, and its name here.
func (it item) each(n int, f func(n int, from item, i int, name string)) {
	for _, p := range it.Parts {
		for i, name := range p.Names {
			f(p.Item, p.item, i, name)
		}
	}
	if it.Parts == nil {
		for i, e := range it.Entries {
			f(n, it, i, e.Path)
		}
	}
}

// inside is whether name is p or below it.
func inside(name, p string) bool { return name == p || strings.HasPrefix(name, p+"/") }

// tops are the names at the top of it.
func (it item) tops() (out []string) {
	for _, e := range it.Entries {
		if top, _, _ := strings.Cut(e.Path, "/"); !slices.Contains(out, top) {
			out = append(out, top)
		}
	}
	return out
}

// choice is what was chosen, not checked and not kept yet.
type choice struct {
	item
	picks []pick
	moved []string // the names in the offer that got a folder of their item's
}

// words are its picks, as the list keeps them.
func (c choice) words() (out []string) {
	for _, p := range c.picks {
		out = append(out, p.String())
	}
	return out
}

// choose is what picks name in the items of s (to: where it is to go, ""
// a link). Each thing is offered under its own name, as nfltr send offers a
// file. Where two have one name, or names that a Mac or Windows takes for one,
// each of them goes into a folder of its item instead: item-3/photo.jpg and
// item-5/photo.jpg. None is dropped or renamed.
func (s items) choose(picks []pick, to string) (choice, error) {
	c := choice{picks: slices.Clone(picks)}
	slices.SortFunc(c.picks, func(a, b pick) int {
		if a.n != b.n {
			return a.n - b.n
		}
		return strings.Compare(a.path, b.path)
	})
	for i, a := range c.picks {
		for _, b := range c.picks[i+1:] {
			switch {
			case a.n != b.n:
			case a == b:
				return c, fmt.Errorf("%s is named twice: name it once", termtext.Safe(a.String()))
			case a.path == "" || inside(b.path, a.path):
				return c, fmt.Errorf("%s is in %s already: name one of them", termtext.Safe(b.String()), termtext.Safe(a.String()))
			}
		}
	}
	type unit struct {
		n    int
		it   item
		path string
	}
	var units []unit
	for _, p := range c.picks {
		_, it, err := recorded(s, p.n, to)
		if err != nil {
			return c, err
		}
		if p.path == "" {
			for _, top := range it.tops() {
				units = append(units, unit{p.n, it, top})
			}
			continue
		}
		if !slices.ContainsFunc(it.Entries, func(e xfer.Entry) bool { return inside(e.Path, p.path) }) {
			return c, errNotInItem{p, it.tops()}
		}
		units = append(units, unit{p.n, it, p.path})
	}
	fold := func(name string) string { return norm.NFC.String(strings.ToLower(name)) }
	folder := func(n int) string { return "item-" + strconv.Itoa(n) }
	top := func(u unit) string { return fold(path.Base(u.path)) }
	count, used := map[string]int{}, map[string]bool{}
	for _, u := range units {
		count[top(u)]++
	}
	apart := make([]bool, len(units))
	for again := true; again; {
		again = false
		for i, u := range units {
			if !apart[i] && (count[top(u)] > 1 || used[top(u)] || strings.HasPrefix(top(u), xfer.StagePrefix)) {
				apart[i], used[folder(u.n)], again = true, true, true
			}
		}
	}
	for i, u := range units {
		as := path.Base(u.path)
		if apart[i] {
			as = folder(u.n) + "/" + u.path
			c.moved = append(c.moved, as)
		}
		u.it.each(u.n, func(n int, from item, j int, name string) {
			if inside(name, u.path) {
				c.take(n, from, j, as+strings.TrimPrefix(name, u.path))
			}
		})
	}
	c.addFolders()
	return c, nil
}

// addFolders offers each folder that a name of c lies in and that is no entry
// itself: a receiver shows the entries at the top, and nothing for a file
// whose folder is not there.
func (c *item) addFolders() {
	have := map[string]bool{}
	for _, e := range c.Entries {
		have[e.Path] = true
	}
	for _, e := range c.Entries {
		for d := path.Dir(e.Path); d != "." && !have[d]; d = path.Dir(d) {
			have[d] = true
			c.Folders = append(c.Folders, d)
		}
	}
	slices.Sort(c.Folders) // a folder before what is in it
	var es []xfer.Entry
	for _, d := range c.Folders {
		es = append(es, xfer.Entry{Path: d, Dir: true, Mode: 0o700})
	}
	c.Entries = append(es, c.Entries...)
}

// errNotInItem is a pick that its item did not bring.
type errNotInItem struct {
	p    pick
	tops []string
}

func (e errNotInItem) Error() string {
	return fmt.Sprintf("item %d brought no %q: it brought %s", e.p.n, e.p.path, termtext.Safe(strings.Join(e.tops, ", ")))
}

// keepChoice is c as an item of the list: the one it was before, when the
// same was chosen and is as it was then, else a new one.
func (l *inboxLog) keepChoice(c choice) (id int, err error) {
	want, err := json.Marshal(c.item)
	if err != nil {
		return 0, err
	}
	s := itemsBeside(l.path)
	err = l.change(func(es []inboxEntry) error {
		for _, e := range slices.Backward(es) {
			if len(e.Chosen) == 0 || !slices.Equal(e.Chosen, c.words()) {
				continue
			}
			var it item
			if s.read(e.ID, ".json", &it) != nil {
				continue
			}
			if had, err := json.Marshal(it); err == nil && bytes.Equal(had, want) {
				id = e.ID
				return nil
			}
		}
		var kept error
		id, kept, err = l.put(es, inboxEntry{Time: time.Now().UTC(), Name: strings.Join(c.tops(), ", "), Bytes: c.bytes(), Status: statusChosen, Chosen: c.words()},
			func(id int) error { return s.write(id, ".json", c.item) })
		return errors.Join(err, kept)
	})
	return id, err
}

// statusChosen is the list's word for an item that was chosen here, not
// received.
const statusChosen = "chosen"

// chosenFrom are the numbers of the items e was chosen from, for people.
func (e inboxEntry) chosenFrom() string {
	var ns []string
	for _, w := range e.Chosen {
		if n, _, _ := strings.Cut(w, "/"); !slices.Contains(ns, n) {
			ns = append(ns, n)
		}
	}
	return strings.Join(ns, ", ")
}

// chosenMoved makes the choices that have the file of item id, which was in the
// folder was, find it where it is now, the only one of it.
func (s items) chosenMoved(id int, was string, it item) error {
	es, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		n, nerr := strconv.Atoi(name)
		var c item
		if !ok || nerr != nil || s.read(n, ".json", &c) != nil {
			continue
		}
		found := false
		for i, p := range c.Parts {
			if p.Item == id && (p.Dir == was || p.Dir == it.Dir) {
				c.Parts[i].Dir, c.Parts[i].Stored, found = it.Dir, it.Stored, true
			}
		}
		if found {
			if err := s.write(n, ".json", c); err != nil {
				return err
			}
		}
	}
	return nil
}

// givenBy are the other items with a live link or code that gives a file of
// item id: ending item id's own ends none of them.
func (s items) givenBy(id int, now time.Time) (out []int) {
	open := s.live(now)
	for n := range s.asks() {
		if c := s.code(n, now); c != nil && !codeOver(c.State) {
			open[n] = itemLink{}
		}
	}
	for n := range open {
		var it item
		if n != id && s.read(n, ".json", &it) == nil && slices.ContainsFunc(it.Parts, func(p part) bool { return p.Item == id }) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// stillGiven says so, "" when there is none.
func (s items) stillGiven(id int, now time.Time) string {
	var ends []string
	for _, n := range s.givenBy(id, now) {
		ends = append(ends, fmt.Sprintf("nfltr inbox revoke %d", n))
	}
	if ends == nil {
		return ""
	}
	return fmt.Sprintf("Files of item %d were also chosen for another link or code, which still gives them. End that with: %s", id, strings.Join(ends, "; "))
}
