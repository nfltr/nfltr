// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/xfer"
)

// What a link is good for.
const (
	linkLife      = 7 * 24 * time.Hour
	linkDownloads = 20
	linksMax      = 20 // live at once: each is an agent of its own at the relay
)

// items is what the inbox keeps of each transfer that landed, by its number
// in the inbox log: <n>.json, what it brought (written once), <n>.link, its
// link (whole or not at all), <n>.claim, the device that claimed a link for
// one device, <n>.signed, its link straight from a bucket (signed.go), and
// <n>.log, what became of it (appended by
// nfltr up and by commands).
type items struct{ dir string }

// itemsBeside are the items of the inbox log at path.
func itemsBeside(path string) items { return items{filepath.Join(filepath.Dir(path), "inbox")} }

func (s items) path(id int, ext string) string { return filepath.Join(s.dir, strconv.Itoa(id)+ext) }

// item is what one transfer brought: each entry as it was once in place
// (its time as the disk keeps it).
type item struct {
	Dir     string       `json:"dir"`
	Entries []xfer.Entry `json:"entries"`
	// Stored are, for a Dir in object storage, the entries' objects.
	Stored []itemObject `json:"stored,omitempty"`
	// Parts are, of an item that was chosen from others (inbox_choose.go), the
	// entries again, each where it lies; Dir is "" then.
	Parts []part `json:"parts,omitempty"`
	// Folders are its entries that lie nowhere, the first ones: folders that
	// the names of the others need.
	Folders []string `json:"folders,omitempty"`
}

// clear removes what is kept of number id, its link first: a number given
// again (a list deleted by hand) never serves the new files on an old link
// (send/spec/InboxLink.tla stale-link).
func (s items) clear(id int) error {
	var it item
	_ = s.read(id, ".json", &it)
	for _, o := range it.Stored {
		if o.Tree != "" {
			_ = os.Remove(filepath.Join(s.dir, filepath.Base(o.Tree)))
		}
	}
	for _, ext := range []string{".link", ".claim", ".signed", ".signed-lock", ".code", ".share", ".log", ".json"} {
		if err := os.Remove(s.path(id, ext)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// keep keeps what in brought as number id.
func (s items) keep(id int, in inboxd.Landed) error {
	if err := s.clear(id); err != nil {
		return err
	}
	it := item{Dir: in.Dir, Entries: slices.Clone(in.Offer.Entries)}
	if err := itemPlace(in.Dir, s.dir).keep(id, &it, in.Files); err != nil {
		return err
	}
	return s.write(id, ".json", it)
}

func (s items) write(id int, ext string, v any) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomicfile.Write(s.path(id, ext), b, 0o600)
}

func (s items) read(id int, ext string, v any) error {
	b, err := os.ReadFile(s.path(id, ext)) // #nosec G304 -- beside this user's config
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (it item) bytes() (n int64) {
	for _, e := range it.Entries {
		n += e.Size
	}
	return n
}

// errNotAsArrived is an item that is not what arrived any more.
type errNotAsArrived struct {
	name, what string
	item       int    // of a choice: the item it came with, and where that lies
	dir        string //
}

func (e errNotAsArrived) Error() string { return e.name + " " + e.what }

const (
	itemGone    = "was moved or deleted since it arrived"
	itemChanged = "was changed since it arrived"
)

// check is whether every file of it is where and what it was.
func (it item) check() error {
	if it.Parts != nil {
		for _, p := range it.Parts {
			if err := p.check(); err != nil {
				return p.of(err)
			}
		}
		return nil
	}
	return itemPlace(it.Dir, "").check(it)
}

// of is err, of p's files, as a choice says it.
func (p part) of(err error) error {
	if na, ok := errors.AsType[errNotAsArrived](err); ok {
		na.item, na.dir = p.Item, p.Dir
		return na
	}
	return fmt.Errorf("item %d: %w", p.Item, err)
}

// source is exactly what the transfer brought, to send: nothing that was
// put beside it since, and each file by the hash it arrived with. The
// hashes are kept in cache, so a restart reads no file again.
func (it item) source(cache string) (*xfer.Source, error) {
	if err := it.check(); err != nil {
		return nil, err
	}
	src, err := xfer.NewSourceFiles(it.files(cache), cache)
	if err != nil {
		return nil, err
	}
	if err := it.same(src.Manifest.Entries); err != nil {
		return nil, err
	}
	return src, nil
}

// files are the entries of it, to offer; cache is where its hash trees are.
func (it item) files(cache string) []xfer.Item {
	if it.Parts != nil {
		in := make([]xfer.Item, len(it.Folders), len(it.Entries))
		for i, f := range it.Folders {
			in[i] = xfer.Item{Path: f, Mode: 0o700}
		}
		for _, p := range it.Parts {
			for i, f := range p.files(cache) {
				f.Path = p.Names[i]
				in = append(in, f)
			}
		}
		return in
	}
	pl := itemPlace(it.Dir, cache)
	in := make([]xfer.Item, len(it.Entries))
	for i, e := range it.Entries {
		in[i] = xfer.Item{Path: e.Path, Mode: e.Mode}
		if !e.Dir {
			in[i].File = pl.file(it, i)
		}
	}
	return in
}

// same is whether es, an offer of it.files, has each file by the hash it
// arrived with.
func (it item) same(es []xfer.Entry) error {
	es = es[len(it.Folders):]
	for _, p := range it.Parts {
		if err := p.same(es[:len(p.Entries)]); err != nil {
			return p.of(err)
		}
		es = es[len(p.Entries):]
	}
	if it.Parts != nil {
		return nil
	}
	for i, e := range es {
		if e.BLAKE3 != it.Entries[i].BLAKE3 {
			return errNotAsArrived{name: it.Entries[i].Path, what: itemChanged}
		}
	}
	return nil
}

// itemLink is an item's link. One that is over keeps its address and key, so
// that its holder is told that it is, and why (linkServer).
type itemLink struct {
	Address   string    `json:"address,omitempty"` // a secret
	Key       []byte    `json:"key,omitempty"`     // its Ed25519 seed, a secret
	Made      time.Time `json:"made"`
	Expires   time.Time `json:"expires"`
	Downloads int       `json:"downloads"`
	Ended     bool      `json:"ended,omitempty"`
	Once      bool      `json:"once,omitempty"` // for one device: the first that accepts
	From      string    `json:"from,omitempty"` // this machine's name, as the offer says it
}

// itemNote is one line of what became of an item: sent on to To; or, of the
// link made at Link (Unix nanoseconds), a finished download, the relay
// serving it, or why it does not.
type itemNote struct {
	At       time.Time `json:"at"`
	To       string    `json:"to,omitempty"`
	Files    []string  `json:"files,omitempty"` // of the item, when not all of it went to To
	Link     int64     `json:"link,omitempty"`
	Download bool      `json:"download,omitempty"`
	Serves   bool      `json:"serves,omitempty"`
	Error    string    `json:"error,omitempty"`
	// Of the code asked for at Code (Unix nanoseconds): what became of it
	// (codes.go), and until when it is good.
	Code  int64      `json:"code,omitempty"`
	State string     `json:"state,omitempty"`
	Until *time.Time `json:"until,omitempty"`
}

func (s items) note(id int, n itemNote) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return err
	}
	f, err := os.OpenFile(s.path(id, ".log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- beside this user's config
	if err != nil {
		return err
	}
	b, _ := json.Marshal(n)
	_, err = f.Write(append(b, '\n')) // one write: two writers' lines never mix
	return errors.Join(err, f.Close())
}

func (s items) notes(id int) (ns []itemNote) {
	b, err := os.ReadFile(s.path(id, ".log")) // #nosec G304 -- beside this user's config
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var n itemNote
		if json.Unmarshal(sc.Bytes(), &n) == nil {
			ns = append(ns, n)
		}
	}
	return ns
}

// The states of a link.
const (
	linkLive    = "live"
	linkEnded   = "ended"
	linkExpired = "expired"
	linkUsedUp  = "used up"
)

// link is item id's link and its state, with the downloads it had; "" none.
func (s items) link(id int, now time.Time) (l itemLink, state string, had int) {
	if s.read(id, ".link", &l) != nil {
		return itemLink{}, "", 0
	}
	for _, n := range s.notes(id) {
		if n.Download && n.Link == l.Made.UnixNano() {
			had++
		}
	}
	switch {
	case l.Ended:
		state = linkEnded
	case !now.Before(l.Expires):
		state = linkExpired
	case had >= l.Downloads:
		state = linkUsedUp
	default:
		state = linkLive
	}
	return l, state, had
}

// live are the live links, by item.
func (s items) live(now time.Time) map[int]itemLink {
	out := s.links()
	maps.DeleteFunc(out, func(id int, _ itemLink) bool { _, state, _ := s.link(id, now); return state != linkLive })
	return out
}

// links are all links, by item.
func (s items) links() map[int]itemLink {
	out := map[int]itemLink{}
	es, _ := os.ReadDir(s.dir)
	for _, e := range es {
		n, ok := strings.CutSuffix(e.Name(), ".link")
		id, err := strconv.Atoi(n)
		if !ok || err != nil {
			continue
		}
		var l itemLink
		if s.read(id, ".link", &l) == nil {
			out[id] = l
		}
	}
	return out
}

func errLinksFull() error {
	return fmt.Errorf("%d links are live on it, the most at once: end one there (nfltr inbox lists them; nfltr inbox revoke <item>)", linksMax)
}

// make is item id's live link, a new one (relay: the address's) when it has
// none; once: for one device. A live one that is not what was asked for, or
// that a device claimed already, is no answer: whoever is given it could not
// use it, or it would let in more than was asked.
func (s items) make(id int, relay string, now time.Time, once bool) (itemLink, error) {
	if l, state, _ := s.link(id, now); state == linkLive {
		c, used := s.claimed(id, l)
		switch end := fmt.Sprintf("; end it first: nfltr inbox revoke %d", id); {
		case used:
			return itemLink{}, fmt.Errorf("item %d has a link for one device that was used at %s, and its download has not finished%s", id, c.At.Local().Format("2006-01-02 15:04"), end)
		case once && !l.Once:
			return itemLink{}, fmt.Errorf("item %d has a link already, for %d downloads%s", id, l.Downloads, end)
		case !once && l.Once:
			return itemLink{}, fmt.Errorf("item %d has a link already, for one device (--once prints it again)%s", id, end)
		}
		return l, nil
	}
	if len(s.live(now)) >= linksMax {
		return itemLink{}, errLinksFull()
	}
	nl, key, err := nf1.Mint(relay)
	if err != nil {
		return itemLink{}, err
	}
	addr, err := capaddr.Format(nl.Address())
	if err != nil {
		return itemLink{}, err
	}
	l := itemLink{Address: addr, Key: key.Seed(), Made: now.UTC(), Expires: now.Add(linkLife).UTC(), Downloads: linkDownloads, From: machineName()}
	if once {
		l.Once, l.Downloads = true, 1
	}
	return l, s.write(id, ".link", l)
}

// linkClaim is <n>.claim: the device that has the link made at Link (Unix
// nanoseconds), by the SHA-256 (hex) of the claim it brings, and since when.
type linkClaim struct {
	Link  int64     `json:"link"`
	Claim string    `json:"claim_sha256"`
	At    time.Time `json:"at"`
}

// claimed is the claim on item id's link l, if a device has one.
func (s items) claimed(id int, l itemLink) (c linkClaim, ok bool) {
	ok = l.Once && s.read(id, ".claim", &c) == nil && c.Link == l.Made.UnixNano()
	return c, ok
}

// claimMu: one session at a time reads and writes a claim. One process does
// (linksHold).
var claimMu sync.Mutex

var (
	refuseClaimed = &xfer.Refusal{Word: "claimed", Message: "this link was already used: it was for one device. Ask who gave it to you for a new one"}
	refuseNoClaim = &xfer.Refusal{Message: "this link is for one device, and this nfltr is too old to open it: update it (nfltr update), then try again. The link is as good as before"}
	refuseNoNote  = &xfer.Refusal{Message: "the machine could not note who uses this link: try again later"}
)

// claim is nil when item id's link l is for the device whose want brought
// claim: the first that asks, and that one again. The claim is on the disk
// before a byte goes (send/spec/InboxLink.tla Admit: claim-race, claim-late,
// claim-in-memory).
func (s items) claim(id int, l itemLink, claim string, now time.Time) *xfer.Refusal {
	if claim == "" {
		return refuseNoClaim
	}
	sum := sha256.Sum256([]byte(claim))
	h := hex.EncodeToString(sum[:])
	claimMu.Lock()
	defer claimMu.Unlock()
	var c linkClaim
	switch err := s.read(id, ".claim", &c); {
	case err == nil && c.Link == l.Made.UnixNano():
		if subtle.ConstantTimeCompare([]byte(c.Claim), []byte(h)) == 1 {
			return nil
		}
		return refuseClaimed
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return refuseNoNote // whose it is cannot be read: nobody's
	}
	if err := s.write(id, ".claim", linkClaim{Link: l.Made.UnixNano(), Claim: h, At: now.UTC()}); err != nil {
		return refuseNoNote
	}
	return nil
}

// linkSaid is how long after it was made a link that is over still answers
// that it is; linksSaid, how many do, the newest.
const (
	linkSaid  = 30 * 24 * time.Hour
	linksSaid = linksMax
)

// answered are the links that this machine answers at, by item: the live
// ones, and the newest that are over.
func (s items) answered(now time.Time) map[int]itemLink {
	out, over := map[int]itemLink{}, map[int]itemLink{}
	for id, l := range s.links() {
		switch _, state, _ := s.link(id, now); {
		case state == linkLive:
			out[id] = l
		case state != "" && l.Address != "" && now.Before(l.Made.Add(linkSaid)):
			over[id] = l
		}
	}
	ids := slices.SortedFunc(maps.Keys(over), func(a, b int) int { return over[b].Made.Compare(over[a].Made) })
	for _, id := range ids[:min(len(ids), linksSaid)] {
		out[id] = over[id]
	}
	return out
}

// end ends item id's link for good.
func (s items) end(id int) error {
	var l itemLink
	if err := s.read(id, ".link", &l); err != nil {
		return err
	}
	l.Ended = true
	return s.write(id, ".link", l)
}

// listener is l's, from its address and key.
func (l itemLink) listener() (*nf1.Listener, error) { return inboxd.ListenerOf(l.Address, l.Key) }

// word is the last that was noted of whether the relay serves item id's
// link l: it does, why it does not, or nothing yet.
func (s items) word(id int, l itemLink) itemNote {
	ns := s.notes(id)
	for i := len(ns) - 1; i >= 0; i-- {
		if n := ns[i]; n.Link == l.Made.UnixNano() && !n.Download {
			return n
		}
	}
	return itemNote{}
}

// served waits up to d until the relay serves item id's link l, or says why
// it does not.
func (s items) served(id int, l itemLink, d time.Duration) error {
	for deadline := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		switch n := s.word(id, l); {
		case n.Serves:
			return nil
		case n.Error != "":
			return errors.New(n.Error)
		}
		if !time.Now().Before(deadline) {
			return inboxd.ErrNotServed
		}
	}
}
