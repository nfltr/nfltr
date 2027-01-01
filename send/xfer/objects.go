// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// Objects is object storage, S3's interface in ten requests or fewer: what a
// receive needs of it (Receiving.Objects; spec InboxStore.tla). An object is
// made of parts and shows only at Complete. Calls run beside each other, end
// with their ctx, and try again by themselves what may pass (an answer that
// did not come, a store that is busy), for as long as is sensible: an error
// is final for now.
type Objects interface {
	// Begin begins an upload of the object name.
	Begin(ctx context.Context, name string) (upload string, err error)
	// Part stores part n (from 1), size bytes of body whose SHA-256 is sum,
	// and returns its tag once the store holds it whole. The same n again
	// replaces it. ErrNoUpload: the store does not know the upload (any more).
	Part(ctx context.Context, name, upload string, n int, body io.ReadSeeker, size int64, sum [32]byte) (tag string, err error)
	// Complete makes the object of its parts' tags, in order. ErrNoUpload: as
	// Part's; also when it was completed before.
	Complete(ctx context.Context, name, upload string, tags []string) error
	// Abort ends an upload and deletes its parts; one the store does not know
	// is no error.
	Abort(ctx context.Context, name, upload string) error
	// Uploads are the uploads of name that are under way.
	Uploads(ctx context.Context, name string) ([]string, error)
	// Empty makes an object of no bytes.
	Empty(ctx context.Context, name string) error
	// Stat is an object's size and tag; fs.ErrNotExist: there is none.
	Stat(ctx context.Context, name string) (size int64, tag string, err error)
}

// ErrNoUpload: the store does not know the upload: completed, aborted, or
// dropped after a time.
var ErrNoUpload = errors.New("the store does not know this upload")

// StorageError is a receive that ended because the store failed (Err: how).
// What arrived is kept. The sender is told its Error, which says nothing of
// what is behind the inbox; Err is for its owner.
type StorageError struct{ Err error }

func (e *StorageError) Error() string {
	return "the receiving machine cannot save files at the moment, and its owner has to look at it. What arrived is kept: run the same command again later, it sends only what is missing"
}
func (e *StorageError) Unwrap() error { return e.Err }

// errAgain ends a receive that the next one goes on with, some of it sent
// again perhaps. It is no answer: the sender comes again by itself, as after a
// cut.
var errAgain = errors.New("the transfer goes on when the sender comes again")

// Stored is one file that a receive put into Receiving.Objects.
type Stored struct {
	Index int    // its entry
	Name  string // the object
	Tag   string // the object's, which changes when its bytes do
	// Tree is the file's hash tree on this machine's disk (verified.Tree's
	// Outboard), "" for a file of one chunk. The callback may move it away.
	Tree string
}

// What a transfer into Objects may be, and how it goes there. Up to
// storeWaiting whole parts wait for the store, storeAtOnce of them on their
// way; then the sender waits.
const (
	partBase     = 8 << 20 // a part's bytes; doubled until partsMax hold the file
	partsMax     = 10000   // S3's
	nameMax      = 1024    // S3's, in bytes
	storeWaiting = 8
	storeAtOnce  = 4
	placeAtOnce  = 8
)

// The files of a stage whose transfer goes to Objects, beside the trees
// (treeName) and the lock.
const (
	journalName = StagePrefix + "journal"
	offerName   = StagePrefix + "offer"
	partPrefix  = StagePrefix + "part-"
)

func partName(i, n int) string { return partPrefix + strconv.Itoa(i) + "-" + strconv.Itoa(n) }

// note is a line of the journal. What it says of the store was true when it
// was written, but for Begin, which goes before the request.
type note struct {
	Into   string `json:"into,omitempty"` // the first line: the folder
	Part   int64  `json:"part,omitempty"` // the first line: partBase then
	I      int    `json:"i,omitempty"`
	Begin  string `json:"begin,omitempty"`  // entry I's object, an upload of which is being begun
	Upload string `json:"upload,omitempty"` // it is this one
	N      int    `json:"n,omitempty"`      // the store confirmed part N of entry I
	Tag    string `json:"tag,omitempty"`    // with this tag
	Void   bool   `json:"void,omitempty"`   // nothing said of entry I holds any more
	Place  bool   `json:"place,omitempty"`  // every part is confirmed: the objects are being made
	From   string `json:"from,omitempty"`   // Place: Receiving.Note
	Listed bool   `json:"listed,omitempty"` // Receiving.Committed returned
}

// object is an entry on its way into the store.
type object struct {
	name   string
	upload string
	tags   map[int]string // the parts the store confirmed, from 1
	local  map[int]*localPart
	begin  chan struct{} // held while the upload is begun
	begun  error         // why it was not: the store may hold one all the same
	tree   *os.File      // its tree, to read
	treeAt int           // the tree's bytes this receive wrote
}

// localPart is a part whose chunks arrive, or are whole here.
type localPart struct {
	got   []bool
	n     int
	whole bool // on its way to the store
}

// objects is the keeper of a receive into Objects.
type objects struct {
	*receiver
	o      Objects
	set    Receiving
	ctx    context.Context
	cancel context.CancelFunc
	base   int64
	into   string
	from   string

	jmu     sync.Mutex
	journal *os.File

	mu      sync.Mutex
	files   map[int]*object
	placing bool
	listed  bool
	gone    bool          // shut
	lost    map[int]bool  // entries whose upload the store dropped: void once nothing is being sent
	waiting int           // whole parts not confirmed yet
	err     error         // the first failure
	change  chan struct{} // closed at each change of waiting and err, and made again
	slots   chan struct{}
	sends   sync.WaitGroup
}

// newObjects is newReceiver for a transfer into o.Objects: its stage in o.Dir
// holds the parts under way and the journal. The stage is named by the files
// alone, so the same files offered with other times go on in it.
func newObjects(ctx context.Context, o Receiving, m Manifest, frames [][]byte, sum string) (*receiver, error) {
	r := &receiver{sent: m, m: m, frames: frames, sum: sum}
	if err := namesReceived(m, frames); err != nil {
		return nil, err
	}
	var err error
	if r.tops, err = checkManifest(m); err != nil {
		return nil, err
	}
	for _, e := range m.Entries {
		if e.Path == "." || strings.ContainsFunc(e.Path, unicode.IsControl) { // a store lists names in XML, which has none of them
			return nil, fmt.Errorf("%q: not a name for a file in this inbox", e.Path)
		}
		if len(o.Into)+1+len(e.Path) > nameMax {
			return nil, fmt.Errorf("%q: the name is too long for this inbox", e.Path)
		}
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return nil, err
	}
	if r.root, err = os.OpenRoot(o.Dir); err != nil {
		return nil, err
	}
	r.stage = StagePrefix + content(m)[:16]
	if err = r.root.Mkdir(r.stage, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		_ = r.root.Close()
		return nil, err
	}
	s, err := openObjects(ctx, r, o)
	if err != nil {
		return nil, err
	}
	if err = s.start(); err != nil {
		s.shut()
		return nil, err
	}
	return r, nil
}

// openObjects takes r's stage and reads its journal; with an error r is closed.
func openObjects(ctx context.Context, r *receiver, o Receiving) (*objects, error) {
	var err error
	if r.lk, err = lockStage(r.root, r.stage); err != nil {
		_ = r.root.Close()
		return nil, err
	}
	s := &objects{receiver: r, o: o.Objects, set: o, base: or(o.part, partBase), files: map[int]*object{}, lost: map[int]bool{},
		change: make(chan struct{}), slots: make(chan struct{}, storeAtOnce)}
	s.ctx, s.cancel = context.WithCancel(ctx)
	r.keep = s
	if r.sr, err = r.root.OpenRoot(r.stage); err == nil {
		err = s.read()
	}
	if err != nil {
		s.shut()
		return nil, err
	}
	return s, nil
}

// read reads the journal. A last line that was cut off is dropped.
func (s *objects) read() error {
	f, err := s.sr.OpenFile(journalName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	s.journal = f
	var good int64
	rd := bufio.NewReader(f)
	for {
		line, err := rd.ReadBytes('\n')
		var n note
		if err != nil || json.Unmarshal(line, &n) != nil {
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			break
		}
		good += int64(len(line))
		s.take(n)
	}
	end, err := f.Seek(0, io.SeekEnd)
	if err == nil && end != good { // not else: it would make the stage young again (TendObjects)
		err = f.Truncate(good)
	}
	if err == nil {
		_, err = f.Seek(good, io.SeekStart)
	}
	return err
}

func (s *objects) take(n note) {
	if n.Into != "" {
		s.into, s.base = n.Into, n.Part
		return
	}
	switch {
	case n.Place:
		s.placing, s.from = true, n.From
	case n.Listed:
		s.listed = true
	case n.Void:
		delete(s.files, n.I)
		s.placing = false
	case n.Begin != "":
		s.files[n.I] = newObject(n.Begin)
	case s.files[n.I] == nil:
	case n.Upload != "":
		s.files[n.I].upload = n.Upload
	case n.N > 0:
		s.files[n.I].tags[n.N] = n.Tag
	}
}

func newObject(name string) *object {
	return &object{name: name, tags: map[int]string{}, local: map[int]*localPart{}, begin: make(chan struct{}, 1)}
}

// note puts n into the journal, on stable storage.
func (s *objects) note(n note) error {
	s.jmu.Lock()
	defer s.jmu.Unlock()
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if _, err := s.journal.Write(append(b, '\n')); err != nil {
		return err
	}
	return s.journal.Sync()
}

// start readies the stage for this receive: a new one gets its folder; one
// whose files were listed and are still there is answered from, else begun
// again; uploads an earlier process may have left without a name are aborted
// (spec Clean).
func (s *objects) start() error {
	if s.listed {
		there, err := s.there()
		if err != nil {
			return &StorageError{err}
		}
		if !there { // the owner took them out: a transfer like any
			if err := s.empty(); err != nil {
				return err
			}
		}
	}
	if s.into == "" {
		s.into = s.set.Into
		b, err := json.Marshal(s.m)
		if err != nil {
			return err
		}
		if err := s.sr.WriteFile(offerName, b, 0o600); err != nil {
			return err
		}
		if err := s.note(note{Into: s.into, Part: s.base}); err != nil {
			return err
		}
		return s.syncDir(s.sr)
	}
	if s.finishing = s.placing; s.finishing {
		return nil
	}
	for i, f := range s.files {
		if f.upload == "" {
			if err := s.abort(s.ctx, f); err != nil {
				return &StorageError{err}
			}
			if err := s.void(i); err != nil {
				return err
			}
		}
	}
	return nil
}

// there is whether every object of the offer is in the store.
func (s *objects) there() (bool, error) {
	all := true
	var mu sync.Mutex
	err := s.each(placeAtOnce, func(i int, e Entry) error {
		size, _, err := s.o.Stat(s.ctx, s.object(e))
		if errors.Is(err, fs.ErrNotExist) || err == nil && size != e.Size {
			mu.Lock()
			all = false
			mu.Unlock()
			return nil
		}
		return err
	})
	return all, err
}

// each runs f for each file of the offer, up to n at once, and returns the
// first error, after which it begins no more.
func (s *objects) each(n int, f func(i int, e Entry) error) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	slots := make(chan struct{}, n)
	for i, e := range s.m.Entries {
		if e.Dir {
			continue
		}
		slots <- struct{}{}
		mu.Lock()
		failed := first != nil
		mu.Unlock()
		if failed {
			<-slots
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := f(i, e); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return first
}

// empty forgets all the stage holds.
func (s *objects) empty() error {
	es, err := fs.ReadDir(s.sr.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range es {
		if e.Name() == lockName || e.Name() == journalName {
			continue
		}
		if err := s.sr.RemoveAll(e.Name()); err != nil {
			return err
		}
	}
	if err := s.journal.Truncate(0); err != nil {
		return err
	}
	if _, err := s.journal.Seek(0, io.SeekStart); err != nil {
		return err
	}
	s.into, s.from, s.placing, s.listed, s.files, s.base = "", "", false, false, map[int]*object{}, or(s.set.part, partBase)
	return s.journal.Sync()
}

// object is entry e's name in the store.
func (s *objects) object(e Entry) string { return s.into + "/" + e.Path }

// abort ends f's upload, or each that is under way when its own was never
// learned.
func (s *objects) abort(ctx context.Context, f *object) error {
	ups := []string{f.upload}
	if f.upload == "" {
		var err error
		if ups, err = s.o.Uploads(ctx, f.name); err != nil {
			return err
		}
	}
	for _, u := range ups {
		if err := s.o.Abort(ctx, f.name, u); err != nil {
			return err
		}
	}
	return nil
}

// void forgets all that is held of entry i, here and in the store.
func (s *objects) void(i int) error {
	if err := s.note(note{I: i, Void: true}); err != nil {
		return err
	}
	s.mu.Lock()
	f := s.files[i]
	delete(s.files, i)
	s.placing = false
	s.mu.Unlock()
	if f != nil && f.tree != nil {
		_ = f.tree.Close()
	}
	es, _ := fs.ReadDir(s.sr.FS(), ".")
	for _, e := range es {
		if strings.HasPrefix(e.Name(), partPrefix+strconv.Itoa(i)+"-") {
			_ = s.sr.Remove(e.Name())
		}
	}
	return nil
}

// partSize is the size of the parts of a file of size bytes: all of one file
// have the same (R2 asks for it), but the last.
func (s *objects) partSize(size int64) int64 {
	p := s.base
	for size > p*partsMax {
		p *= 2
	}
	return p
}

// span is part n of a file of size bytes: its first byte and its length.
func (s *objects) span(size int64, n int) (off, length int64) {
	p := s.partSize(size)
	off = int64(n-1) * p
	return off, min(p, size-off)
}

func (s *objects) partCount(size int64) int { p := s.partSize(size); return int((size + p - 1) / p) }

// file is entry i's object; s.mu is held.
func (s *objects) file(i int) *object {
	f := s.files[i]
	if f == nil {
		f = newObject(s.object(s.m.Entries[i]))
		s.files[i] = f
	}
	return f
}

// parts are the parts the store confirmed, and of those that are still here
// the chunks that verify; whole ones go on their way.
func (s *objects) parts() ([]Part, error) {
	here := map[int][]int{}
	es, err := fs.ReadDir(s.sr.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		var i, n int
		if rest, ok := strings.CutPrefix(e.Name(), partPrefix); ok {
			if _, err := fmt.Sscanf(rest, "%d-%d", &i, &n); err == nil {
				here[i] = append(here[i], n)
			}
		}
	}
	var out []Part
	for i, e := range s.m.Entries {
		s.mu.Lock()
		f := s.files[i]
		s.mu.Unlock()
		if e.Dir || f == nil && here[i] == nil {
			continue
		}
		have := map[int]*localPart{}
		if f != nil {
			for n := range f.tags {
				_, size := s.span(e.Size, n)
				have[n] = &localPart{got: slices.Repeat([]bool{true}, int(chunks(size)))}
			}
		}
		for _, n := range here[i] {
			if have[n] != nil { // noted, and the process ended before it was deleted
				_ = s.sr.Remove(partName(i, n))
				continue
			}
			if n > s.partCount(e.Size) || n < 1 {
				continue
			}
			lp, err := s.verified(i, n)
			if err != nil {
				return nil, err
			}
			if lp.n > 0 {
				have[n] = lp
			}
		}
		var runs [][2]int64
		for n := range s.partCount(e.Size) {
			lp := have[n+1]
			if lp == nil {
				continue
			}
			off, _ := s.span(e.Size, n+1)
			for k, g := range lp.got {
				if c := off/maxData + int64(k); g && len(runs) > 0 && runs[len(runs)-1][1] == c {
					runs[len(runs)-1][1]++
				} else if g {
					runs = append(runs, [2]int64{c, c + 1})
				}
			}
			if lp.n > 0 {
				s.mu.Lock()
				s.file(i).local[n+1] = lp
				if lp.n == len(lp.got) {
					s.ship(i, n+1, lp)
				}
				s.mu.Unlock()
			}
		}
		if len(runs) > 0 {
			out = append(out, Part{Index: i, Have: runs})
		}
	}
	return out, nil
}

// verified is part n of entry i as it is here: its chunks that verify.
func (s *objects) verified(i, n int) (*localPart, error) {
	e := s.m.Entries[i]
	off, size := s.span(e.Size, n)
	lp := &localPart{got: make([]bool, chunks(size))}
	f, err := s.sr.Open(partName(i, n))
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	check := s.checks(i)
	buf := make([]byte, maxData)
	for k := range lp.got {
		p := buf[:min(maxData, size-int64(k)*maxData)]
		if m, err := f.ReadAt(p, int64(k)*maxData); m < len(p) {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if check(p, off+int64(k)*maxData) {
			lp.got[k] = true
			lp.n++
		}
	}
	return lp, nil
}

// checks checks entry i's chunks by the tree on the disk.
func (s *objects) checks(i int) func(p []byte, off int64) bool {
	e := s.m.Entries[i]
	t := verified.Tree{Root: root(e), Size: e.Size}
	if oneChunk(e.Size) {
		t.Outboard = binary.LittleEndian.AppendUint64(nil, uint64(e.Size)) // #nosec G115 -- checkManifest bounds the size
		return t.Chunk
	}
	return func(p []byte, off int64) bool {
		s.mu.Lock()
		f := s.file(i)
		if f.tree == nil {
			f.tree, _ = s.sr.Open(treeName(i))
		}
		nodes := f.tree
		s.mu.Unlock()
		return nodes != nil && t.ChunkFrom(nodes, p, off)
	}
}

// open takes no sender that keeps nothing of what is held: it was asked for
// what is missing alone.
func (s *objects) open(i int, kept bool) (chunkFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.files[i]; !kept && f != nil && len(f.tags)+len(f.local) > 0 {
		return nil, fmt.Errorf("%w: %q from its start, and a part of it was not asked", ErrProtocol, s.m.Entries[i].Path)
	}
	return &objectFile{s: s, i: i, e: s.m.Entries[i]}, nil
}

// objectFile is a chunkFile of an entry on its way into the store.
type objectFile struct {
	s *objects
	i int
	e Entry
}

// tree keeps the tree on the disk, the bytes of the session that is ahead.
func (o *objectFile) tree(p []byte, at int) error {
	if at == 0 && (len(p) < 8 || binary.LittleEndian.Uint64(p) != uint64(o.e.Size)) { // #nosec G115 -- checkManifest bounds the size
		return fmt.Errorf("%w: a tree of another size for %q", ErrProtocol, o.e.Path)
	}
	if oneChunk(o.e.Size) {
		return nil
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	f := o.s.file(o.i)
	if at+len(p) <= f.treeAt {
		return nil
	}
	w, err := o.s.sr.OpenFile(treeName(o.i), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = w.WriteAt(p, int64(at))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		f.treeAt = at + len(p)
	}
	return err
}

func (o *objectFile) checker() func(p []byte, off int64) bool { return o.s.checks(o.i) }

func (o *objectFile) write(p []byte, off int64) error {
	s := o.s
	ps := s.partSize(o.e.Size)
	n := int(off/ps) + 1
	first, size := s.span(o.e.Size, n)
	k := (off - first) / maxData
	s.mu.Lock()
	for s.err == nil && s.waiting >= storeWaiting {
		change := s.change
		s.mu.Unlock()
		select {
		case <-change:
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
		s.mu.Lock()
	}
	f := s.file(o.i)
	lp := f.local[n]
	in := f.tags[n] != "" || lp != nil && (lp.whole || lp.got[k])
	err := s.err
	s.mu.Unlock()
	if err != nil || in {
		return err
	}
	w, err := s.sr.OpenFile(partName(o.i, n), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = w.WriteAt(p, off-first)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lp = f.local[n]; lp == nil {
		if f.tags[n] != "" { // another session's, confirmed meanwhile
			return nil
		}
		lp = &localPart{got: make([]bool, chunks(size))}
		f.local[n] = lp
	}
	if !lp.got[k] {
		lp.got[k] = true
		if lp.n++; lp.n == len(lp.got) {
			s.ship(o.i, n, lp)
		}
	}
	return nil
}

func (o *objectFile) end() error   { return nil } // the commit waits for the store
func (o *objectFile) close() error { return nil }

// ship sends part n of entry i on its way; s.mu is held.
func (s *objects) ship(i, n int, lp *localPart) {
	lp.whole = true
	s.waiting++
	s.sends.Go(func() {
		var err error
		select {
		case s.slots <- struct{}{}:
			err = s.send(i, n)
			<-s.slots
		case <-s.ctx.Done():
			err = s.ctx.Err()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.waiting--
		if err != nil && s.err == nil {
			s.err = err
		}
		close(s.change)
		s.change = make(chan struct{})
	})
}

// send sends part n of entry i and, once the store confirmed it, notes it and
// deletes it here, in this order (spec Send, Note). The part is read twice:
// every chunk is verified again, for the disk may have changed it, and its
// SHA-256 taken, by which the store refuses any other bytes.
func (s *objects) send(i, n int) error {
	s.mu.Lock()
	f := s.file(i)
	s.mu.Unlock()
	upload, err := s.begin(i, f)
	if err != nil {
		return err
	}
	b, err := s.sr.Open(partName(i, n))
	if err != nil {
		return err
	}
	defer b.Close() //nolint:errcheck
	e := s.m.Entries[i]
	off, size := s.span(e.Size, n)
	sum, check, buf := sha256.New(), s.checks(i), make([]byte, maxData)
	for at := int64(0); at < size; at += maxData {
		p := buf[:min(maxData, size-at)]
		if _, err := b.ReadAt(p, at); err != nil {
			return err
		}
		if !check(p, off+at) {
			_ = s.sr.Remove(partName(i, n))
			return fmt.Errorf("%q: what is staged is %w: written after it was verified (%w)", e.Path, ErrUnverified, errAgain)
		}
		sum.Write(p)
	}
	tag, err := s.o.Part(s.ctx, f.name, upload, n, b, size, [32]byte(sum.Sum(nil)))
	if err != nil {
		return s.failed(i, err)
	}
	if err := s.note(note{I: i, N: n, Tag: tag}); err != nil {
		return err
	}
	s.mu.Lock()
	f.tags[n] = tag
	delete(f.local, n)
	s.mu.Unlock()
	_ = b.Close()
	_ = s.sr.Remove(partName(i, n))
	return nil
}

// failed is err, a request's for entry i, as the receive ends with it.
func (s *objects) failed(i int, err error) error {
	switch {
	case s.ctx.Err() != nil:
		return s.ctx.Err()
	case errors.Is(err, ErrNoUpload): // spec Lost
		// Not void yet: another part of it on its way would begin an upload
		// that nobody notes, or miss its file here (shut).
		s.mu.Lock()
		s.lost[i] = true
		s.mu.Unlock()
		return fmt.Errorf("%w: %w", errAgain, err)
	}
	return &StorageError{err}
}

// begin is entry i's upload, begun by the first of its parts: the journal
// says that one is, then what it is.
func (s *objects) begin(i int, f *object) (string, error) {
	select {
	case f.begin <- struct{}{}:
		defer func() { <-f.begin }()
	case <-s.ctx.Done():
		return "", s.ctx.Err()
	}
	if f.upload != "" {
		return f.upload, nil
	}
	if f.begun != nil { // the next receive aborts what there is first (start)
		return "", f.begun
	}
	if err := s.note(note{I: i, Begin: f.name}); err != nil {
		return "", err
	}
	up, err := s.o.Begin(s.ctx, f.name)
	if err != nil {
		f.begun = s.failed(i, err)
		return "", f.begun
	}
	if err := s.note(note{I: i, Upload: up}); err != nil {
		f.begun = err
		return "", err
	}
	f.upload = up
	return up, nil
}

func (s *objects) check(int) error { return nil } // the commit waits for the store

// room: only the parts under way are here.
func (s *objects) room(need int64) (takes, free int64, full bool) {
	p := s.base
	for _, e := range s.m.Entries {
		p = max(p, s.partSize(e.Size))
	}
	return s.receiver.room(min(need, 2*storeWaiting*p))
}

func (s *objects) halt() { s.cancel() }

// shut ends the receive's hold of its stage, once nothing writes there.
func (s *objects) shut() {
	if s.gone {
		return
	}
	s.gone = true
	s.cancel()
	s.sends.Wait()
	for i := range s.lost { // a note that fails, or a process that ends here: the next receive finds it lost again
		_ = s.void(i)
	}
	for _, f := range s.files {
		if f.tree != nil {
			_ = f.tree.Close()
		}
	}
	if s.journal != nil {
		_ = s.journal.Close()
	}
	s.receiver.shut()
}

// commit waits until the store confirmed every part, then makes the objects
// (spec Place, Complete, See). From the journal's Place line on, whoever
// takes the stage next makes those that are missing.
func (s *objects) commit() error {
	if !s.finishing {
		if err := s.drain(); err != nil {
			return err
		}
	}
	if err := s.mayLand(); err != nil {
		return err
	}
	if !s.finishing {
		if err := s.note(note{Place: true, From: s.set.Note}); err != nil {
			return err
		}
		s.placing, s.from = true, s.set.Note
	}
	// Once files appear, the receive's end stops nothing.
	ctx := context.WithoutCancel(s.ctx)
	files := make([]Stored, len(s.m.Entries))
	if err := s.each(placeAtOnce, func(i int, e Entry) (err error) {
		files[i], err = s.place(ctx, i, e)
		return err
	}); err != nil {
		return err
	}
	if s.set.Stored != nil {
		files = slices.DeleteFunc(files, func(f Stored) bool { return f.Name == "" })
		s.set.Stored(s.into, files)
	}
	return nil
}

func (s *objects) drain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.err == nil && s.waiting > 0 {
		change := s.change
		s.mu.Unlock()
		select {
		case <-change:
			s.mu.Lock()
		case <-s.ctx.Done():
			s.mu.Lock()
		}
		if s.ctx.Err() != nil {
			break
		}
	}
	if err := context.Cause(s.ctx); errors.As(err, new(*Refusal)) {
		return err
	} else if err != nil { // the receive was stopped, which is no answer
		return fmt.Errorf("%w: %w", errAgain, err)
	}
	if s.err != nil {
		return s.err
	}
	for i, e := range s.m.Entries {
		if !e.Dir && e.Size > 0 && len(s.file(i).tags) != s.partCount(e.Size) {
			return fmt.Errorf("%q: %d of %d parts are in the store", e.Path, len(s.file(i).tags), s.partCount(e.Size))
		}
	}
	return nil
}

// place makes entry i's object and looks that it is there with its size. An
// upload that the store does not know was completed by an earlier try, or
// dropped: the object tells.
func (s *objects) place(ctx context.Context, i int, e Entry) (Stored, error) {
	st := Stored{Index: i, Name: s.object(e)}
	if e.Size == 0 {
		if err := s.o.Empty(ctx, st.Name); err != nil {
			return st, &StorageError{err}
		}
	} else {
		s.mu.Lock()
		f := s.file(i)
		s.mu.Unlock()
		tags := make([]string, s.partCount(e.Size))
		for n := range tags {
			tags[n] = f.tags[n+1]
		}
		if err := s.o.Complete(ctx, st.Name, f.upload, tags); err != nil && !errors.Is(err, ErrNoUpload) {
			return st, &StorageError{err}
		}
	}
	size, tag, err := s.o.Stat(ctx, st.Name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && size != e.Size {
		if err := s.void(i); err != nil {
			return st, err
		}
		return st, fmt.Errorf("%w: the store does not have %q", errAgain, st.Name)
	}
	if err != nil {
		return st, &StorageError{err}
	}
	st.Tag = tag
	if !oneChunk(e.Size) {
		st.Tree = s.root.Name() + string(os.PathSeparator) + s.stage + string(os.PathSeparator) + treeName(i)
	}
	return st, nil
}

// noted also lets go of the stage: the answer that follows can wait 15 s for
// the sender's end, and the same files may come again meanwhile.
func (s *objects) noted() {
	if s.placing && !s.listed {
		s.listed = s.note(note{Listed: true}) == nil
	}
	s.shut()
}

// TendObjects looks after what receives into o left in dir, when none of them
// runs (one that does is left alone): a transfer whose objects were being made
// is finished, with finish's Receiving for its folder and note (its Manifest,
// Landing, Stored and Committed; nil: left as it is), and one that nobody went on with
// for StageLife, or all with every, is given up: its uploads are aborted, then
// its stage is removed (spec Sweep). What fails is there for the next call.
func TendObjects(ctx context.Context, dir string, o Objects, every bool, finish func(into, from string) Receiving) error {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	es, err := fs.ReadDir(root.FS(), ".")
	_ = root.Close()
	var errs error
	for _, e := range es {
		if e.IsDir() && strings.HasPrefix(e.Name(), StagePrefix) {
			errs = errors.Join(errs, tend(ctx, dir, e.Name(), o, every, finish))
		}
	}
	return errors.Join(err, errs)
}

func tend(ctx context.Context, dir, stage string, o Objects, every bool, finish func(into, from string) Receiving) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	s, err := openObjects(ctx, &receiver{root: root, stage: stage}, Receiving{Objects: o})
	if err != nil {
		if errors.As(err, new(*StageBusyError)) || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer s.shut()
	if s.placing && !s.listed && !every && finish != nil {
		b, err := s.sr.ReadFile(offerName)
		if err == nil {
			err = json.NewDecoder(bytes.NewReader(b)).Decode(&s.m)
		}
		if err == nil {
			s.tops, err = checkManifest(s.m)
		}
		if err != nil {
			return err
		}
		set := finish(s.into, s.from)
		if set.Manifest != nil {
			set.Manifest(s.m)
		}
		s.set.Stored, s.landing, s.finishing = set.Stored, set.Landing, true
		defer s.letGo()
		if err := s.commit(); err != nil {
			return err
		}
		if set.Committed != nil {
			set.Committed(&Answer{OK: true, Files: countFiles(s.m), Bytes: countBytes(s.m)}, s.tops)
		}
		s.noted()
		return nil
	}
	if !every {
		fi, err := s.journal.Stat()
		if err != nil || time.Since(fi.ModTime()) < StageLife {
			return err
		}
	}
	if !s.listed {
		for _, f := range s.files {
			if err := s.abort(ctx, f); err != nil {
				return err
			}
		}
	}
	_ = s.journal.Close()
	_ = s.sr.Close()
	lk := s.lk
	s.sr, s.lk, s.journal = nil, nil, nil
	return removeStage(s.root, stage, lk)
}
