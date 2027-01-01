// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// Source is what a sender serves: the manifest of its entries and where
// each file entry is read from.
type Source struct {
	Manifest Manifest
	files    map[int]File          // entry index -> the file
	trees    map[int]verified.Tree // entry index -> its tree
}

// File is a file a Source sends: one on disk (NewSource) or one an app
// opens by other means, such as an Android content:// URI read through
// its descriptor (NewSourceFiles).
type File interface {
	// ID is the file's stable identity: its absolute path, its content://
	// URI.
	ID() string
	// Stat is its size and mtime (Unix nanoseconds; 0 when not known). A
	// file whose size or mtime is no longer the offered one is refused
	// (ErrChanged).
	Stat() (size, mtime int64, err error)
	// Open opens it for reading; the Source closes it.
	Open() (FileReader, error)
}

// TreeFile is a File whose hash tree is known: it is not read to be hashed.
// Whatever it says, no receiver keeps a byte that is not the tree's.
type TreeFile interface {
	File
	// Tree is its tree; false: read the file.
	Tree() (verified.Tree, bool)
}

// FileReader is an opened File (an *os.File is one).
type FileReader interface {
	io.ReaderAt
	io.Closer
}

// Item is one entry of a Source made by NewSourceFiles.
type Item struct {
	// Path is its name in the offer, slash-separated and relative
	// ("album/a.jpg"); the receiver makes the directories it names.
	Path string
	// Mode is its permission bits (0: the owner's read and write only).
	Mode uint32
	// File is read for a file entry; nil: a directory.
	File File
}

// NewSource walks paths (each sent under its base name) into a Source.
// Only regular files and directories are sent; anything else, a name that
// is not UTF-8, or two paths with one base name, is refused before
// anything is served.
func NewSource(paths []string) (*Source, error) {
	var items []Item
	seen := map[string]bool{}
	for _, p := range paths {
		p = filepath.Clean(p)
		base := filepath.Base(p)
		if base == "." || base == ".." || base == string(filepath.Separator) {
			return nil, fmt.Errorf("%s: name a file or directory", p)
		}
		if seen[base] {
			return nil, fmt.Errorf("two sources named %q", base)
		}
		seen[base] = true
		parent := filepath.Dir(p)
		err := filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() && !d.IsDir() {
				return fmt.Errorf("%s: only files and directories are sent", q)
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(parent, q)
			if err != nil {
				return err
			}
			it := Item{Path: filepath.ToSlash(rel), Mode: uint32(fi.Mode().Perm())}
			if !d.IsDir() {
				abs, err := filepath.Abs(q)
				if err != nil {
					return err
				}
				it.File = PathFile(abs)
			}
			items = append(items, it)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return NewSourceFiles(items, "")
}

// NewSourceFiles makes a Source of items, in order, hashing each file. A
// name that is not relative, not UTF-8 (nameSent), or offered twice, is
// refused before anything is served. cache, when not "", is a directory (made if
// missing) whose file keeps each file's tree by its ID, size and mtime:
// a file unchanged since a run that hashed it is not read again (one
// whose mtime is not known always is; a tree no run used for StageLife
// is dropped).
func NewSourceFiles(items []Item, cache string) (*Source, error) {
	s := &Source{Manifest: Manifest{Version: Version}, files: map[int]File{}, trees: map[int]verified.Tree{}}
	var tc *treeCache
	if cache != "" {
		tc = openCache(cache)
		defer tc.save()
	}
	for _, it := range items { // before any file is read
		if err := nameSent(it.Path); err != nil {
			return nil, err
		}
	}
	for _, it := range items {
		e := Entry{Path: it.Path, Dir: it.File == nil, Mode: it.Mode}
		if !e.Dir {
			var err error
			if e.Size, e.MTime, err = it.File.Stat(); err != nil {
				return nil, err
			}
			t, ok := verified.Tree{}, false
			tf, has := it.File.(TreeFile)
			if has {
				t, ok = tf.Tree()
				ok = ok && t.Size == e.Size && t.Valid()
			}
			if !ok && tc != nil {
				t, ok = tc.get(it.File.ID(), e.Size, e.MTime)
			}
			if !ok {
				if t, err = fileTree(it.File, e); err != nil {
					return nil, err
				}
				if tc != nil {
					tc.put(it.File.ID(), t, e.MTime)
				}
			}
			e.BLAKE3 = hex.EncodeToString(t.Root[:])
			s.files[len(s.Manifest.Entries)] = it.File
			s.trees[len(s.Manifest.Entries)] = t
		}
		s.Manifest.Entries = append(s.Manifest.Entries, e)
	}
	if _, err := checkManifest(s.Manifest); err != nil {
		return nil, err
	}
	return s, nil
}

// PathFile is a File on disk, named by its absolute path (its ID).
type PathFile string

func (p PathFile) ID() string { return string(p) }

func (p PathFile) Stat() (size, mtime int64, err error) {
	fi, err := os.Stat(string(p))
	if err != nil {
		return 0, 0, err
	}
	return fi.Size(), fi.ModTime().UnixNano(), nil
}

func (p PathFile) Open() (FileReader, error) {
	return os.Open(string(p)) // #nosec G304 -- a file the user offered
}

// fileTree is the tree of file f, refused when it is not e's size and
// mtime after the read.
func fileTree(f File, e Entry) (verified.Tree, error) {
	r, err := f.Open()
	if err != nil {
		return verified.Tree{}, err
	}
	defer r.Close() //nolint:errcheck
	t, err := verified.New(r, e.Size)
	if err == nil {
		err = unchanged(f, r, e)
	}
	return t, err
}

// Files and Bytes count the source's file entries and their bytes.
func (s *Source) Files() (n int, bytes int64) {
	for _, e := range s.Manifest.Entries {
		if !e.Dir {
			n++
			bytes += e.Size
		}
	}
	return n, bytes
}

// Open opens the file of entry i of the Manifest, for a caller that sends it by
// other means than a session of xfer; nil: a directory.
func (s *Source) Open(i int) (FileReader, error) {
	f := s.files[i]
	if f == nil {
		return nil, nil
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	if err := unchanged(f, r, s.Manifest.Entries[i]); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

// Serving reports a session's progress; a nil func: none.
type Serving struct {
	// Delivered gets the offer's file bytes the receiver holds: verified
	// and written to its files (not yet synced), as the receiver itself
	// tells them inside the session (its want, then its echoes while it
	// receives; spec Delivered.tla). The count is the whole receive's, not
	// this session's: it starts at what a resume held, never goes back in
	// one session, and reaches the offer's bytes with the final OK answer,
	// not before the receiver committed. A sender serving several sessions
	// of one receive shows the largest. It is what a sender shows: the
	// bytes written to a session sit in buffers the receiver has not read.
	// It is called from the session's reader, not beside File, and never
	// after the session's serve returned.
	Delivered func(n int64)
	// File gets the file bytes of each data frame written to the
	// session, with their entry's index in the manifest.
	File func(index int, n int64)
	// Asked runs once everything the session was asked for has gone, before
	// the word that says so: from then on, until the answer, the receiver
	// may commit, and a session that ends without its answer leaves the
	// sender not knowing (spec CopyEnd.tla Last). nil: none.
	Asked func()
	// Asking, when set, gets the claim of the receiver's want ("": it sent
	// none) before a byte goes, and may refuse the session: the receiver is
	// told, and the serve returns that answer and the *Refusal.
	Asking func(claim string) *Refusal
	// Leave is asked before each chunk, with the bytes of the session's set
	// that have not gone, this chunk's too. True ends the serve there with
	// ErrMoved, between two frames: all that went is whole, and the rest is
	// for another session, on a path the caller found better. It is not asked
	// once the last chunk went: a session that has it all waits for its
	// answer. It may hold the chunk back, until over is closed at the latest:
	// the receiver answered, or the session ended. nil: none.
	Leave func(left int64, over <-chan struct{}) bool
}

// Serve sends s over one session and returns the receiver's answer.
// sent counts the file bytes written to the session (a resume sends less).
func (s *Source) Serve(rw io.ReadWriter) (a Answer, sent int64, err error) {
	return s.ServeWith(rw, Serving{})
}

// ServeWith is Serve reporting its progress to o.
func (s *Source) ServeWith(rw io.ReadWriter, o Serving) (a Answer, sent int64, err error) {
	return s.ServeContext(context.Background(), rw, o)
}

// ErrCancelled is a send its sender cancelled (ServeContext); the
// receiver keeps what it verified, and a send of the same offer resumes.
var ErrCancelled = errors.New("the sender cancelled the send: send it again to resume")

// ServeContext is ServeWith ended when ctx is done: before the next data
// frame, the receiver is told (ErrCancelled, which the receive returns
// as both it and ErrRefused, its stage kept) and the error is ctx's, wrapped in
// ErrCancelled; rw stays open. A session waiting on the receiver ends
// at its next frame: close rw to end it at once.
//
// A file that is not the offered one any more (changed, deleted, not
// readable) ends the send: the receiver is told which (its receive
// returns an ErrRefused that is ErrChanged too), and ServeContext returns
// ErrChanged once the receiver ended the session, or toldWait passed, and
// the word it sent (a.Changed set; not when the receiver had left before
// it: serve its next session, which is told). Every later session of s
// ends the same way: make a new Source.
//
// A File whose error is ErrUnread is still the offered one: the receiver is
// told to try again later (RefusedUnread) and keeps what it verified,
// ServeContext returns the error as above, and a later session of s goes on.
//
// While it sends, a reader of its own takes the receiver's frames off rw
// (its echoes, then its answer: spec Delivered.tla ReadEcho), so the
// receiver's writes never wait for the sender's: rw's Read and Write
// run at the same time. It reads nothing past the answer; when
// ServeContext returns an error before the answer, the reader ends once
// rw is closed, and tells o nothing more.
func (s *Source) ServeContext(ctx context.Context, rw io.ReadWriter, o Serving) (a Answer, sent int64, err error) {
	c := newConn(rw)
	more, err := s.writeManifest(c)
	if err != nil {
		return a, 0, err
	}
	if err := c.flush(); err != nil {
		return a, 0, err
	}
	w, err := s.readWant(c, more)
	var an answered
	if errors.As(err, &an) { // refused before anything was sent, or a committed receive telling again (Retell)
		return an.a, 0, nil
	}
	if err != nil {
		return a, 0, err
	}
	if o.Asking != nil {
		if why := o.Asking(w.Claim); why != nil {
			a = Answer{Message: why.Message, Refused: why.Word}
			if err := c.writeJSON(frameAnswer, a); err != nil {
				return a, 0, err
			}
			return a, 0, cmp.Or[error](c.flush(), why)
		}
	}
	_, total := s.Files()
	top := min(w.Held, total)
	// told tells o a count unless the serve returned (the reader may
	// outlive it, until rw is closed).
	var telling sync.Mutex
	returned := false
	told := func(n int64) {
		telling.Lock()
		defer telling.Unlock()
		if o.Delivered != nil && !returned {
			o.Delivered(n)
		}
	}
	defer func() {
		telling.Lock()
		returned = true
		telling.Unlock()
	}()
	told(top)
	type reply struct {
		a   Answer
		err error
	}
	answer := make(chan reply, 1)
	// over ends the sending where it is: the receiver's refusal, or its end
	// without an answer. A relay may take what is written after that end, and
	// bring it to nobody.
	var over atomic.Pointer[reply]
	ended := make(chan struct{}) // over, or the answer came
	go func() {
		defer close(ended)
		for {
			t, p, err := c.read(nil)
			switch {
			case err != nil:
				r := reply{err: noEOF(err)}
				over.Store(&r)
				answer <- r
				return
			case t == frameAnswer:
				var r reply
				r.err = json.Unmarshal(p, &r.a)
				if r.err == nil && !r.a.OK && !r.a.Part {
					over.Store(&r)
				}
				answer <- r
				return
			case t != frameHave || len(p) != 8:
				answer <- reply{err: fmt.Errorf("%w: frame %q, want the receiver's answer", ErrProtocol, t)}
				return
			}
			// A count over the offer's bytes is the peer's error; one not
			// above the last tells nothing new.
			n := binary.BigEndian.Uint64(p)
			if n > uint64(total) { // #nosec G115 -- total >= 0
				answer <- reply{err: fmt.Errorf("%w: the receiver holds %d of %d bytes", ErrProtocol, n, total)}
				return
			}
			if int64(n) > top { // #nosec G115 -- n <= total
				top = int64(n) // #nosec G115 -- n <= total
				told(top)
			}
		}
	}()
	// tell tells the receiver which file is not the offered one any more, or
	// that none can be read now (err, when it is that), and waits until the receiver ended the
	// session: what the caller ends next (its listener, a share's box)
	// would overtake the word on a slow path. It returns what the receiver
	// was told; nothing when it had left before.
	tell := func(err error) (told Answer) {
		var word Answer
		if ch, ok := errors.AsType[changed](err); ok {
			word = Answer{Changed: ch.path, Message: ch.toReceiver()}
		} else if errors.Is(err, ErrUnread) {
			word = Answer{Refused: RefusedUnread, Message: "the machine that has these files cannot read them at the moment: try again later"}
		} else {
			return told
		}
		select {
		case <-answer: // the reader ended: nobody is there
			return told
		default:
		}
		if c.writeJSON(frameAnswer, word) != nil || c.flush() != nil {
			return told
		}
		select {
		case <-answer:
		case <-ctx.Done():
		case <-time.After(toldWait):
		}
		return word
	}
	parts := map[int]Part{}
	for _, p := range w.Parts {
		parts[p.Index] = p
	}
	var leave func(chunk int64) bool // whether to end before the next chunk, of so many bytes
	if o.Leave != nil {
		left := int64(0)
		for i, e := range s.Manifest.Entries {
			for _, r := range asked(e, parts[i]) {
				left += min(r[1]*maxData, e.Size) - r[0]*maxData
			}
		}
		leave = func(chunk int64) bool { left -= chunk; return o.Leave(left+chunk, ended) }
	}
	buf := make([]byte, 5+maxData) // a data frame: its header, then a chunk
	for i, e := range s.Manifest.Entries {
		if e.Dir {
			continue
		}
		n, err := s.sendFile(ctx, c, i, e, parts[i], buf, o, leave, func() bool { return over.Load() != nil })
		sent += n
		if r := over.Load(); r != nil && (r.err == nil || errors.Is(err, errOver)) {
			return r.a, sent, r.err
		}
		if err != nil {
			return tell(err), sent, err
		}
	}
	if err := s.recheck(); err != nil {
		return tell(err), sent, err
	}
	if o.Asked != nil {
		o.Asked()
	}
	if err := c.write(frameDone, nil); err != nil {
		return a, sent, err
	}
	if err := c.flush(); err != nil {
		return a, sent, err
	}
	r := <-answer
	// Done only on the answer: the receiver verified, synced and renamed.
	if r.err == nil && r.a.OK && !r.a.Part {
		told(total)
	}
	return r.a, sent, r.err
}

// readWant reads the receiver's want, its frames' parts in one, sending
// the manifest's entries first on its go (more). An answer in its place
// (refused before anything was sent, a committed receive telling again:
// Retell) is returned as the error, answered. The want is held whole, so
// the offer bounds it: a frame that is not the last names a part, and the
// parts and their runs are no more than the offer's entries and chunks
// (TestSenderBoundsTheWant), counted as they are read
// (TestWantOverTheOfferIsNotHeld). Every part is of a file of the offer, named
// once, its runs valid (TestWantOfWrongPiecesIsRefused).
func (s *Source) readWant(c *conn, more bool) (*want, error) {
	var w want
	l := partList{es: s.Manifest.Entries, named: map[int]bool{}} // every frame's
	for _, e := range s.Manifest.Entries {
		l.runs += chunks(e.Size)
	}
	for first := true; first || w.More; {
		t, p, err := c.read(nil)
		switch {
		case err != nil:
			return nil, noEOF(err)
		case t == frameAnswer && first:
			var a Answer
			if err := json.Unmarshal(p, &a); err != nil {
				return nil, err
			}
			return nil, answered{a}
		case t == frameGo && first && more:
			if err := s.writeEntries(c); err != nil {
				return nil, err
			}
			if err := c.flush(); err != nil {
				return nil, err
			}
			more = false
			continue
		case t != frameWant || (first && more):
			return nil, fmt.Errorf("%w: frame %q, want the receiver's want", ErrProtocol, t)
		}
		f := readWant{Parts: l}
		if err := json.Unmarshal(p, &f); err != nil {
			return nil, fmt.Errorf("%w: want: %v", ErrProtocol, err)
		}
		if l = f.Parts; f.More && len(l.ps) == 0 {
			return nil, fmt.Errorf("%w: want: %v", ErrProtocol, errWant)
		}
		f.want.Parts = l.ps
		if !first {
			w.Parts, w.More = append(w.Parts, l.ps...), f.More
			continue
		}
		first, w = false, f.want
		if w.Version != Version {
			// told, not only closed: a receiver of another version may end
			// at once on the frame it does not expect, a protocol error (no retries)
			err := fmt.Errorf("%w: want: version %d, this sender speaks %d: update the older end (nfltr update)", ErrProtocol, w.Version, Version)
			_ = c.writeJSON(frameAnswer, Answer{Message: err.Error()})
			_ = c.flush()
			return nil, err
		}
	}
	return &w, nil
}

// partList is a want frame's parts, read one at a time: each of a file of es
// that is not named yet, and none of more than runs runs, the offer's chunks.
type partList struct {
	ps    []Part
	es    []Entry
	named map[int]bool
	runs  int64
}

// readWant is a want frame as a sender reads it.
type readWant struct {
	want
	Parts partList `json:"parts"`
}

var (
	errWant  = errors.New("it names more than the offer")
	errParts = errors.New("a part is not of the offer's files and their chunks, in order")
)

func (l *partList) UnmarshalJSON(b []byte) error {
	l.ps = nil
	return eachOf(b, func(d *json.Decoder) error {
		p := struct {
			Index int     `json:"i"`
			Have  runList `json:"have"`
		}{Have: runList{max: l.runs}}
		if err := d.Decode(&p); err != nil {
			return err
		}
		if p.Index < 0 || p.Index >= len(l.es) || l.named[p.Index] || !validRuns(p.Have.rs, chunks(l.es[p.Index].Size)) {
			return errParts
		}
		l.named[p.Index] = true
		l.ps = append(l.ps, Part{Index: p.Index, Have: p.Have.rs})
		return nil
	})
}

// runList is a part's runs, read one at a time and at most max of them.
type runList struct {
	rs  [][2]int64
	max int64
}

func (l *runList) UnmarshalJSON(b []byte) error {
	l.rs = nil
	return eachOf(b, func(d *json.Decoder) error {
		if int64(len(l.rs)) == l.max {
			return errWant
		}
		var r [2]int64
		if err := d.Decode(&r); err != nil {
			return err
		}
		l.rs = append(l.rs, r)
		return nil
	})
}

// answered is the receiver's answer read in place of its want.
type answered struct{ a Answer }

func (e answered) Error() string { return "answered: " + e.a.Message }

// asked is the runs of e's chunks a want's part p asks for: all but the
// receiver's own.
func asked(e Entry, p Part) [][2]int64 {
	if e.Dir {
		return nil
	}
	return need(p.Have, chunks(e.Size))
}

// errOver is sendFile's end when over says so.
var errOver = errors.New("the receiver ended the session")

// sendFile sends entry i: its start, its tree, every chunk outside the
// part's runs (the receiver verified them; spec Open), then its end. The receiver verifies each chunk
// against the manifest's root (spec Send, Bad). The
// tree goes out with the data, each chunk after the tree's prefix that
// verifies it (treeAhead chunks' at a time) and the rest after the last
// chunk, so a session's first chunk does not wait for the whole tree
// (every session sends it: on a slow relay K trees delayed the first
// byte by seconds).
func (s *Source) sendFile(ctx context.Context, c *conn, i int, e Entry, p Part, buf []byte, o Serving, leave func(int64) bool, over func() bool) (int64, error) {
	file := s.files[i]
	f, err := file.Open()
	if err != nil {
		return 0, unreadable(e, err)
	}
	defer f.Close() //nolint:errcheck
	if err := unchanged(file, f, e); err != nil {
		return 0, err
	}
	kept := len(p.Have) > 0
	if err := c.writeJSON(frameStart, start{Index: i, Kept: kept}); err != nil {
		return 0, err
	}
	ob, sentTree := s.trees[i].Outboard, 0
	// sendTree sends the tree up to to; the data frames go out one write
	// each, header and chunk read in place, past the emptied buffer: no
	// copy.
	sendTree := func(to int) error {
		for ; sentTree < to; sentTree += min(to-sentTree, maxData) {
			if err := c.write(frameTree, ob[sentTree:sentTree+min(to-sentTree, maxData)]); err != nil {
				return err
			}
		}
		return c.flush()
	}
	var n int64
	for _, r := range asked(e, p) {
		off, end := r[0]*maxData, min(r[1]*maxData, e.Size)
		rd := readFile(e, io.NewSectionReader(f, off, end-off))
		for ; off < end; off += maxData {
			if leave != nil && leave(min(maxData, end-off)) {
				return n, ErrMoved
			}
			if k := off / maxData; treeNeedHook(e.Size, k) > sentTree {
				if err := sendTree(treeNeedHook(e.Size, min(k+treeAhead, chunks(e.Size)-1))); err != nil {
					return n, err
				}
			}
			if err := ctx.Err(); err != nil {
				_ = c.writeJSON(frameAnswer, Answer{Message: ErrCancelled.Error()})
				_ = c.flush()
				return n, fmt.Errorf("%w: %w", ErrCancelled, err)
			}
			if over() {
				return n, errOver
			}
			k, err := io.ReadFull(rd, buf[5:5+min(maxData, end-off)])
			if err != nil {
				return n, unreadable(e, err)
			}
			// before it goes out: a receiver that finds another file's chunk
			// leaves the session, and is not there to be told
			if err := unchanged(file, f, e); err != nil {
				return n, err
			}
			if err := c.writeFrame(frameData, buf[:5+k]); err != nil {
				return n, err
			}
			n += int64(k)
			if o.File != nil {
				o.File(i, int64(k))
			}
		}
	}
	if err := sendTree(len(ob)); err != nil {
		return n, err
	}
	if err := unchanged(file, f, e); err != nil {
		return n, err
	}
	return n, c.writeJSON(frameEnd, end{Index: i})
}

// ErrChanged is a source file that changed since it was offered, or
// while it was sent; also one deleted since, or that cannot be read any
// more.
var ErrChanged = errors.New("changed since it was offered: send it again")

// ErrUnread is what a File's error wraps when the file is as it was offered and
// cannot be read now: a store that does not answer. NewSourceFiles returns it
// too.
var ErrUnread = errors.New("the files cannot be read at the moment")

// RefusedUnread is the word (Answer.Refused) for a receiver whose sender met
// ErrUnread.
const RefusedUnread = "unread"

// unreadable is err, of a read of e's file: ErrUnread, or a changed.
func unreadable(e Entry, err error) error {
	if errors.Is(err, ErrUnread) {
		return fmt.Errorf("%s: %w", e.Path, err)
	}
	return changed{e.Path, err}
}

// toldWait bounds a sender's wait for the receiver to end a session it
// was told a file changed on.
const toldWait = time.Minute

// changed is an ErrChanged: the entry's path, and why its file could not
// be read (nil: it could, and is another).
type changed struct {
	path  string
	cause error
}

func (e changed) Error() string {
	s := e.path + " " + ErrChanged.Error()
	if e.cause != nil {
		s += " (" + e.cause.Error() + ")"
	}
	return s
}
func (e changed) Unwrap() error { return ErrChanged }

// toReceiver is e in the receiver's words: not the cause, which names the
// file by its place on this machine.
func (e changed) toReceiver() string {
	return fmt.Sprintf("%q changed or was deleted at the sender after it was offered, so nothing was put in place: ask the sender to send it again", e.path)
}

// treeNeedHook is treeNeed at the sender (a test sends less).
var treeNeedHook = treeNeed

// readFile reads a file being served (a test counts the bytes).
var readFile = func(_ Entry, r io.Reader) io.Reader { return r }

// recheck checks every file again after the last was sent, before the
// done frame: one written after its own check, while a later file was
// sent, is refused (spec Offer.tla Done, mutant no-sender-recheck).
func (s *Source) recheck() error {
	for i, e := range s.Manifest.Entries {
		if e.Dir {
			continue
		}
		size, mtime, err := s.files[i].Stat()
		if err != nil {
			return changed{e.Path, err}
		}
		if err := same(size, mtime, e); err != nil {
			return err
		}
	}
	return nil
}

// unchanged refuses a file whose size or mtime is no longer the
// manifest's: the open file's own (fstat) when r has one, else f's.
func unchanged(f File, r FileReader, e Entry) error {
	if st, ok := r.(interface{ Stat() (fs.FileInfo, error) }); ok {
		fi, err := st.Stat()
		if err != nil {
			return changed{e.Path, err}
		}
		return same(fi.Size(), fi.ModTime().UnixNano(), e)
	}
	size, mtime, err := f.Stat()
	if err != nil {
		return changed{e.Path, err}
	}
	return same(size, mtime, e)
}

func same(size, mtime int64, e Entry) error {
	if size != e.Size || mtime != e.MTime {
		return changed{path: e.Path}
	}
	return nil
}
