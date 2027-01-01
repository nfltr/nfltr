// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/verified"
)

// What an inbox in object storage takes: with
// these, nfltr up stays under its memory bound whatever senders do.
const (
	bucketAtOnce  = 8       // transfers
	bucketStreams = 1       // sessions of one at once
	bucketEntries = 25_000  // files and directories in one
	bucketBytes   = 1 << 40 // of one
)

// objectStore is what a bucketPlace asks of its bucket (s3.Bucket).
type objectStore interface {
	xfer.Objects
	List(ctx context.Context, prefix string, f func(s3.Object) error) error
	Read(ctx context.Context, name, tag string, size int64) xfer.FileReader
	Test(ctx context.Context) error
	Sign(ctx context.Context, name, tag, file string) (url string, ends time.Time, err error)
	Try(ctx context.Context, url, tag, file string) error
	Copy(ctx context.Context, from, tag, to string) error
	Delete(ctx context.Context, name string) error
}

// openBucket is l's bucket. quick: for what a person or the inbox itself waits
// for, not a transfer (a test's own store).
var openBucket = func(l s3.Location, quick bool) objectStore {
	b := s3.Open(l)
	if quick {
		b.Patient(5*time.Second, 15*time.Second)
	}
	return b
}

// bucketPlace is a folder in object storage. What is under way, and all that
// has to be remembered of it, is in spool on this machine: members/ and one
// directory for each transfer of a grant, each with xfer's stages.
type bucketPlace struct {
	l      s3.Location
	beside string // the directory of the items
	spool  string
	turns  inboxd.Turns
	tends  chan struct{} // held while tend runs
	once   sync.Once
	bad    error // the setting cannot be read

	mu     sync.Mutex
	failed time.Time // when drop failed last, and how
	why    error
}

var buckets = struct {
	sync.Mutex
	m map[string]*bucketPlace
}{m: map[string]*bucketPlace{}}

// bucketAt is the bucketPlace of dir, one for each in this process: its limits
// count all that receives there.
func bucketAt(dir, beside string) *bucketPlace {
	buckets.Lock()
	defer buckets.Unlock()
	key := beside + "\x00" + dir
	p := buckets.m[key]
	if p == nil {
		p = newBucketPlace(dir, beside)
		buckets.m[key] = p
	}
	return p
}

func newBucketPlace(dir, beside string) *bucketPlace {
	l, err := s3.Parse(dir)
	sum := sha256.Sum256([]byte(l.String()))
	return &bucketPlace{l: l, bad: err, beside: beside, spool: filepath.Join(beside, "store", hex.EncodeToString(sum[:8])),
		tends: make(chan struct{}, 1)}
}

// take also puts in place what an earlier process left half done, before the
// first receive (and its sender may be the one of that).
//
// A session whose sender is faster than the store comes to hold 32 MiB here
// (link's pathswitch: the window its sender grew to), and a cp opens four: a
// transfer runs on one, whose window carries 40 MB/s over 100 ms.
func (p *bucketPlace) Take(ctx context.Context, sessions int, t *inboxd.Turn) (int, func(), error) {
	if p.bad != nil {
		return 0, nil, &xfer.Refusal{Message: (&xfer.StorageError{}).Error()}
	}
	p.once.Do(func() { p.tend(context.Background()) })
	leave, err := p.turns.Wait(ctx, bucketAtOnce, t, &xfer.Refusal{Word: inboxd.RefusedBusy, Message: fmt.Sprintf("the inbox takes %d transfers at once, and as many run: try again later", bucketAtOnce)})
	return min(sessions, bucketStreams), leave, err
}

// membersDir is the spool of members' transfers: a cp of the same files goes
// on in the stage of the one before.
const membersDir = "members"

func (p *bucketPlace) Into(r *xfer.Receiving, top, folder string, n inboxd.PlaceNote, in *inboxd.Landed) {
	key := p.l.Key(top + "/" + folder)
	r.Dir = filepath.Join(p.spool, folder)
	if top == "" {
		r.Dir = filepath.Join(p.spool, membersDir)
		var b [4]byte
		_, _ = rand.Read(b[:])
		key = p.l.Key(time.Now().UTC().Format("2006-01-02 150405") + " " + hex.EncodeToString(b[:]))
	}
	if err := p.named(); err != nil { // the receive's own error says it again
		slog.Default().Warn("inbox: the bucket's directory on this machine", "err", err)
	}
	note, _ := json.Marshal(n)
	r.Objects, r.Into, r.Note = openBucket(p.l, false), key, string(note)
	r.MaxEntries, r.MaxBytes, r.MaxManifest = bucketEntries, min(cmp.Or(r.MaxBytes, bucketBytes), bucketBytes), 16<<20
	r.Stored = p.stored(in)
	in.Why = p.l.Next
	in.Unsaved = p.unsaved
}

// bucketLoss is the last transfer that the bucket did not take, until one is
// in it whole again: what nfltr inbox tells its owner, also of a sender whose
// tries are in no list.
type bucketLoss struct {
	At  time.Time `json:"at"`
	Why string    `json:"why"` // and what to do about it
}

func (p *bucketPlace) lossPath() string { return filepath.Join(p.spool, "unsaved") }

func (p *bucketPlace) unsaved(why string) {
	b, _ := json.Marshal(bucketLoss{time.Now().UTC(), why})
	if err := atomicfile.Write(p.lossPath(), b, 0o600); err != nil {
		slog.Default().Warn("inbox: a transfer could not be saved, and that is not noted", "why", why, "err", err)
	}
}

// fails is why files cannot be saved in the bucket, for its owner; "": they
// can, as far as anybody here knows.
func (p *bucketPlace) fails() string {
	var l bucketLoss
	if w, ok := p.word(); ok && w.Error != "" {
		return fmt.Sprintf("The inbox cannot save files now: %s. It tries again by itself", w.Error)
	} else if inboxd.ReadJSON(p.lossPath(), &l) == nil {
		return fmt.Sprintf("The last transfer could not be saved (%s): %s. When its sender runs the same command again, only what is missing is sent", l.At.Local().Format("01-02 15:04"), l.Why)
	}
	return ""
}

// stored tells in where the files are.
func (p *bucketPlace) stored(in *inboxd.Landed) func(string, []xfer.Stored) {
	return func(into string, files []xfer.Stored) {
		in.Dir, in.Files = p.at(into).String(), files
		_ = os.Remove(p.lossPath())
	}
}

// at is the location of the folder with this key.
func (p *bucketPlace) at(key string) s3.Location { l := p.l; l.Prefix = key; return l }

// named keeps p's setting in its spool: which bucket the parts there are for,
// once the inbox is somewhere else (tendBuckets).
func (p *bucketPlace) named() error {
	name := filepath.Join(p.spool, "setting")
	if _, err := os.Stat(name); err == nil {
		return nil
	}
	if err := os.MkdirAll(p.spool, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
		return err
	}
	return atomicfile.Write(name, []byte(p.l.String()), 0o600)
}

// held asks the bucket: what its owner takes out is room again.
func (p *bucketPlace) Held(top string, parts map[string]bool) (n int64, err error) {
	prefix := p.l.Key(top) + "/"
	err = openBucket(p.l, true).List(context.Background(), prefix, func(o s3.Object) error {
		if folder, _, _ := strings.Cut(strings.TrimPrefix(o.Key, prefix), "/"); !parts[folder] {
			n += inboxd.OnDisk(o.Size)
		}
		return nil
	})
	if err != nil {
		return 0, &xfer.StorageError{Err: err}
	}
	return n, nil
}

// placed: a transfer that was being put in place is finished, and noted,
// before the next receive (take), or by it.
func (p *bucketPlace) Placed(string, string) bool { return false }

// drop fails at once for a minute after it failed: its caller, which serves
// the inbox's doors, asks each second, and a store that is away answers late.
func (p *bucketPlace) Drop(_, folder string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.why != nil && time.Since(p.failed) < time.Minute {
		return p.why
	}
	p.why = nil
	dir := filepath.Join(p.spool, folder)
	if err := xfer.TendObjects(context.Background(), dir, openBucket(p.l, true), true, nil); err != nil {
		p.failed, p.why = time.Now(), errors.New(p.l.Next(err))
		return p.why
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err // a receive holds it still
	}
	return nil
}

// itemObject is an entry of an item as an object: its tag, and its hash tree's
// file among the items ("": none is needed, or it could not be kept).
type itemObject struct {
	Tag  string `json:"tag"`
	Tree string `json:"tree,omitempty"`
}

func (p *bucketPlace) keep(id int, it *item, files []xfer.Stored) error {
	it.Stored = make([]itemObject, len(it.Entries))
	for _, f := range files {
		o := itemObject{Tag: f.Tag}
		if f.Tree != "" {
			o.Tree = strconv.Itoa(id) + ".tree-" + strconv.Itoa(f.Index)
			at := filepath.Join(p.beside, o.Tree)
			if err := os.MkdirAll(p.beside, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory, owner only
				return err
			}
			_ = os.Remove(at)
			if os.Link(f.Tree, at) != nil {
				o.Tree = "" // the file is read to be hashed, when it is sent on
			}
		}
		it.Stored[f.Index] = o
	}
	return nil
}

func (p *bucketPlace) check(it item) error {
	have := map[string]s3.Object{}
	prefix := p.l.Prefix + "/"
	if err := openBucket(p.l, true).List(context.Background(), prefix, func(o s3.Object) error {
		have[strings.TrimPrefix(o.Key, prefix)] = o
		return nil
	}); err != nil {
		return p.unread(err)
	}
	for i, e := range it.Entries {
		if e.Dir {
			continue
		}
		o, ok := have[e.Path]
		switch {
		case !ok:
			return errNotAsArrived{name: e.Path, what: itemGone}
		case i >= len(it.Stored) || o.Size != e.Size || o.ETag != it.Stored[i].Tag:
			return errNotAsArrived{name: e.Path, what: itemChanged}
		}
	}
	return nil
}

// unread is err, of a file that is not known to be another: xfer tells whoever
// waits for it to try later, and its text its owner what to do.
func (p *bucketPlace) unread(err error) error {
	return fmt.Errorf("%w: %s", xfer.ErrUnread, p.l.Next(err))
}

func (p *bucketPlace) file(it item, i int) xfer.File {
	return bucketFile{p, it.Entries[i], it.Stored[i]}
}

// bucketFile is a file of an item in the bucket. It is read only while its tag
// is the one that was stored; whoever it is sent to hears nothing of a bucket.
type bucketFile struct {
	p *bucketPlace
	e xfer.Entry
	o itemObject
}

func (f bucketFile) key() string { return f.p.l.Key(f.e.Path) }

func (f bucketFile) ID() string { return f.p.at(f.key()).String() + "#" + f.o.Tag }

func (f bucketFile) Stat() (size, mtime int64, err error) { return f.e.Size, f.e.MTime, nil }

func (f bucketFile) Open() (xfer.FileReader, error) {
	b := openBucket(f.p.l, false)
	if s, ok := b.(*s3.Bucket); ok {
		s.Patient(readPatience, readPatience)
	}
	return bucketReader{b.Read(context.Background(), f.key(), f.o.Tag, f.e.Size), f.p}, nil
}

// readPatience is how long a store may take before whoever downloads is told
// to come back later: they wait at a screen.
const readPatience = 45 * time.Second

// bucketReader tells a store that does not give the file now from a file that
// is another one.
type bucketReader struct {
	xfer.FileReader
	p *bucketPlace
}

func (r bucketReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := r.FileReader.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, s3.ErrOther) {
		err = r.p.unread(err)
	}
	return n, err
}

func (f bucketFile) Tree() (verified.Tree, bool) {
	root, err := hex.DecodeString(f.e.BLAKE3)
	if err != nil || len(root) != 32 || f.o.Tree == "" {
		return verified.Tree{}, false
	}
	b, err := os.ReadFile(filepath.Join(f.p.beside, filepath.Base(f.o.Tree))) // #nosec G304 -- beside this user's config
	t := verified.Tree{Root: [32]byte(root), Size: f.e.Size, Outboard: b}
	return t, err == nil && t.Sound()
}

// tend looks after the transfers in p's spool that no receive runs for: one
// whose files were being put in place when the process ended is finished and
// listed; one that nobody went on with for a week is given up.
func (p *bucketPlace) tend(ctx context.Context) {
	p.tends <- struct{}{}
	defer func() { <-p.tends }()
	es, err := os.ReadDir(p.spool)
	if err != nil {
		return
	}
	o := openBucket(p.l, true)
	for _, e := range es {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(p.spool, e.Name())
		if err := xfer.TendObjects(ctx, dir, o, false, p.finish); err != nil {
			slog.Default().Warn("inbox: an earlier transfer cannot be ended in the bucket yet", "err", p.l.Next(err))
			continue
		}
		if e.Name() != membersDir {
			_ = os.Remove(dir) // only when nothing is in it
		}
	}
}

// finish is the end of a transfer that no sender waits for.
func (p *bucketPlace) finish(_, note string) xfer.Receiving {
	var n inboxd.PlaceNote
	_ = json.Unmarshal([]byte(note), &n)
	in := &inboxd.Landed{}
	r := xfer.Receiving{Stored: p.stored(in), Manifest: func(m xfer.Manifest) { in.Offer = m }}
	log := &inboxLog{path: filepath.Join(filepath.Dir(p.beside), filepath.Base(inboxLogPath()))}
	g := &inboxd.GrantGate{S: inboxd.Grants{Dir: p.beside}, Id: n.Grant}
	if n.Grant != "" {
		in.From = n.Sender
		r.Landing = g.Landing
	}
	r.Committed = func(a *xfer.Answer, names []string) {
		if n.Grant != "" {
			g.Landed(n.Transfer)
		}
		slices.Sort(names)
		if _, err := log.add(inboxEntry{Time: time.Now().UTC(), Sender: n.Sender, Name: strings.Join(names, ", "), Bytes: a.Bytes, Status: "done"}, *in); err != nil {
			slog.Default().Warn("inbox: a transfer that landed is not listed", "err", err)
		}
	}
	return r
}

// tendEvery is how often nfltr up looks after what transfers left.
const tendEvery = time.Hour

// tendBuckets looks after every bucket that this inbox ever kept files in, also
// while it is off or somewhere else: parts under way there cost their owner
// money until they are aborted.
func tendBuckets(ctx context.Context, beside string) {
	t := time.NewTicker(tendEvery)
	defer t.Stop()
	for {
		es, _ := os.ReadDir(filepath.Join(beside, "store"))
		for _, e := range es {
			b, err := os.ReadFile(filepath.Join(beside, "store", e.Name(), "setting")) // #nosec G304 -- beside this user's config
			if err != nil || !s3.Is(string(b)) {
				continue
			}
			p := bucketAt(string(b), beside)
			ran := false
			p.once.Do(func() { ran = true; p.tend(ctx) })
			if !ran {
				p.tend(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// bucketWord is whether the process that serves the inbox can use the bucket:
// its keys are not always those of the person at the terminal.
type bucketWord struct {
	At    time.Time `json:"at"`
	Error string    `json:"error,omitempty"` // what to do about it
	Keys  bool      `json:"no_keys,omitempty"`
}

func (p *bucketPlace) wordPath() string { return filepath.Join(p.spool, "word") }

func (p *bucketPlace) word() (w bucketWord, ok bool) {
	return w, inboxd.ReadJSON(p.wordPath(), &w) == nil
}

// bucketRetest is how often a bucket that cannot be used is tried again.
var bucketRetest = 10 * time.Second

// bucketHeap is the Go memory limit of a process that serves an inbox in a
// bucket: it is for small machines, and what several fast senders have under way
// is garbage a moment later (design: under 300 MiB with 4 senders;
// TestInboxStoreMemory).
const bucketHeap = 192 << 20

// smallHeap holds the process to bucketHeap until ctx ends, unless its owner set
// GOMEMLIMIT.
func smallHeap(ctx context.Context) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	was := debug.SetMemoryLimit(bucketHeap)
	context.AfterFunc(ctx, func() { debug.SetMemoryLimit(was) })
}

// say tests the bucket and notes the outcome, until it can be used or ctx
// ends: a transfer meanwhile hears that files cannot be saved.
func (p *bucketPlace) say(ctx context.Context) {
	last := ""
	for {
		err := openBucket(p.l, true).Test(ctx)
		if ctx.Err() != nil {
			return
		}
		w := bucketWord{At: time.Now().UTC()}
		if err != nil {
			w.Error, w.Keys = p.l.Next(err), errors.Is(err, s3.ErrNoKeys)
			if w.Error != last {
				slog.Default().Error("inbox: NOT RECEIVING: " + w.Error)
			}
		} else if last != "" {
			slog.Default().Info("inbox: the bucket can be used again")
		}
		last = w.Error
		if werr := p.named(); werr == nil {
			b, _ := json.Marshal(w)
			werr = atomicfile.Write(p.wordPath(), b, 0o600)
			if werr != nil {
				slog.Default().Warn("inbox: the bucket's word is not noted", "err", werr)
			}
		}
		if err == nil {
			return
		}
		select {
		case <-time.After(bucketRetest):
		case <-ctx.Done():
			return
		}
	}
}
