// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// StagePrefix starts the name of the directory a transfer is staged in,
// inside the receiving directory, until it commits; a cut transfer's stays
// there and the next receive of the same offer resumes from it.
const StagePrefix = ".nfltr-send-"

// StageLife is an offer's life on the receiving side: a stage nobody wrote
// to for this long is abandoned, and the next receive into its directory
// removes it.
const StageLife = 7 * 24 * time.Hour

// ErrRefused is a transfer the receiver will not take; nothing changed.
var ErrRefused = errors.New("refused")

// ErrUnverified is a chunk that is not the offered file's (it does not
// verify against the manifest's root): the session ends, the verified
// part stays for the next.
var ErrUnverified = errors.New("not the offered bytes")

// unverified is the ErrUnverified of the chunk at off of the file path.
type unverified struct {
	path string
	off  int64
}

func (e unverified) Error() string {
	return fmt.Sprintf("%q: the chunk at %d is %v", e.path, e.off, ErrUnverified)
}
func (e unverified) Unwrap() error { return ErrUnverified }

// Progress gets the file bytes written so far; nil: none.
type Progress func(written int64)

// Receive takes one transfer over one session into dir (ReceiveFrom with
// no further session). It returns the answer it sent; an error before the
// answer (a cut session) leaves the stage for the next Receive of the
// same offer to resume from. A committed transfer returns no error,
// whether or not its answer reached the sender.
func Receive(rw io.ReadWriter, dir string, progress Progress) (Answer, error) {
	return ReceiveFrom(context.Background(), one{rw}, Receiving{Dir: dir, Progress: progress})
}

// one is a lone session: its Close and Reset close rw when it can be.
type one struct{ io.ReadWriter }

func (o one) Close() error {
	if c, ok := o.ReadWriter.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (o one) Reset() error { return o.Close() }

// refused is a sender's refusal, its answer.
type refused struct{ a Answer }

func (e refused) Error() string { return ErrRefused.Error() + ": " + e.a.Message }
func (e refused) Is(target error) bool {
	return target == ErrRefused || target == ErrChanged && e.a.Changed != "" ||
		target == ErrCancelled && e.a.Message == ErrCancelled.Error()
}

// RefusedWord is the word of the sender's refusal that err is (Refusal.Word);
// "" when it is none, or came without one.
func RefusedWord(err error) string {
	if r, ok := errors.AsType[refused](err); ok {
		return r.a.Refused
	}
	return ""
}

// answer sends a to the sender. A commit stands when its answer does not
// go (the session cut first): the receive is done, nil (spec End.tla Fail,
// ExitRight; TestCommitStandsWhenTheAnswerDoesNotGo).
func answer(c *conn, a Answer) (Answer, error) {
	err := c.writeJSON(frameAnswer, a)
	if err == nil {
		err = c.flush()
	}
	if a.OK {
		return a, nil
	}
	return a, err
}

// Retell answers a session of an offer this process already committed
// with that commit's answer a, in place of the want (spec End.tla Retell):
// the receive whose session was cut before its answer reached the sender
// dials the address again so that a --once sender learns the transfer is
// done. The manifest must be the committed offer's (its file count and
// bytes); else nothing is answered.
func Retell(rw io.ReadWriter, a Answer) error {
	c := newConn(rw)
	frames, _, err := manifest(c, maxManifest)
	if err != nil {
		return err
	}
	m, err := parseOffer(frames, maxEntries)
	if err != nil {
		return err
	}
	if !a.OK || countFiles(m) != a.Files || countBytes(m) != a.Bytes {
		return fmt.Errorf("%w: not the committed offer", ErrProtocol)
	}
	if err := c.writeJSON(frameAnswer, a); err != nil {
		return err
	}
	return c.flush()
}

type receiver struct {
	claim     string                 // Receiving.Claim's ("": none)
	came      atomic.Int64           // the bytes read on every session of it
	parted    map[int]bool           // the entries with chunks one session gave another (split; mu)
	keep      keeper                 // the receiver itself: its files are in the stage's directory
	landing   func() (func(), error) // Receiving.Landing
	hold      func()                 // its done, while the commit runs
	private   bool                   // Receiving.Private
	sent      Manifest               // as offered
	as        map[int]string         // entry -> where it lands, when not under its own name (apart)
	m         Manifest               // sent, each entry's Path where it lands
	frames    [][]byte               // the manifest's frames as the sender sent them
	sum       string                 // their SHA-256 (manifest)
	root      *os.Root               // dir
	stage     string                 // its name in dir
	sr        *os.Root               // the stage
	lk        *os.File               // the stage's lock, held until the receive ends
	tops      []string
	finishing bool          // the stage holds this offer's intent: its commit stopped part way
	busy      func(on bool) // Receiving.Busy (never nil once ReceiveFrom set it)
	working   bool          // busy(true) went, busy(false) not yet (work)
	seen      map[int]int64 // file entry -> its staged file's mtime when verified (recheck)
	tr        recvTrace
	run, tail int64 // Receiving.run, .tail or their defaults
	// slowWrite and slowSync, when set, run before each chunk's write (its
	// bytes) and each file's sync (a test's slow disk).
	slowWrite func(n int)
	slowSync  func()
	writing   func(name string, n int) error  // Receiving.Writing, or nil
	streamed  func(name string) (int64, bool) // Streamer.Streamed, or nil

	mu       sync.Mutex          // the sessions': trees, fresh, progress, the trace
	trees    map[int][]byte      // entry -> its tree, once a session read it whole
	fresh    map[int]*fresh      // entry -> its chunks this receive verified and wrote
	wlocks   map[int]*sync.Mutex // entry -> its writers' turn (writeChunk)
	directs  atomic.Int64        // chunks written directly (writeChunk, direct)
	written  int64               // file bytes written by this receive
	progress Progress
	held     int64 // the file bytes the stage held verified at the start (want.Held)
	total    int64 // the offer's file bytes
	told     int64 // the largest count wrote returned (the echo's: it never goes back)
	file     func(index int, done, size int64)
	done     map[int]int64 // file entry -> its bytes verified (held at the start, then written)
	verified func(index int, file string, from, to int64)
	st       stageTimes
}

// Stages is where a receive's time went, summed over its sessions (with K
// sessions at once the sums pass the wall time).
type Stages struct {
	// Read: waiting for the sessions' frames and reading them (the
	// transport's decryption is inside its Read).
	Read time.Duration
	// Stalled: a session was not read because the receive had not taken
	// its last frame yet (it was writing, syncing or opening a file): time
	// the path stood still for the disk.
	Stalled time.Duration
	// Hash: verifying chunks against the offer's root.
	Hash time.Duration
	// Write: writing verified chunks to their files.
	Write time.Duration
	// Sync: syncing the files, at each file's end and at the commit.
	Sync time.Duration
	// Finish: after the last frame, without its syncs: the files not
	// received whole verified from disk, the commit's renames.
	Finish time.Duration
}

func (s Stages) String() string {
	return fmt.Sprintf("read %v, stalled for the disk %v, hash %v, write %v, sync %v, finish %v",
		s.Read.Round(time.Millisecond), s.Stalled.Round(time.Millisecond), s.Hash.Round(time.Millisecond),
		s.Write.Round(time.Millisecond), s.Sync.Round(time.Millisecond), s.Finish.Round(time.Millisecond))
}

// stages are Stages as the sessions count them.
type stageTimes struct{ read, stalled, hash, write, sync, finish atomic.Int64 }

func (s *stageTimes) get() Stages {
	d := func(a *atomic.Int64) time.Duration { return time.Duration(a.Load()) }
	return Stages{Read: d(&s.read), Stalled: d(&s.stalled), Hash: d(&s.hash), Write: d(&s.write), Sync: d(&s.sync), Finish: d(&s.finish)}
}

// timed adds f's time to a.
func timed(a *atomic.Int64, f func() error) error {
	t := time.Now()
	err := f()
	a.Add(int64(time.Since(t)))
	return err
}

// Echo: a session tells the sender the receive's count (frameHave) when
// it wrote a chunk and the count grew by echoBytes, or echoEvery passed,
// since the session's last.
const (
	echoBytes = 1 << 20
	echoEvery = 250 * time.Millisecond
	// echoFirst is how many counts a session tells as they come, before those
	// two bound them: a page that sends holds its next chunk back until its
	// first ones landed.
	echoFirst = 16
)

// intentName is the intent record's name in the stage: the offer's
// manifest digest and the manifest itself, written and synced before a
// commit's first rename (spec Commit.tla Begin), so whoever finishes the
// commit can compare what is in place with it. Entries never start with
// StagePrefix.
const intentName = StagePrefix + "intent"

type intent struct {
	Manifest string `json:"manifest"`
	Offer    []byte `json:"offer,omitempty"` // a one-frame manifest's bytes (base64 in JSON: exact)
	// Frames: a larger manifest's frames' bytes (version 6).
	Frames [][]byte `json:"frames,omitempty"`
	// As: receiver.as.
	As map[int]string `json:"as,omitempty"`
}

// offer is the record's manifest frames.
func (in intent) offer() [][]byte {
	if in.Frames != nil {
		return in.Frames
	}
	return [][]byte{in.Offer}
}

// newReceiver checks the manifest (names as they were sent, relative ones
// inside dir, files and directories only, no name twice, no top-level name dir already holds)
// and opens the offer's stage, named by the manifest's digest, taking its
// lock (spec Commit.tla Open): another receive holding it refuses this one
// (StageBusyError).
func newReceiver(dir string, m Manifest, frames [][]byte, sum string) (*receiver, error) {
	if traceOn {
		defer traceAtomic()()
	}
	r := &receiver{sent: m, m: m, frames: frames, sum: sum}
	r.keep = r
	err := namesReceived(m, frames)
	if err != nil {
		return nil, err
	}
	if err = namesHere(runtime.GOOS, m.Entries); err != nil {
		return nil, err
	}
	if r.tops, err = checkManifest(m); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	r.root = root
	r.stage = StagePrefix + r.sum[:16]
	created := false
	if r.lk, err = r.stopped(); r.lk == nil && err == nil {
		err = root.Mkdir(r.stage, 0o700)
		created = err == nil
		if err != nil && !errors.Is(err, fs.ErrExist) {
			_ = root.Close()
			return nil, err
		}
		r.lk, err = lockStage(root, r.stage)
	}
	if err != nil {
		if traceOn {
			r.trOpen(created, "Busy")
		}
		_ = root.Close()
		return nil, err
	}
	// The offer's own intent (spec Open, the recovery): its names in dir are
	// its own commit's; another record (torn, another offer's) is not trusted.
	if in, ok := readIntent(root, r.stage); ok && in.Manifest == r.sum {
		r.finishing, r.as = true, in.As
	} else if err = askDisk(root, r.stage, m.Entries); err == nil && created {
		err = askMove(root, r.stage, m.Entries, renameNoReplace)
	}
	if err == nil && !r.finishing {
		r.as, err = apart(root, r.stage, m.Entries)
	}
	if err == nil {
		r.m = landed(m, r.as)
		r.tops, err = checkManifest(r.m)
	}
	if top := r.taken(); err == nil && !r.finishing && top != "" {
		if traceOn {
			r.trOpen(created, "Taken")
		}
		err = &ExistsError{top}
	}
	if err != nil {
		if created {
			_ = removeStage(root, r.stage, r.lk)
		} else {
			release(r.lk)
		}
		_ = root.Close()
		return nil, err
	}
	if traceOn {
		r.trOpen(created, "Open")
	}
	if created {
		r.adopt()
	}
	r.sweep()
	if r.sr, err = root.OpenRoot(r.stage); err != nil {
		release(r.lk)
		_ = root.Close()
		return nil, err
	}
	return r, nil
}

// readIntent is the intent record stage holds; ok: one can be read, and it
// is the stage's own (which is named by the digest the record carries).
func readIntent(root *os.Root, stage string) (in intent, ok bool) {
	b, err := root.ReadFile(path.Join(stage, intentName))
	ok = err == nil && json.Unmarshal(b, &in) == nil && len(in.Manifest) == 64 && StagePrefix+in.Manifest[:16] == stage
	return in, ok
}

// manifest is the offer the record carries, when its digest is the record's.
func (in intent) manifest() (m Manifest, err error) {
	d := sha256.New()
	for _, f := range in.offer() {
		d.Write(f)
	}
	if hex.EncodeToString(d.Sum(nil)) != in.Manifest {
		return m, errors.New("the intent record's offer is not the one it names")
	}
	return parseOffer(in.offer(), math.MaxInt)
}

// commits are the commits in root that stopped part way: each stage that
// holds its own intent record, with the record and its offer.
func commits(root *os.Root, f func(stage string, in intent, m Manifest) (more bool)) {
	es, _ := fs.ReadDir(root.FS(), ".")
	for _, e := range es {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), StagePrefix) {
			continue
		}
		if in, ok := readIntent(root, e.Name()); ok {
			if m, err := in.manifest(); err == nil && !f(e.Name(), in, m) {
				return
			}
		}
	}
}

// stopped takes the stage of a commit that stopped part way of the same
// files under another offer (the sender's copies have another time since),
// as this receive's: it finishes that commit, whose names are in dir
// already (spec Commit.tla Open; what a cut receive kept is adopt's). It
// returns the stage's lock; nil: there is none, or it ended meanwhile.
func (r *receiver) stopped() (lk *os.File, err error) {
	if in, ok := readIntent(r.root, r.stage); ok && in.Manifest == r.sum {
		return nil, nil // its own: opened as any stage of its own
	}
	key, stage, sum := content(r.sent), "", ""
	commits(r.root, func(st string, in intent, m Manifest) bool {
		if content(m) == key {
			stage, sum = st, in.Manifest
		}
		return stage == ""
	})
	if stage == "" {
		return nil, nil
	}
	lk, err = lockStage(r.root, stage)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		if in, ok := readIntent(r.root, stage); !ok || in.Manifest != sum {
			release(lk)
			return nil, nil
		}
	}
	r.stage, r.sum = stage, sum
	return lk, err
}

// contentName is the stage's record of the files it is for, whatever their
// times (content): what adopt finds it by.
const contentName = StagePrefix + "content"

// content is the SHA-256 (hex) of m's entries without their times.
func content(m Manifest) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, e := range m.Entries {
		e.MTime = 0
		_ = enc.Encode(e)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// adopt takes over, into the stage just made, what a cut receive of the
// same files kept under another offer (the sender's copy of them has
// another time): its files and their trees, moved, and its stage removed
// (spec Resume.tla Adopt; for that offer, Commit.tla Expire). Nothing moved
// is trusted: parts verifies it as this stage's own. A stage another
// receive holds is left, and so is one with an intent record. Best effort:
// what does not move is sent again.
func (r *receiver) adopt() {
	key := content(r.sent)
	es, _ := fs.ReadDir(r.root.FS(), ".")
	for _, d := range es {
		old := d.Name()
		if !d.IsDir() || !strings.HasPrefix(old, StagePrefix) || old == r.stage {
			continue
		}
		if b, err := r.root.ReadFile(path.Join(old, contentName)); err != nil || string(b) != key {
			continue
		}
		lk, err := lockStage(r.root, old)
		if err != nil {
			continue
		}
		if _, err := r.root.Lstat(path.Join(old, intentName)); !errors.Is(err, fs.ErrNotExist) {
			release(lk)
			continue
		}
		for i, e := range r.m.Entries {
			if e.Dir {
				continue
			}
			if d := path.Dir(e.Path); d != "." {
				_ = r.root.MkdirAll(path.Join(r.stage, d), r.dirMode())
			}
			for _, n := range []string{treeName(i), e.Path} {
				_ = r.root.Rename(path.Join(old, n), path.Join(r.stage, n))
			}
		}
		if traceOn {
			r.trAdopt(old)
		}
		_ = removeStage(r.root, old, lk)
		break
	}
	_ = r.root.WriteFile(path.Join(r.stage, contentName), []byte(key), 0o600)
}

// checkManifest checks m (relative names inside the directory, files and
// directories only, no name twice) and returns its top-level names.
func checkManifest(m Manifest) (tops []string, err error) {
	if m.Version != Version {
		return nil, fmt.Errorf("protocol version %d, this nfltr-send speaks %d: update the sender (nfltr update)", m.Version, Version)
	}
	seen, top := map[string]bool{}, map[string]bool{}
	for _, e := range m.Entries {
		name := path.Clean(e.Path)
		if name != e.Path || strings.Contains(e.Path, `\`) || !filepath.IsLocal(filepath.FromSlash(name)) {
			return nil, fmt.Errorf("%q: not a relative name inside the directory", e.Path)
		}
		// At any depth: a stage inside a received folder would be finished by
		// the next receive into that folder (sweep).
		if slices.ContainsFunc(strings.Split(name, "/"), ours) {
			return nil, &NameError{e.Path, whyOurs}
		}
		if seen[name] {
			return nil, fmt.Errorf("%q: offered twice", e.Path)
		}
		seen[name] = true
		// ponytail: a file's tree is held in memory while it is received
		// (64 bytes per chunk: 256 MiB for a 1 TiB file), grown only as the
		// sender sends it; maxSize keeps its size arithmetic exact.
		if e.Size < 0 || e.Size > maxSize || (e.Dir && e.Size != 0) {
			return nil, fmt.Errorf("%q: bad size", e.Path)
		}
		if d, err := hex.DecodeString(e.BLAKE3); !e.Dir && (err != nil || len(d) != 32) {
			return nil, fmt.Errorf("%q: bad BLAKE3 root", e.Path)
		}
		if n, _, _ := strings.Cut(name, "/"); !top[n] {
			top[n] = true
			tops = append(tops, n)
		}
	}
	return tops, nil
}

// ours is whether name starts as a stage's own files do, on a disk that
// ignores case too: ".NFLTR-SEND-lock" is the stage's lock there. What else a
// disk takes for one is askDisk's.
func ours(name string) bool {
	return strings.HasPrefix(name, ".") && strings.HasPrefix(strings.ToLower(strings.ToUpper(name)), StagePrefix)
}

// sweep removes the stages, other than this offer's, that nobody wrote to
// for StageLife (abandoned offers'), and finishes those of them holding
// their intent record (a commit stopped part way); best effort. A stage
// whose lock another receive holds is skipped (spec Commit.tla Expire).
func (r *receiver) sweep() {
	es, _ := fs.ReadDir(r.root.FS(), ".")
	for _, e := range es {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), StagePrefix) || e.Name() == r.stage {
			continue
		}
		stale := true
		_ = fs.WalkDir(r.root.FS(), e.Name(), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				stale = false
				return fs.SkipAll
			}
			if fi, err := d.Info(); err != nil || time.Since(fi.ModTime()) < StageLife {
				stale = false
				return fs.SkipAll
			}
			return nil
		})
		if !stale {
			continue
		}
		lk, err := lockStage(r.root, e.Name())
		if err != nil {
			continue
		}
		r.finishStage(e.Name(), lk)
	}
}

// finishStage takes a stale stage whose lock lk it holds. One holding its
// own intent record (named by the digest of the manifest the record
// carries) has its commit finished as the offer's next receive would
// finish it (commit: an entry the stage no longer holds compared with the
// manifest, the stage removed only once every entry is in place; spec
// Commit.tla Open by another process); one whose record is not its own,
// or that has none, is abandoned and removed (Expire).
func (r *receiver) finishStage(stage string, lk *os.File) {
	in, ok := readIntent(r.root, stage)
	if !ok {
		if traceOn {
			traceExpire(r.root, stage)
		}
		_ = removeStage(r.root, stage, lk)
		return
	}
	s := &receiver{root: r.root, stage: stage, lk: lk, sum: in.Manifest, finishing: true}
	var err error
	if s.m, err = in.manifest(); err != nil {
		release(lk) // not readable as this stage's: kept, never trusted
		return
	}
	s.m = landed(s.m, in.As)
	if s.tops, err = checkManifest(s.m); err == nil {
		s.sr, err = r.root.OpenRoot(stage)
	}
	if err == nil {
		if traceOn {
			s.trSwept()
		}
		_ = s.commit()
	}
	s.end()
}

// end ends the receive's hold of its stage: its lock released, if a
// commit did not remove the stage with it.
func (r *receiver) end() {
	if traceOn {
		defer r.trAtomic()()
		r.trEnd()
	}
	release(r.lk)
	r.lk = nil
	if r.sr != nil {
		_ = r.sr.Close()
	}
}

func (r *receiver) close() {
	r.end()
	_ = r.root.Close()
}

// taken is the first top-level name dir already holds, or "".
func (r *receiver) taken() string {
	for _, top := range r.tops {
		if _, err := r.root.Lstat(top); !errors.Is(err, fs.ErrNotExist) {
			return top
		}
	}
	return ""
}

// treeName is entry i's tree (its outboard, as the sender sent it) in the
// stage: what a part is verified with when a later session resumes it.
func treeName(i int) string { return StagePrefix + "tree-" + strconv.Itoa(i) }

// keptTree is entry i's tree as the stage kept it. A file of one chunk has
// no parent nodes: its tree is only its size, never written (a file per
// small file costs as much as the file).
func (r *receiver) keptTree(i int, e Entry) ([]byte, error) {
	if oneChunk(e.Size) {
		return binary.LittleEndian.AppendUint64(nil, uint64(e.Size)), nil // #nosec G115 -- checkManifest bounds the size
	}
	return r.sr.ReadFile(treeName(i))
}

func oneChunk(size int64) bool { return size <= verified.GroupSize }

// root is entry e's BLAKE3 root (checkManifest checked it).
func root(e Entry) (r [32]byte) {
	_, _ = hex.Decode(r[:], []byte(e.BLAKE3))
	return r
}

// parts are the files the stage holds a part of, each with the runs of
// its chunks that verify against the root, by the tree the stage kept
// (spec Open): the rest is asked for. A part without its tree is not
// resumed.
func (r *receiver) parts() ([]Part, error) {
	var out []Part
	for i, e := range r.m.Entries {
		if e.Dir {
			continue
		}
		fi, err := r.sr.Lstat(e.Path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			continue
		}
		if r.streamed != nil {
			if n, ok := r.streamed(filepath.Join(r.root.Name(), r.stage, filepath.FromSlash(e.Path))); ok {
				if have := r.handedOn(i, n, fi); have > 0 {
					out = append(out, Part{Index: i, Have: [][2]int64{{0, have}}})
				}
				continue
			}
		}
		ob, err := r.keptTree(i, e)
		if err != nil {
			continue
		}
		if n := verified.OutboardSize(e.Size); len(ob) < n { // a prefix (growTree): the chunks it covers verify
			ob = append(ob, make([]byte, n-len(ob))...)
		}
		f, err := r.sr.Open(e.Path)
		if err != nil {
			return nil, err
		}
		good, err := verified.Tree{Root: root(e), Size: e.Size, Outboard: ob}.Good(f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		if have := runs(good); len(have) > 0 {
			out = append(out, Part{Index: i, Have: have})
		}
	}
	return out, nil
}

// handedOn takes entry i's first n bytes, which this process verified and
// streamed out (Streamer), as this receive's own fresh chunks: they cannot
// be read back, and nothing but this process could change them. It
// returns the whole chunks among them.
func (r *receiver) handedOn(i int, n int64, fi fs.FileInfo) int64 {
	size := r.m.Entries[i].Size
	have := n / maxData
	if n == size {
		have = chunks(size)
	}
	if have == 0 {
		return 0
	}
	fr := &fresh{got: make([]bool, chunks(size)), n: have, mtime: fi.ModTime().UnixNano()}
	for c := range have {
		fr.got[c] = true
	}
	fr.whole = have == int64(len(fr.got))
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fresh == nil {
		r.fresh = map[int]*fresh{}
	}
	r.fresh[i] = fr
	return have
}

// runs are the runs of true in good, [first, end) each.
func runs(good []bool) (out [][2]int64) {
	for i, g := range good {
		switch {
		case !g:
		case len(out) > 0 && out[len(out)-1][1] == int64(i):
			out[len(out)-1][1]++
		default:
			out = append(out, [2]int64{int64(i), int64(i) + 1})
		}
	}
	return out
}

// read is readSet with the session's echo (spec Delivered.tla Write): a
// writer of its own sends the receive's latest count (frameHave), one
// frame at a time, so the receive never waits for the session's reverse
// direction; a count that comes while it writes replaces the one waiting.
// The count is told when a chunk was written and it grew by echoBytes, or
// echoEvery passed, since the session's last; its first echoFirst are told as
// they come. The session's answer is
// written after the writer ended (one writer at a time); a failed session
// does not wait for it: its Reset ends the write.
func (r *receiver) read(s *sess) error {
	var (
		told  int64     // the count of this session's last echo
		toldT time.Time // and its time
		times int       // how many it told
	)
	echo, echoed := make(chan int64, 1), make(chan struct{})
	go func() {
		defer close(echoed)
		var b [8]byte
		for n := range echo {
			binary.BigEndian.PutUint64(b[:], uint64(n)) // #nosec G115 -- a byte count
			if s.c.exclusive(func() error {
				if err := s.c.write(frameHave, b[:]); err != nil {
					return err
				}
				return s.c.flush()
			}) != nil {
				return
			}
		}
	}()
	err := r.readSet(s, func(n int64) {
		now := time.Now()
		if times >= echoFirst && n-told < echoBytes && now.Sub(toldT) < echoEvery {
			return
		}
		times++
		told, toldT = n, now
		select {
		case <-echo: // not yet written: n says more
		default:
		}
		select {
		case echo <- n:
		default:
		}
	})
	close(echo)
	if err == nil || errors.As(r.full(err), new(*NoSpaceError)) || errors.As(err, new(*StorageError)) { // an answer follows
		<-echoed
	}
	return err
}

// readSet takes session s's set: every file's start, tree and end, and the
// set's chunks, each verified on arrival against the manifest's root at
// the offset the set says comes next and written only then, at its place,
// in order (spec Stripe.tla Read; Resume.tla Send; one that does not
// verify ends the session, Bad, nothing after it written; a data frame
// carries no offset). Up to inFlight chunks are verified at once while
// the next frames are read; a chunk not yet written
// when the session ends is not kept (spec Cut). It returns nil once the
// done frame is read: the set is on disk (each file synced), the files
// verified from disk and committed by the caller (spec Finish).
func (r *receiver) readSet(s *sess, tell func(int64)) error {
	c := s.c
	var (
		buf   []byte
		f     chunkFile
		cur   = -1       // the entry being received
		size  int64      // its size
		left  int64      // its bytes still to come
		todo  [][2]int64 // its chunks still to come, in runs
		off   int64      // its next chunk's offset
		got   int        // its tree's bytes read
		q     []pending  // its chunks read, oldest first, not yet written
		free  [][]byte   // their buffers, for the next
		next  int        // entries before it are done
		files int
	)
	defer func() {
		if f != nil {
			r.trCut(s)
		}
		for _, pd := range q { // a check may still open the entry's tree, which the receive's end closes
			if !pd.done {
				<-pd.ok
			}
		}
	}()
	closeOut := func() { _ = f.close() }
	fail := func(format string, args ...any) error {
		if f != nil {
			closeOut()
		}
		return fmt.Errorf("%w: "+format, append([]any{ErrProtocol}, args...)...)
	}
	// keep writes the oldest pending chunk once it verified, or ends the
	// session at it (Bad).
	keep := func() error {
		pd := q[0]
		q = q[1:]
		if !pd.done {
			pd.good = <-pd.ok
		}
		if !pd.good {
			r.trBad(s, pd.p, pd.off)
			closeOut()
			f = nil
			return unverified{r.m.Entries[cur].Path, pd.off}
		}
		if err := timed(&r.st.write, func() error {
			if r.slowWrite != nil {
				r.slowWrite(len(pd.p))
			}
			if r.writing != nil {
				if err := r.writing(r.m.Entries[cur].Path, len(pd.p)); err != nil {
					return err
				}
			}
			return f.write(pd.p, pd.off)
		}); err != nil {
			closeOut()
			f = nil
			return err
		}
		r.trData(s, pd.p, pd.off)
		free = append(free, pd.p)
		s.done.Add(1)
		tell(r.wrote(cur, int64(len(pd.p))))
		return nil
	}
	bufs, frames := make(chan []byte), make(chan readFrame, 1)
	defer close(bufs)
	s.reading = make(chan struct{})
	go func() {
		defer close(s.reading)
		readFrames(c, bufs, frames, &r.st)
	}()
	// nextFrame is the next frame; meanwhile each pending chunk is written once
	// its check is done (kerr: one that failed, or its write).
	nextFrame := func() (fr readFrame, kerr error) {
		bufs <- buf
		for {
			var head chan bool
			if len(q) > 0 {
				head = q[0].ok
			}
			select {
			case fr = <-frames:
				return fr, nil
			case q[0].good = <-head:
				q[0].done = true
				if err := keep(); err != nil {
					return fr, err
				}
			}
		}
	}
	for {
		fr, kerr := nextFrame()
		if kerr != nil {
			return kerr
		}
		t, p, err := fr.t, fr.p, fr.err
		if err != nil { // a cut: the chunks read that verify are kept
			for len(q) > 0 && keep() == nil {
			}
			if f != nil {
				closeOut()
			}
			return noEOF(err)
		}
		buf = p[:0]
		switch t {
		case frameStart:
			var st start
			if err := json.Unmarshal(p, &st); err != nil || f != nil || st.Index < next || st.Index >= len(r.m.Entries) || r.m.Entries[st.Index].Dir {
				return fail("start of entry %d", st.Index)
			}
			e := r.m.Entries[st.Index]
			have, ok := s.have[st.Index]
			if st.Kept && !ok {
				return fail("kept runs of %q, which was not asked", e.Path)
			}
			if !st.Kept {
				have = nil
			}
			todo = need(have, chunks(e.Size))
			r.trStart(s, st.Index, todo)
			nf, err := r.keep.open(st.Index, st.Kept)
			if err != nil {
				return err
			}
			f = nf // never a typed nil
			cur, size, left, off, got = st.Index, e.Size, 0, 0, 0
			for _, t := range todo {
				left += min(t[1]*maxData, e.Size) - t[0]*maxData
			}
			if len(todo) > 0 {
				off = todo[0][0] * maxData
			}
		case frameTree:
			if f == nil || got+len(p) > verified.OutboardSize(size) {
				return fail("tree past its end in entry %d", cur)
			}
			if err := f.tree(p, got); err != nil {
				closeOut()
				return err
			}
			got += len(p)
		case frameData:
			if f == nil || len(todo) == 0 || got < treeNeed(size, off/maxData) || int64(len(p)) != min(maxData, size-off) {
				return fail("data before its tree, past the end or not a chunk of entry %d", cur)
			}
			if !r.takes(s) { // as a cut: the chunks read that verify are kept
				for len(q) > 0 {
					if err := keep(); err != nil {
						return err
					}
				}
				closeOut()
				f = nil
				return errGiven
			}
			if len(q) == inFlight {
				if err := keep(); err != nil {
					return err
				}
			}
			// p is read into buf: it becomes the chunk's, the next frame is
			// read into a free buffer (no copy).
			buf = nil
			if n := len(free); n > 0 {
				buf, free = free[n-1][:0], free[:n-1]
			}
			pd, check := pending{p: p, off: off, ok: make(chan bool, 1)}, f.checker()
			go func() {
				t0 := time.Now()
				good := check(pd.p, pd.off)
				r.st.hash.Add(int64(time.Since(t0)))
				pd.ok <- good
			}()
			q = append(q, pd)
			left -= int64(len(p))
			if off += int64(len(p)); off >= min(todo[0][1]*maxData, size) {
				if todo = todo[1:]; len(todo) > 0 {
					off = todo[0][0] * maxData
				}
			}
		case frameEnd:
			var e end
			if err := json.Unmarshal(p, &e); err != nil || f == nil || e.Index != cur || left != 0 || got != verified.OutboardSize(size) {
				return fail("end of entry %d", cur)
			}
			for len(q) > 0 {
				if err := keep(); err != nil {
					return err
				}
			}
			err := timed(&r.st.sync, f.end)
			if cerr := f.close(); err == nil {
				err = cerr
			}
			f = nil
			if err != nil {
				return err
			}
			files++
			next = cur + 1
		case frameDone:
			if f != nil || files != countFiles(r.m) {
				return fail("done with %d of %d files", files, countFiles(r.m))
			}
			return nil
		case frameAnswer: // the sender refused the want (an older protocol) or cancelled: as a cut, the chunks read that verify are kept
			var a Answer
			_ = json.Unmarshal(p, &a)
			for len(q) > 0 && keep() == nil {
			}
			if f != nil {
				closeOut()
				f = nil
			}
			return refused{a}
		default:
			return fail("frame %q", t)
		}
	}
}

// inFlight bounds the chunks read and being verified, not yet written.
const inFlight = 8

type pending struct {
	p    []byte
	off  int64
	ok   chan bool
	done bool // ok was read: good is its answer
	good bool
}

// readFrame is a frame read (readFrames').
type readFrame struct {
	t   byte
	p   []byte
	err error
}

// readFrames reads one frame of c into each buffer it is handed, until
// bufs closes: the receive waits for the next frame and for its oldest
// pending chunk's check at once, so a verified chunk is written while the
// next one is on its way (with only the read waiting, a chunk landed when
// inFlight more had come: on a slow relay the first byte waited for
// 2.25 MiB). It reads only when handed a buffer: nothing of the session
// is read past the frame the receive asked for.
func readFrames(c *conn, bufs <-chan []byte, out chan<- readFrame, st *stageTimes) {
	var idle time.Time // since the last frame was read
	for b := range bufs {
		t0 := time.Now()
		if !idle.IsZero() {
			st.stalled.Add(int64(t0.Sub(idle)))
		}
		t, p, err := c.read(b)
		idle = time.Now()
		st.read.Add(int64(idle.Sub(t0)))
		out <- readFrame{t, p, err}
	}
}

// afterWrite, when set, runs after each chunk is written (a test lands one
// wrong).
var afterWrite func(f *os.File, off int64)

// readBack, when set, wraps a file read back to be verified (a test
// counts them and their bytes).
var readBack func(name string, r io.ReaderAt) io.ReaderAt

// fileMode and dirMode are what an entry's file and a directory are made
// with.
func (r *receiver) fileMode(e Entry) fs.FileMode {
	if r.private {
		return 0o600
	}
	return fs.FileMode(e.Mode)&0o755 | 0o600
}

func (r *receiver) dirMode() fs.FileMode {
	if r.private {
		return 0o700
	}
	return 0o755
}

// openFile opens entry i's part, its directories made: emptied when the sender keeps none of it
// (none of it fresh then), else cut to the file's size (its chunks are written in place).
func (r *receiver) openFile(i int, kept bool) (*os.File, error) {
	r.mu.Lock() // the sessions': os.Root's MkdirAll is not safe against another at once
	defer r.mu.Unlock()
	kept = kept || r.parted[i] // its session gave chunks of it away after it asked for all: they may be in
	e := r.m.Entries[i]
	if d := path.Dir(e.Path); d != "." {
		if err := r.sr.MkdirAll(d, r.dirMode()); err != nil {
			return nil, err
		}
	}
	f, err := r.sr.OpenFile(e.Path, os.O_RDWR|os.O_CREATE, r.fileMode(e))
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
	case !kept:
		delete(r.fresh, i)
		if r.verified != nil && fi.Size() > 0 {
			r.verified(i, r.staged(i), 0, 0) // before the bytes go
		}
		err = f.Truncate(0)
	case fi.Size() > e.Size:
		err = f.Truncate(e.Size)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	// Only a file nothing is written to yet (every session opens every
	// file): fallocate sets the mtime, and a complete file's is the
	// recheck's (wroteChunk, under r.mu as this is, takes it after).
	// TestStripedReceiveSendsEachChunkOnce on Linux.
	if !kept || fi.Size() == 0 {
		preallocate(f, e.Size)
	}
	return f, nil
}

// writeChunk writes p at off in entry i's file f. The sessions writing one
// file take turns on a lock of ours, parked, rather than spinning on its
// inode's lock in the kernel (a buffered write takes it exclusively: ext4,
// xfs, tmpfs). BenchmarkStripedWrite (nfltr
// docs/performance-ledger.md): 4 writers, ext4, 1.47 -> 0.58 CPU s per GiB
// with preallocate. A whole chunk goes through d, bypassing the page
// cache, where the file system takes direct writes (direct; Linux).
func (r *receiver) writeChunk(i int, f *os.File, d *direct, p []byte, off int64) error {
	r.mu.Lock()
	if r.wlocks == nil {
		r.wlocks = map[int]*sync.Mutex{}
	}
	m := r.wlocks[i]
	if m == nil {
		m = new(sync.Mutex)
		r.wlocks[i] = m
	}
	r.mu.Unlock()
	m.Lock()
	defer m.Unlock()
	if d.writeAt(p, off) {
		r.directs.Add(1)
		return nil
	}
	_, err := f.WriteAt(p, off)
	return err
}

// fresh is a file's chunks this receive verified on arrival and wrote
// (spec Stripe.tla fresh), each counted once; mtime is the file's after
// the latest of them.
type fresh struct {
	got    []bool
	n      int64
	whole  bool
	mtime  int64
	writes int64 // its chunk writes, each counted
	synced int64 // those a file's end synced (syncedAtEnd)
}

// wroteChunk counts chunk c of entry i, verified and written through f.
// The writer of a file's last chunk takes its mtime then: every write of
// this receive to it happened before (each counted after its write), so a
// later change of it is another program's, refused by the commit's recheck
// (spec Stripe.tla Touch).
func (r *receiver) wroteChunk(i int, c int64, f *os.File) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	fr := r.fresh[i]
	if fr == nil {
		if r.fresh == nil {
			r.fresh = map[int]*fresh{}
		}
		fr = &fresh{got: make([]bool, chunks(r.m.Entries[i].Size))}
		r.fresh[i] = fr
	}
	fr.writes++
	if fr.got[c] {
		return nil
	}
	fr.got[c] = true
	fr.n++
	r.tellRange(i, c, c+1)
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	fr.whole, fr.mtime = fr.n == int64(len(fr.got)), fi.ModTime().UnixNano()
	return nil
}

// heldRanges tells what the stage held verified at the start (parts').
func (r *receiver) heldRanges(parts []Part) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range parts {
		for _, c := range p.Have {
			r.tellRange(p.Index, c[0], c[1])
		}
	}
}

// tellRange tells entry i's chunks [c, end), verified and written; r.mu is
// held.
func (r *receiver) tellRange(i int, c, end int64) {
	if to := min(end*maxData, r.m.Entries[i].Size); r.verified != nil && to > c*maxData {
		r.verified(i, r.staged(i), c*maxData, to)
	}
}

// staged is entry i's file in the stage, under Receiving.Dir.
func (r *receiver) staged(i int) string {
	return filepath.Join(r.root.Name(), r.stage, filepath.FromSlash(r.m.Entries[i].Path))
}

// writes is the count of entry i's chunk writes so far.
func (r *receiver) writes(i int) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if fr := r.fresh[i]; fr != nil {
		return fr.writes
	}
	return 0
}

// endSynced records that a sync at entry i's end covered its first n
// chunk writes.
func (r *receiver) endSynced(i int, n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if fr := r.fresh[i]; fr != nil {
		fr.synced = max(fr.synced, n)
	}
}

// durable reports whether a sync at entry i's end covered every write of
// this receive to it, none of it held from before: else the commit syncs
// it (a session cut after its last chunk, before its end).
func (r *receiver) durable(i int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	fr := r.fresh[i]
	return syncedAtEnd && fr != nil && fr.whole && fr.synced == fr.writes
}

// trusted reports whether this receive verified on arrival and wrote every
// chunk of entry i; if so it keeps the file's mtime then for the commit's
// recheck, and nothing of it is read back (spec Stripe.tla Trusted).
func (r *receiver) trusted(i int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	fr := r.fresh[i]
	if fr == nil || !fr.whole {
		return false
	}
	if r.seen == nil {
		r.seen = map[int]int64{}
	}
	r.seen[i] = fr.mtime
	return true
}

// verify checks the chunks on disk this receive did not verify on
// arrival and write against the root, in parallel (verified.VerifyExcept;
// every chunk when the file's mtime is no longer the one after its last
// write here: another program wrote it); a file that does not verify (a chunk that
// landed wrong) is kept: the next session verifies it again and asks for
// what does not verify (spec Finish). It keeps the file's mtime from
// before the read for the commit's recheck.
func (r *receiver) verify(i int, tr verified.Tree) error {
	e := r.m.Entries[i]
	f, err := r.sr.Open(e.Path)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	var skip []bool
	r.mu.Lock()
	if fr := r.fresh[i]; fr != nil && fr.mtime == fi.ModTime().UnixNano() {
		skip = slices.Clone(fr.got)
	}
	r.mu.Unlock()
	var rd io.ReaderAt = f
	if readBack != nil {
		rd = readBack(e.Path, f)
	}
	n, whole, err := tr.VerifyExcept(rd, skip)
	if err != nil {
		return err
	}
	if whole {
		if r.seen == nil {
			r.seen = map[int]int64{}
		}
		r.seen[i] = fi.ModTime().UnixNano()
		return nil
	}
	return fmt.Errorf("%q: what landed is %w after %d bytes; the next session sends again what does not verify", e.Path, ErrUnverified, n)
}

// commit makes the directories, gives files their mtimes, syncs them,
// writes the intent record, and moves every top-level name into place;
// then syncs dir and removes the stage (spec Commit.tla Begin, Rename,
// Finish). Finishing a commit that stopped part way, it moves only what
// the stage still holds, each only while dir does not hold it (Recover).
// A rename that fails leaves things as they are: the next receive
// finishes (Stop). From the intent record on its error is a
// *StoppedCommitError, which says what is saved.
// rename is os.Root.Rename (a test fails one).
var rename = renameNoReplace

// fileSync and stageSync are syncFile and syncStage (a test fails each:
// TestFailedSyncCommitsNothing).
var fileSync, stageSync = syncFile, syncStage

func (r *receiver) commit() error {
	if !r.finishing {
		if err := r.recheck(); err != nil {
			return err
		}
		for _, e := range r.m.Entries {
			var err error
			if e.Dir {
				err = r.sr.MkdirAll(e.Path, r.dirMode())
			} else if e.MTime != 0 {
				t := time.Unix(0, e.MTime)
				err = r.sr.Chtimes(e.Path, t, t)
			}
			if err != nil {
				return err
			}
		}
		var files []string
		for i, e := range r.m.Entries {
			if !e.Dir && !r.durable(i) {
				files = append(files, e.Path)
			}
		}
		if err := timed(&r.st.sync, func() error { return stageSync(r.sr, files) }); err != nil {
			return err
		}
		if err := r.syncDirs(); err != nil {
			return err
		}
		if top := r.taken(); top != "" {
			if traceOn {
				r.trBegin(false)
			}
			return &ExistsError{top}
		}
		if err := r.mayLand(); err != nil {
			return err
		}
		if err := r.writeIntent(); err != nil {
			return err
		}
		if traceOn {
			r.trBegin(true)
		}
	} else if err := r.mayLand(); err != nil {
		return err
	}
	here := map[string]bool{} // the names this commit moved, or found in place as offered
	var gone []string         // moved before the stop, and not there any more
	for i, top := range r.tops {
		_, err := r.sr.Lstat(top)
		switch {
		case errors.Is(err, fs.ErrNotExist): // moved before the stop
			if err = r.placed(top); errors.Is(err, errGone) {
				if traceOn {
					r.trRename(i, err)
				}
				gone = append(gone, top)
				continue
			}
		case err == nil:
			err = r.move(top)
		}
		if traceOn {
			r.trRename(i, err)
		}
		if err != nil {
			return r.partWay(err, here)
		}
		here[top] = true
	}
	// Windows has no directory sync (FlushFileBuffers on a directory is
	// refused); NTFS journals the renames.
	if err := r.syncDir(r.root); err != nil { // the renames on stable storage
		if traceOn {
			r.trPend("Stop", -1)
		}
		return r.partWay(err, here)
	}
	// Someone took a name away after it was moved: the others are in place,
	// the stage holds nothing more to give, and the offer is not said to be
	// saved (spec Settle).
	var settled error
	if len(gone) > 0 {
		settled = r.partWay(errGone, here)
	}
	if traceOn {
		defer r.trAtomic()()
		if settled != nil {
			r.trCommit("Settle", -1)
		} else {
			r.trCommit("Finish", -1)
		}
	}
	_ = r.sr.Close()
	r.sr = nil
	// Every name is placed and durable: the commit stands. A stage that
	// cannot be removed now (Windows: another program's open handle) is
	// left to the sweep (StageLife); reporting it as a failed transfer
	// would tell the sender and the user the opposite of the truth.
	_ = dropStage(r.root, r.stage, r.lk)
	r.lk = nil
	return settled
}

// StoppedCommitError is a commit that moved some of the offer's top-level
// names into place, or began to, and stopped (Err: at what). The next
// receive of the same files finishes it, and no byte is sent again.
type StoppedCommitError struct {
	Saved []string // in place, with the offer's content
	Left  []string // verified and still in the stage, which stays while there are any
	// Gone: moved into place by an earlier try, and since then moved away,
	// deleted or changed by someone.
	Gone []string
	Err  error
}

func (e *StoppedCommitError) Error() string {
	var b strings.Builder
	if len(e.Saved) > 0 {
		b.WriteString("saved: " + NameList(e.Saved) + "; ")
	}
	if len(e.Left) > 0 {
		b.WriteString("not saved: " + NameList(e.Left) + "; ")
	}
	if len(e.Gone) > 0 {
		b.WriteString("saved before, and since then moved, deleted or changed: " + NameList(e.Gone) + "; ")
	}
	if len(e.Left) == 0 && errors.Is(e.Err, errGone) {
		return strings.TrimSuffix(b.String(), "; ")
	}
	return b.String() + "stopped at " + e.Err.Error()
}
func (e *StoppedCommitError) Unwrap() error { return e.Err }

// maxNamed is how many names a sentence lists.
const maxNamed = 10

// NameList is names for a sentence: the first ones and how many more.
func NameList(names []string) string {
	if n := len(names) - maxNamed; n > 0 {
		return strings.Join(names[:maxNamed], ", ") + " and " + strconv.Itoa(n) + " more"
	}
	return strings.Join(names, ", ")
}

// partWay is err, which stopped the commit, with what is saved and what is
// not (spec Say): a name the stage holds no more is saved only when here has
// it or what is in place is the offer's.
func (r *receiver) partWay(err error, here map[string]bool) error {
	e := &StoppedCommitError{Err: err}
	for _, top := range r.tops {
		if here[top] {
			e.Saved = append(e.Saved, top)
		} else if _, serr := r.sr.Lstat(top); serr == nil {
			e.Left = append(e.Left, top)
		} else if r.placed(top) == nil {
			e.Saved = append(e.Saved, top)
		} else {
			e.Gone = append(e.Gone, top)
		}
	}
	return e
}

// errGone is a name that is neither staged nor in place: someone took it
// away after the commit moved it.
var errGone = errors.New("neither staged nor in place")

// dropStage is removeStage after a commit (a test fails it:
// TestCommitStandsWhenTheStageStays).
var dropStage = removeStage

// recheck refuses the commit when a staged file is not as it was when it
// was verified (its size or mtime): another program wrote it while later
// files were received. The stage stays; the next session verifies it
// again (spec Offer.tla Commit, mutant no-receiver-recheck).
func (r *receiver) recheck() error {
	for i, e := range r.m.Entries {
		if e.Dir {
			continue
		}
		fi, err := r.sr.Lstat(e.Path)
		if mt, ok := r.seen[i]; err == nil && (!ok || fi.Size() != e.Size || fi.ModTime().UnixNano() != mt) {
			err = fmt.Errorf("%q: what is staged is %w: written after it was verified; the next session verifies it again", e.Path, ErrUnverified)
		}
		if err != nil {
			if traceOn {
				r.trRechecked(i)
			}
			return err
		}
	}
	if traceOn {
		r.trRechecked(-1)
	}
	return nil
}

// ErrExists is a top-level name the receiving directory already holds
// (the error names it): nothing is replaced.
var ErrExists = errors.New("exists in the receiving directory")

// move renames top from the stage into place, never replacing a name the
// directory holds (spec Commit.tla Rename).
func (r *receiver) move(top string) error {
	if _, err := r.root.Lstat(top); !errors.Is(err, fs.ErrNotExist) {
		return &ExistsError{top}
	}
	err := rename(r.root, path.Join(r.stage, top), top)
	if errors.Is(err, fs.ErrExist) {
		return &ExistsError{top}
	}
	return err
}

// placed checks that top, which a stopped commit moved into place, is still
// this offer's: every manifest entry under it is in dir, a directory as a
// directory, a file with the manifest's size and BLAKE3 root. Someone may have
// deleted it and made another since; that one is ErrNotOurs, and stays
// (review 2026-11-17 #2, finding B; spec Commit.tla Rename).
func (r *receiver) placed(top string) error {
	if _, err := r.root.Lstat(top); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%q is %w", top, errGone)
	} else if err != nil {
		return err
	}
	for _, e := range r.m.Entries {
		if e.Path != top && !strings.HasPrefix(e.Path, top+"/") {
			continue
		}
		if !r.holds(e) {
			return fmt.Errorf("%q in the receiving directory is %w: its content is not the offered one", e.Path, ErrNotOurs)
		}
	}
	return nil
}

// holds reports whether dir holds entry e as the manifest has it.
func (r *receiver) holds(e Entry) bool {
	fi, err := r.root.Lstat(e.Path)
	switch {
	case err != nil:
		return false
	case e.Dir:
		return fi.IsDir()
	case !fi.Mode().IsRegular() || fi.Size() != e.Size:
		return false
	}
	f, err := r.root.Open(e.Path)
	if err != nil {
		return false
	}
	defer f.Close() //nolint:errcheck
	sum, err := verified.Sum(f)
	return err == nil && sum == root(e)
}

// mayLand is Receiving.Landing's word.
func (r *receiver) mayLand() error {
	if r.landing == nil {
		return nil
	}
	done, err := r.landing()
	r.hold = done
	return err
}

// letGo runs Landing's done, once.
func (r *receiver) letGo() {
	if done := r.hold; done != nil {
		r.hold = nil
		done()
	}
}

// writeIntent writes the intent record and puts it on stable storage.
func (r *receiver) writeIntent() error {
	in := intent{Manifest: r.sum, Offer: r.frames[0], As: r.as}
	if len(r.frames) > 1 {
		in.Offer, in.Frames = nil, r.frames
	}
	if r.writing != nil {
		if err := r.writing(intentName, 0); err != nil {
			return err
		}
	}
	f, err := r.sr.OpenFile(intentName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if err = json.NewEncoder(w).Encode(in); err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return r.syncDir(r.sr)
}

// syncDir syncs root's directory; not on Windows.
func (r *receiver) syncDir(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	return err
}

// syncDirs puts the offer's directories' entries on stable storage,
// deepest first, before the renames (review 2026-11-17, F5); not on
// Windows (see commit).
func (r *receiver) syncDirs() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	var dirs []string
	seen := map[string]bool{}
	for _, e := range r.m.Entries {
		d := path.Dir(e.Path)
		if e.Dir {
			d = e.Path
		}
		if d != "." && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	slices.SortFunc(dirs, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	for _, d := range dirs {
		f, err := r.sr.Open(d)
		if err != nil {
			return err
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func countBytes(m Manifest) (n int64) {
	for _, e := range m.Entries {
		n += e.Size
	}
	return n
}

func countFiles(m Manifest) int {
	n := 0
	for _, e := range m.Entries {
		if !e.Dir {
			n++
		}
	}
	return n
}
