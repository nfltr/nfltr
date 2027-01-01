// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/verified"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

const chunk = 256 << 10

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// bucket is a receive into an in-memory store with parts of two chunks, and
// what its owner was told.
type bucket struct {
	t     *testing.T
	store *xfertest.Objects
	src   *xfer.Source
	want  map[string][]byte // the source's files
	dir   string            // the stages
	set   xfer.Receiving    // more of the receive

	mu     sync.Mutex
	stored []string // the folders told of
	files  []xfer.Stored
	heard  xfer.Answer // the sender's last
	tries  int
}

func newBucket(t *testing.T, sizes ...int) *bucket {
	t.Helper()
	top := filepath.Join(t.TempDir(), "data")
	b := &bucket{t: t, store: &xfertest.Objects{}, want: map[string][]byte{}, dir: filepath.Join(t.TempDir(), "stages")}
	rnd := rand.NewChaCha8([32]byte{1})
	must(t, os.MkdirAll(filepath.Join(top, "sub", "empty"), 0o755))
	for i, n := range sizes {
		p := make([]byte, n)
		_, _ = rnd.Read(p)
		name := fmt.Sprintf("sub/%d é.bin", i)
		must(t, os.WriteFile(filepath.Join(top, name), p, 0o600))
		b.want["data/"+name] = p
	}
	var err error
	b.src, err = xfer.NewSource([]string{top})
	must(t, err)
	return b
}

// receive is one receive into the folder into, over sessions of an in-memory
// transport.
func (b *bucket) receive(into string) (xfer.Answer, error) {
	b.tries++
	var wg sync.WaitGroup
	defer wg.Wait()
	open := func(context.Context) (xfer.Session, error) {
		mine, theirs := xfertest.Pipe()
		wg.Go(func() {
			a, _, err := b.src.Serve(theirs)
			_ = theirs.Close()
			if err == nil && !a.Part || a.Message != "" {
				b.mu.Lock()
				b.heard = a
				b.mu.Unlock()
			}
		})
		return mine, nil
	}
	first, _ := open(b.t.Context())
	set := b.set
	set.Dir, set.Objects, set.Into, set.Open = b.dir, b.store, into, open
	set.K = max(set.K, 1)
	set.Stored = func(into string, files []xfer.Stored) {
		b.stored, b.files = append(b.stored, into), files
	}
	xfer.ObjectParts(&set, 2*chunk)
	return xfer.ReceiveFrom(b.t.Context(), first, set)
}

// whole checks that the store holds the transfer once, in folder, and nothing
// else, and this machine none of its bytes.
func (b *bucket) whole(folder string) {
	b.t.Helper()
	got := b.store.Files()
	for name, p := range b.want {
		if !bytes.Equal(got[folder+"/"+name], p) || got[folder+"/"+name] == nil {
			b.t.Fatalf("%s is not in the store with its bytes (it holds %q)", name, slices.Sorted(maps.Keys(got)))
		}
	}
	if len(got) != len(b.want) || b.store.Under() != 0 {
		b.t.Fatalf("the store holds %q and %d uploads: want one copy of the files, and no upload", slices.Sorted(maps.Keys(got)), b.store.Under())
	}
	if p := b.here("part-"); len(p) != 0 {
		b.t.Fatalf("%q are still here", p)
	}
}

// here are the files of the stages whose names begin with what.
func (b *bucket) here(what string) []string {
	ps, _ := filepath.Glob(filepath.Join(b.dir, "*", xfer.StagePrefix+what+"*"))
	return ps
}

// noneBroken checks that whatever shows in the store is whole.
func (b *bucket) noneBroken() {
	b.t.Helper()
	for name, p := range b.store.Files() {
		if want, ok := b.want[name[strings.Index(name, "data/"):]]; !ok || !bytes.Equal(want, p) {
			b.t.Fatalf("the store shows %q with %d bytes that are not the file's", name, len(p))
		}
	}
}

// Files of every size land whole under the transfer's folder, over one
// session and several, and their trees check what is read back.
func TestObjectsLandWhole(t *testing.T) {
	t.Parallel()
	for _, k := range []int{1, 3} {
		b := newBucket(t, 0, 1, chunk, chunk+1, 2*chunk, 2*chunk+1, 9*chunk+5)
		b.set.K = k
		b.set.Committed = func(_ *xfer.Answer, names []string) {
			if !slices.Equal(names, []string{"data"}) || len(b.stored) != 1 {
				t.Errorf("Committed(%q) after Stored(%q)", names, b.stored)
			}
		}
		if a, err := b.receive("in/one"); err != nil || !a.OK || a.Files != 7 || !b.heard.OK {
			t.Fatalf("%d sessions: %+v, %v; the sender heard %+v", k, a, err, b.heard)
		}
		b.whole("in/one")
		if len(b.files) != 7 {
			t.Fatalf("told of %d files, want 7", len(b.files))
		}
		for _, f := range b.files {
			e, p := b.src.Manifest.Entries[f.Index], b.store.Files()[f.Name]
			if f.Tag == "" || f.Name != "in/one/"+e.Path {
				t.Errorf("told of %+v for %q", f, e.Path)
			}
			if f.Tree == "" {
				if len(p) > chunk {
					t.Errorf("%q has no tree", f.Name)
				}
				continue
			}
			nodes, err := os.Open(f.Tree)
			must(t, err)
			tr := verified.Tree{Root: rootOf(t, e.BLAKE3), Size: e.Size}
			for at := 0; at < len(p); at += chunk {
				if !tr.ChunkFrom(nodes, p[at:min(len(p), at+chunk)], int64(at)) {
					t.Errorf("%q: its tree does not check byte %d", f.Name, at)
				}
			}
			_ = nodes.Close()
		}
	}
}

func rootOf(t *testing.T, hex string) (r [32]byte) {
	t.Helper()
	_, err := fmt.Sscanf(hex, "%x", new([]byte))
	must(t, err)
	var p []byte
	_, _ = fmt.Sscanf(hex, "%x", &p)
	copy(r[:], p)
	return r
}

var errStore = errors.New("AccessDenied: key 12345, bucket secret-name")

// The store fails each of its requests in turn, before the request has its
// effect or after (the answer is lost). Then the sender hears a plain reason,
// no file that is not whole shows, nobody is told of files, and the next
// receive goes on to exactly one whole copy, with no upload left behind. The
// journal's last line may also be lost, as when the machine stops while it is
// written.
func TestObjectsStoreFailsAtEachRequest(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"refused", "lost", "lost, and the journal's last line"} {
		t.Run(how, func(t *testing.T) { t.Parallel(); failEach(t, how) })
	}
}

func failEach(t *testing.T, how string) {
	for at, done := 1, false; !done; at++ {
		b := newBucket(t, 0, 3*chunk+5, 3)
		var mu sync.Mutex
		n, what := 0, ""
		b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			mu.Lock()
			defer mu.Unlock()
			if n++; n != at {
				return nil, nil
			}
			if what = request; how == "refused" {
				return errStore, nil
			}
			return nil, errStore
		}
		a, err := b.receive("in/one")
		if what == "" { // more requests than there are
			if done = true; err != nil || at < 10 {
				t.Fatalf("%d requests were made, %v", at-1, err)
			}
			continue
		}
		at := fmt.Sprintf("request %d (%s) %s", at, what, how)
		se := new(xfer.StorageError)
		if !errors.As(err, &se) || !errors.Is(err, errStore) || !errors.Is(err, xfer.ErrRefused) || a.OK {
			t.Fatalf("%s: %+v, %v: want a *StorageError with the store's own error", at, a, err)
		}
		if b.heard.OK || !strings.Contains(b.heard.Message, "cannot save files at the moment") || strings.Contains(b.heard.Message, "secret") || strings.Contains(b.heard.Message, "bucket") {
			t.Fatalf("%s: the sender heard %+v", at, b.heard)
		}
		if len(b.stored) != 0 {
			t.Fatalf("%s: told of %q", at, b.stored)
		}
		b.noneBroken()
		if strings.Contains(how, "journal") {
			b.tear()
		}
		if a, err := b.receive("in/two"); err != nil || !a.OK || !b.heard.OK {
			t.Fatalf("%s, then again: %+v, %v", at, a, err)
		}
		b.whole("in/one")
		if len(b.stored) != 1 || b.stored[0] != "in/one" {
			t.Fatalf("%s: told of %q", at, b.stored)
		}
	}
}

// tear cuts the journal's last line off in its middle, but for one that says
// an upload is being begun: no request goes before that one is whole.
func (b *bucket) tear() {
	for _, p := range b.here("journal") {
		j, err := os.ReadFile(p)
		must(b.t, err)
		lines := bytes.SplitAfter(j, []byte("\n"))
		last := lines[len(lines)-2]
		if len(lines) > 2 && !bytes.Contains(last, []byte(`"begin"`)) {
			must(b.t, os.Truncate(p, int64(len(j)-len(last)/2)))
		}
	}
}

// The next receive asks for what is missing alone.
func TestObjectsResume(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 40*chunk)
	n := 0
	var mu sync.Mutex
	b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		mu.Lock()
		defer mu.Unlock()
		if request == "Part" {
			n++
		}
		if n > 10 {
			return errStore, nil
		}
		return nil, nil
	}
	if _, err := b.receive("one"); err == nil {
		t.Fatal("want a failure")
	}
	b.store.Hook = nil
	var held int64
	b.set.Start = func(_, h int64) { held = h }
	if _, err := b.receive("two"); err != nil {
		t.Fatal(err)
	}
	if held < 20*chunk { // ten parts of two chunks
		t.Fatalf("%d chunks were held after ten parts of two reached the store", held/chunk)
	}
	b.whole("one")
}

// A store that dropped an upload under way, or that has no object though the
// upload is gone: the file is sent again, and the sender told nothing final.
func TestObjectsDroppedUploadIsSentAgain(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"Part", "Complete"} {
		b := newBucket(t, 9*chunk, 3)
		var once sync.Once
		b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			if request == when {
				once.Do(b.store.Drop)
			}
			return nil, nil
		}
		a, err := b.receive("one")
		if err == nil || a.OK || a.Message != "" || errors.Is(err, xfer.ErrRefused) || b.heard.Message != "" {
			t.Fatalf("dropped before %s: %+v, %v; the sender heard %+v: want a cut", when, a, err, b.heard)
		}
		for range 3 {
			if a, err = b.receive("two"); err == nil {
				break
			}
		}
		if err != nil || !a.OK {
			t.Fatalf("dropped before %s, then again: %+v, %v", when, a, err)
		}
		b.whole("one")
	}
}

// The other parts of a file whose upload the store dropped are on their way
// then: none of them begins an upload that nobody notes, and what the sender
// hears is no answer.
func TestObjectsDroppedWithPartsOnTheirWay(t *testing.T) {
	t.Parallel()
	for range 10 {
		b := newBucket(t, 24*chunk) // 12 parts, four of them at once
		var mu sync.Mutex
		begun, parts, all := 0, 0, make(chan struct{})
		b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			mu.Lock()
			switch request {
			case "Begin":
				begun++
			case "Part":
				if parts++; parts == 4 {
					b.store.Drop()
					close(all)
				}
			}
			mu.Unlock()
			if request == "Part" {
				<-all
			}
			return nil, nil
		}
		if a, err := b.receive("one"); err == nil || a.OK || a.Message != "" || b.heard.Message != "" {
			t.Fatalf("dropped: %+v, %v; the sender heard %+v: want a cut", a, err, b.heard)
		}
		if begun != 1 {
			t.Fatalf("%d uploads were begun by a receive whose first was dropped, want no second", begun)
		}
		if a, err := b.receive("two"); err != nil || !a.OK {
			t.Fatalf("again: %+v, %v", a, err)
		}
		b.whole("one")
	}
}

// The same files once more are answered from what the store has: nothing is
// sent, and there is one copy. Once the owner took them out they are a
// transfer like any.
func TestObjectsSameTransferTwice(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 9*chunk, 3)
	_, err := b.receive("one")
	must(t, err)
	parts := 0
	b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Part" {
			parts++
		}
		return nil, nil
	}
	b.set.K = 1
	if a, err := b.receive("two"); err != nil || !a.OK || parts != 0 {
		t.Fatalf("again: %+v, %v, %d parts sent", a, err, parts)
	}
	b.whole("one")
	b.store.Remove()
	b.store.Hook = nil
	if a, err := b.receive("three"); err != nil || !a.OK {
		t.Fatalf("after they were taken out: %+v, %v", a, err)
	}
	b.whole("three")
}

// Landing's refusal comes before the first object.
func TestObjectsLandingRefuses(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 9*chunk, 0)
	b.set.Landing = func() (func(), error) { return nil, errors.New("revoked") }
	if a, err := b.receive("one"); a.OK || a.Message != "revoked" || b.heard.Message != "revoked" || len(b.store.Files()) != 0 {
		t.Fatalf("%+v, %v; the store shows %d files", a, err, len(b.store.Files()))
	}
}

// A store that answers late holds the sender up: of the transfer no more is
// here than the parts that wait and those the sessions write.
func TestObjectsSlowStoreHoldsTheSenderUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBucket(t, 100*chunk)
		b.set.K = 2
		full, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		b.store.Hook = func(ctx context.Context, request, _ string) (refuse, lose error) {
			if request == "Part" {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return nil, nil
		}
		b.set.File = func(_ int, done, _ int64) {
			if done >= 16*chunk { // eight parts of two chunks
				once.Do(func() { close(full) })
			}
		}
		end := make(chan error, 1)
		go func() { _, err := b.receive("one"); end <- err }()
		<-full
		synctest.Wait()
		if n := len(b.here("part-")); n > 8+2*2 {
			t.Errorf("%d parts are here", n)
		}
		select {
		case err := <-end:
			t.Fatalf("the receive ended (%v) and the store had nothing", err)
		default:
		}
		close(release)
		must(t, <-end)
		b.whole("one")
	})
}

// A stop of the receive while the store answers nothing ends it.
func TestObjectsStopWhileTheStoreHangs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBucket(t, 30*chunk)
		b.store.Hook = func(ctx context.Context, request, _ string) (refuse, lose error) {
			if request == "Part" {
				<-ctx.Done()
			}
			return nil, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		mine, theirs := xfertest.Pipe()
		go func() { _, _, _ = b.src.Serve(theirs); _ = theirs.Close() }()
		time.AfterFunc(time.Minute, cancel)
		began := time.Now()
		a, err := xfer.ReceiveFrom(ctx, mine, xfer.Receiving{Dir: b.dir, K: 1, Objects: b.store, Into: "one"})
		if err == nil || a.OK || time.Since(began) != time.Minute || len(b.store.Files()) != 0 {
			t.Fatalf("%+v, %v after %s", a, err, time.Since(began))
		}
	})
}

// Two receives of the same files: the second is told that the first runs.
func TestObjectsConcurrentReceiveIsBusy(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 9*chunk)
	in, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.store.Hook = func(context.Context, string, string) (refuse, lose error) {
		once.Do(func() { close(in); <-release })
		return nil, nil
	}
	end := make(chan error, 1)
	go func() { _, err := b.receive("one"); end <- err }()
	<-in
	c := &bucket{t: t, store: b.store, src: b.src, dir: b.dir}
	if _, err := c.receive("two"); !errors.As(err, new(*xfer.StageBusyError)) {
		t.Errorf("the second: %v, want busy", err)
	}
	must(t, xfer.TendObjects(t.Context(), b.dir, b.store, true, nil)) // leaves the one that runs alone
	close(release)
	must(t, <-end)
	b.whole("one")
}

// A process that stopped while it made the objects: TendObjects makes the
// rest and tells the owner, without the sender.
func TestTendObjectsFinishes(t *testing.T) {
	t.Parallel()
	for at := 1; at <= 7; at++ { // of three Completes, Empties and Stats each
		b := newBucket(t, 9*chunk, 3, 0)
		b.set.Note = "from ann"
		n, placed := 0, false
		var mu sync.Mutex
		b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			mu.Lock()
			defer mu.Unlock()
			if request == "Complete" || request == "Empty" || request == "Stat" {
				if n++; n >= at {
					placed = true
					return nil, errStore
				}
			}
			return nil, nil
		}
		if _, err := b.receive("one"); err == nil && at < 7 {
			t.Fatal("want a failure")
		}
		b.store.Hook = nil
		var told []string
		finish := func(into, from string) xfer.Receiving {
			return xfer.Receiving{
				Stored:    func(into string, files []xfer.Stored) { told = append(told, fmt.Sprint(into, " ", len(files))) },
				Committed: func(a *xfer.Answer, names []string) { told = append(told, from+fmt.Sprint(names, a.OK, a.Files)) },
			}
		}
		for range 2 { // the second finds nothing to do
			must(t, xfer.TendObjects(t.Context(), b.dir, b.store, false, finish))
		}
		b.whole("one")
		if want := []string{"one 3", "from ann[data] true 3"}; placed && !slices.Equal(told, want) {
			t.Fatalf("stopped at %d: told %q, want %q", at, told, want)
		}
	}
}

// A transfer nobody went on with for a week is given up: nothing of it stays
// in the store or here. A younger one stays, however often it is looked at.
func TestTendObjectsGivesUpOldOnes(t *testing.T) {
	t.Parallel()
	for _, every := range []bool{false, true} {
		b := newBucket(t, 9*chunk)
		b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			if request == "Complete" || request == "Begin" && every { // a Begin whose answer was lost, too
				return nil, errStore
			}
			if request == "Stat" {
				return errStore, nil
			}
			return nil, nil
		}
		_, _ = b.receive("one")
		b.store.Hook = nil
		if every {
			if b.store.Under() != 1 {
				t.Fatalf("%d uploads", b.store.Under())
			}
		} else {
			b.store.Remove()
		}
		age := func(d time.Duration) {
			for _, p := range b.here("journal") {
				must(t, os.Chtimes(p, time.Now().Add(-d), time.Now().Add(-d)))
			}
		}
		if !every {
			age(xfer.StageLife - time.Hour)
			must(t, xfer.TendObjects(t.Context(), b.dir, b.store, false, nil))
			if len(b.here("journal")) != 1 {
				t.Fatal("a young transfer was given up")
			}
			fi, err := os.Stat(b.here("journal")[0])
			must(t, err)
			if time.Since(fi.ModTime()) < xfer.StageLife-2*time.Hour {
				t.Fatal("a look at it made it young again")
			}
			age(xfer.StageLife + time.Hour)
		}
		must(t, xfer.TendObjects(t.Context(), b.dir, b.store, every, nil))
		if es, _ := os.ReadDir(b.dir); len(es) != 0 || b.store.Under() != 0 {
			t.Fatalf("%d stages and %d uploads are left", len(es), b.store.Under())
		}
	}
	must(t, xfer.TendObjects(t.Context(), filepath.Join(t.TempDir(), "none"), &xfertest.Objects{}, false, nil))
}

// An upload a store keeps when Abort fails stays noted here for the next look.
func TestTendObjectsKeepsWhatItCouldNotAbort(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 9*chunk)
	fail := true
	b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if fail && (request == "Complete" || request == "Abort" || request == "Stat") {
			return errStore, nil
		}
		return nil, nil
	}
	_, _ = b.receive("one")
	if err := xfer.TendObjects(t.Context(), b.dir, b.store, true, nil); !errors.Is(err, errStore) {
		t.Fatalf("%v, want the store's error", err)
	}
	fail = false
	must(t, xfer.TendObjects(t.Context(), b.dir, b.store, true, nil))
	if es, _ := os.ReadDir(b.dir); len(es) != 0 || b.store.Under() != 0 {
		t.Fatalf("%d stages and %d uploads are left", len(es), b.store.Under())
	}
}

// Bytes the disk changed while they waited for the store are not sent to it.
func TestObjectsPartChangedHereIsNotSent(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 9*chunk)
	hold := make(chan struct{})
	b.store.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Begin" {
			<-hold
		}
		return nil, nil
	}
	b.set.File = func(_ int, done, size int64) {
		if done == size {
			f, err := os.OpenFile(b.here("part-*-2")[0], os.O_WRONLY, 0)
			if err == nil {
				_, err = f.WriteAt([]byte("other"), 9)
				_ = f.Close()
			}
			if err != nil {
				t.Error(err)
			}
			close(hold)
		}
	}
	_, err := b.receive("one")
	if !errors.Is(err, xfer.ErrUnverified) {
		t.Fatalf("%v, want unverified", err)
	}
	b.noneBroken()
	b.set.File = nil
	b.store.Hook = nil
	_, err = b.receive("one")
	must(t, err)
	b.whole("one")
}

// A name the store does not take is refused before anything is sent.
func TestObjectsNameTooLong(t *testing.T) {
	t.Parallel()
	b := newBucket(t, 3)
	a, err := b.receive(strings.Repeat("x", 1020))
	if err == nil || !strings.Contains(a.Message, "the name is too long for this inbox") {
		t.Fatalf("%+v, %v", a, err)
	}
}

// The store of these tests does what a real one does.
func TestObjectsOfTests(t *testing.T) {
	t.Parallel()
	o := &xfertest.Objects{}
	xfertest.ObjectsContract(t, o, "x", chunk, func(name string) ([]byte, error) { return o.Files()[name], nil })
}
