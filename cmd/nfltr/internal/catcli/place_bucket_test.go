// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

// memBucket is a bucket in memory, for an inbox at setting.
type memBucket struct {
	xfertest.Objects
	setting string
	mu      sync.Mutex
	test    error // Test's outcome
	fault   func(ctx context.Context, request, object string) (refuse, lose error)
}

var memBuckets sync.Map // by its endpoint

func init() {
	real := openBucket
	openBucket = func(l s3.Location, quick bool) objectStore {
		if b, ok := memBuckets.Load(l.Endpoint); ok {
			return b.(*memBucket) //nolint:forcetypeassert // the map's own
		}
		return real(l, quick)
	}
}

func newMemBucket(t *testing.T) *memBucket {
	at := "http://" + strings.ToLower(rand.Text()) + ".test"
	l, err := s3.New("s3://files/in box", at)
	if err != nil {
		t.Fatal(err)
	}
	b := &memBucket{setting: l.String()}
	b.Hook = func(ctx context.Context, request, object string) (refuse, lose error) {
		b.mu.Lock()
		f := b.fault
		b.mu.Unlock()
		if f == nil {
			return nil, nil
		}
		return f(ctx, request, object)
	}
	memBuckets.Store(at, b)
	t.Cleanup(func() { memBuckets.Delete(at) })
	return b
}

func (b *memBucket) List(ctx context.Context, prefix string, f func(s3.Object) error) error {
	if b.Hook != nil {
		if refuse, lose := b.Hook(ctx, "List", prefix); refuse != nil || lose != nil {
			return cmpErr(refuse, lose)
		}
	}
	files := b.Files()
	for _, k := range slices.Sorted(maps.Keys(files)) {
		if strings.HasPrefix(k, prefix) {
			if err := f(s3.Object{Key: k, Size: int64(len(files[k])), ETag: xfertest.Tag(files[k])}); err != nil {
				return err
			}
		}
	}
	return nil
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

type memReader struct {
	b         *memBucket
	name, tag string
}

func (b *memBucket) Read(_ context.Context, name, tag string, _ int64) xfer.FileReader {
	return memReader{b, name, tag}
}

func (r memReader) Close() error { return nil }

func (r memReader) ReadAt(p []byte, off int64) (int, error) {
	if r.b.Hook != nil {
		if refuse, lose := r.b.Hook(context.Background(), "Get", r.name); refuse != nil || lose != nil {
			return 0, cmpErr(refuse, lose)
		}
	}
	f, ok := r.b.Files()[r.name]
	if !ok || xfertest.Tag(f) != r.tag {
		return 0, s3.ErrOther
	}
	return bytes.NewReader(f).ReadAt(p, off)
}

var _ io.ReaderAt = memReader{}

func (b *memBucket) Test(context.Context) error { b.mu.Lock(); defer b.mu.Unlock(); return b.test }

// fails sets the bucket's Hook while something may be asking it.
func (b *memBucket) fails(f func(ctx context.Context, request, object string) (refuse, lose error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fault = f
}

func (b *memBucket) works(err error) { b.mu.Lock(); defer b.mu.Unlock(); b.test = err }

// in are the files of the inbox, by their name under its prefix.
func (b *memBucket) in() (out []string) {
	for k := range b.Files() {
		out = append(out, strings.TrimPrefix(k, "in box/"))
	}
	slices.Sort(out)
	return out
}

// bucketInbox is an inbox of members in a bucket, with its log.
type bucketInbox struct {
	*memBucket
	log string
	s   *inboxd.RecvService
}

func newBucketInbox(t *testing.T) *bucketInbox {
	b := &bucketInbox{memBucket: newMemBucket(t), log: filepath.Join(t.TempDir(), "inbox.log")}
	b.restart()
	return b
}

// restart is another process at the same inbox.
func (b *bucketInbox) restart() {
	buckets.Lock()
	delete(buckets.m, b.beside()+"\x00"+b.setting)
	buckets.Unlock()
	b.s = newRecvService(b.setting, nil, nil, &inboxLog{path: b.log, links: func() bool { return true }, linkRelay: hereRelay})
}

func (b *bucketInbox) beside() string { return itemsBeside(b.log).dir }

func (b *bucketInbox) send(t *testing.T, src *xfer.Source) served {
	t.Helper()
	return serveAll(src, recvOver(t, b.s.Session, transferOf(t, src, 1)))[0]
}

func (b *bucketInbox) listed(t *testing.T) []inboxEntry {
	t.Helper()
	es, err := readInboxLog(b.log)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// failed is a send that the inbox could not save, once its receive let go of
// what it keeps: its entry comes last.
func (b *bucketInbox) failed(t *testing.T, src *xfer.Source) (served, inboxEntry) {
	t.Helper()
	before := len(b.listed(t))
	r := b.send(t, src)
	if r.a.OK {
		t.Fatalf("sent: %+v", r)
	}
	for range 1000 {
		if es := b.listed(t); len(es) > before {
			return r, es[len(es)-1]
		}
		time.Sleep(10 * time.Millisecond) //realclock: the receive ends in goroutines of its own on real files
	}
	t.Fatal("a failed send is not listed")
	return r, inboxEntry{}
}

// What a member sends is in a folder of its own in the bucket, listed with it,
// and can be sent on by a link, its big files not read to be hashed. The same
// files once more are answered from there. A file replaced or taken out in the
// bucket is not served, and the refusal says nothing of a bucket.
func TestBucketInboxOfMembers(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, small, big := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "a.bin"), filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if r := b.send(t, src); !r.a.OK {
			t.Fatalf("%+v", r)
		}
	}
	es, in := b.listed(t), b.in()
	if len(es) != 1 || es[0].Status != "done" || es[0].Name != "a.bin, b.bin" || len(in) != 2 || !strings.HasPrefix(es[0].Folder, "s3://files/in box/20") {
		t.Fatalf("listed %+v, the bucket has %q", es, in)
	}
	folder := path.Base(es[0].Folder)
	for name, want := range map[string][]byte{"a.bin": small, "b.bin": big} {
		if !bytes.Equal(b.Files()["in box/"+folder+"/"+name], want) {
			t.Fatalf("%s is not in %s whole", name, folder)
		}
	}
	its := itemsBeside(b.log)
	var gets atomic.Int32
	b.Hook = func(_ context.Context, request, name string) (refuse, lose error) {
		if request == "Get" && strings.HasSuffix(name, "b.bin") {
			gets.Add(1)
		}
		return nil, nil
	}
	var it item
	if err := its.read(1, ".json", &it); err != nil {
		t.Fatal(err)
	}
	if _, err := it.source(t.TempDir()); err == nil { // no tree there: it is read
		if gets.Load() == 0 {
			t.Error("a file with no tree here was not read")
		}
	} else {
		t.Fatal(err)
	}
	gets.Store(0)
	if _, err := it.source(its.dir); err != nil || gets.Load() != 0 {
		t.Fatalf("a file whose tree is here was read %d times to be hashed, %v", gets.Load(), err)
	}
	r := newRelayOfLinks()
	stop := r.serving(its)
	defer func() { stop() }()
	link := its.give(1, hereRelay, false)
	if link.Error != "" {
		t.Fatal(link.Error)
	}
	got := t.TempDir()
	if a, err := r.download(t, link.Address, got); err != nil || !a.OK {
		t.Fatalf("download: %+v, %v", a, err)
	}
	if x, _ := os.ReadFile(filepath.Join(got, "b.bin")); !bytes.Equal(x, big) {
		t.Fatal("the link served something else")
	}
	// A code gives the same files.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		codeServer{s: its, open: newFakeShares().share, every: 10 * time.Millisecond}.run(ctx)
	}()
	code := its.giveCode(1)
	cancel()
	<-done
	if code.Code == "" || code.Error != "" {
		t.Fatalf("%+v, want a code", code)
	}
	for what, fail := range map[string]func(){
		"a replaced file": func() { b.Damage("b.bin") },
		"a refused read": func() {
			b.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
				if request == "Get" {
					return &s3.Error{Status: 403, Code: "AccessDenied"}, nil
				}
				return nil, nil
			}
		},
	} {
		fail()
		a, err := r.download(t, link.Address, t.TempDir())
		if said := fmt.Sprint(a, err); err == nil || strings.Contains(said, "bucket") || strings.Contains(said, "s3") || strings.Contains(said, "store") {
			t.Fatalf("%s: whoever has the link hears %s", what, said)
		}
	}
	b.Hook = nil
	if err := its.check(1); err == nil || !strings.Contains(err.Error(), itemChanged) {
		t.Fatalf("a replaced file checks as %v", err)
	}
	b.Remove()
	if err := its.check(1); err == nil || !strings.Contains(err.Error(), itemGone) {
		t.Fatalf("a deleted file checks as %v", err)
	}
	// Sent again they are another transfer, in another folder.
	if r := b.send(t, src); !r.a.OK || len(b.listed(t)) != 2 || len(b.in()) != 2 || strings.HasPrefix(b.in()[0], folder) {
		t.Fatalf("%+v; listed %+v, the bucket has %q", r, b.listed(t), b.in())
	}
	// Its hash trees go with an item.
	if err := its.clear(2); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(its.dir, "2.*")); len(left) != 0 {
		t.Fatalf("%q are left of an item", left)
	}
}

// A store that fails: the sender hears a plain reason and what to do, the owner
// the store's, and the same cp later sends the rest.
func TestBucketInboxWhoseStoreFails(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, _, _ := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	b.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Complete" {
			return &s3.Error{Status: 403, Code: "AccessDenied"}, nil
		}
		return nil, nil
	}
	r, e := b.failed(t, src)
	if !strings.Contains(r.a.Message, "run the same command again later") || strings.Contains(r.a.Message, "bucket") {
		t.Fatalf("the sender hears %+v", r)
	}
	if e.Status != "partial" || !strings.Contains(e.Message, "s3:PutObject") {
		t.Fatalf("the owner reads %+v", e)
	}
	b.Hook = nil
	if r := b.send(t, src); !r.a.OK || r.sent > 1<<20 {
		t.Fatalf("again: %+v, want the rest alone sent", r)
	}
	if in := b.in(); len(in) != 1 || b.Under() != 0 {
		t.Fatalf("the bucket has %q and %d uploads", in, b.Under())
	}
}

// The process ends while a transfer's files are put in place: the next one puts
// the rest there and lists them once, before it receives anything, with nobody
// sending. A grant's sender then reads its receipt.
func TestBucketInboxFinishesWhatAStopLeft(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, _, _ := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "a.bin"), filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	var done atomic.Int32
	b.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Complete" && done.Add(1) > 1 {
			return errors.New("the process has gone"), nil
		}
		return nil, nil
	}
	b.failed(t, src)
	b.Hook = nil
	b.restart()
	_, leave, why := bucketAt(b.setting, b.beside()).Take(t.Context(), 1, new(inboxd.Turn))
	if why != nil {
		t.Fatal(why)
	}
	leave()
	es := slices.DeleteFunc(b.listed(t), func(e inboxEntry) bool { return e.Status != "done" })
	if len(es) != 1 || es[0].Name != "a.bin, b.bin" || es[0].Sender == "" || len(b.in()) != 2 || b.Under() != 0 {
		t.Fatalf("listed %+v, the bucket has %q", es, b.in())
	}
	if err := itemsBeside(b.log).check(es[0].ID); err != nil {
		t.Fatal(err)
	}
	if r := b.send(t, src); !r.a.OK || r.sent != 0 || len(b.in()) != 2 {
		t.Fatalf("its sender comes again: %+v, the bucket has %q", r, b.in())
	}

	synctest.Test(t, func(t *testing.T) {
		b := newGrantLab(t, true)
		g, to := b.link(nil)
		b.up()
		b.bucket.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
			if request == "Stat" { // the file is there, and nobody knows
				return nil, errors.New("the process has gone")
			}
			return nil, nil
		}
		src := fileOf(t, "a", 3<<20)
		if a, err := b.send(outsider{to: to}, src); err == nil && a.OK {
			t.Fatalf("%+v", a)
		}
		b.stop()
		b.bucket.Hook = nil
		buckets.Lock()
		delete(buckets.m, b.s.Dir+"\x00"+b.inbox)
		buckets.Unlock()
		p := bucketAt(b.inbox, b.s.Dir)
		p.tend(t.Context())
		st, err := b.s.State(g.ID)
		if err != nil || len(st.Transfers) != 1 {
			t.Fatal(st, err)
		}
		for _, x := range st.Transfers {
			if !x.Landed {
				t.Error("a transfer that was finished is not noted in its grant")
			}
		}
		b.up()
		b.sent(outsider{to: to}, src)
		es, _ := readInboxLog(b.log)
		if len(es) != 1 || es[0].Sender != g.Label() || len(b.inInbox()) != 1 {
			t.Fatalf("listed %+v, the inbox has %q", es, b.inInbox())
		}
		b.stop()
	})
}

// Eight transfers run at once; the next waits for its place, and is told to come
// later when there is none for long.
func TestBucketInboxTakesEightAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, bucketInboxTakesEightAtOnce)
}

func bucketInboxTakesEightAtOnce(t *testing.T) {
	b := newBucketInbox(t)
	p := bucketAt(b.setting, b.beside())
	var leaves []func()
	for range bucketAtOnce {
		k, leave, why := p.Take(t.Context(), 4, new(inboxd.Turn))
		if why != nil || k != 1 { // of the four a cp asks for
			t.Fatalf("%d sessions, %v; want 1", k, why)
		}
		leaves = append(leaves, leave)
	}
	dir, _, _ := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	c := recvOver(t, b.s.Session, transferOf(t, src, 1))
	_ = c.SetDeadline(time.Time{})
	if r := serveAll(src, c)[0]; r.a.OK || r.a.Refused != inboxd.RefusedBusy || !strings.Contains(r.a.Message, "try again later") {
		t.Fatalf("the ninth: %+v", r)
	}
	leaves[0]()
	b.restartService()
	if r := b.send(t, src); !r.a.OK {
		t.Fatalf("after one ended: %+v", r)
	}
}

func (b *bucketInbox) restartService() {
	b.s = newRecvService(b.setting, nil, nil, b.s.Log.(*inboxLog))
}

// An inbox that is off, or somewhere else now, still ends in the bucket what
// nobody goes on with: a week after its last byte.
func TestBucketOfBeforeIsTended(t *testing.T) {
	t.Parallel()
	b := newBucketInbox(t)
	dir, _, _ := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	b.Hook = func(_ context.Context, request, _ string) (refuse, lose error) {
		if request == "Part" {
			return errors.New("away"), nil
		}
		return nil, nil
	}
	b.failed(t, src)
	b.Hook = nil
	if b.Under() != 1 {
		t.Fatalf("%d uploads under way", b.Under())
	}
	b.restart()
	old := time.Now().Add(-xfer.StageLife - time.Hour)
	js, _ := filepath.Glob(filepath.Join(b.beside(), "store", "*", membersDir, "*", xfer.StagePrefix+"journal"))
	if len(js) != 1 {
		t.Fatalf("journals %q", js)
	}
	if err := os.Chtimes(js[0], old, old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); tendBuckets(ctx, b.beside()) }()
	for deadline := time.Now().Add(10 * time.Second); b.Under() != 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) { //realclock: tendBuckets works on real files
	}
	cancel()
	<-done
	if b.Under() != 0 {
		t.Fatal("its upload is still under way")
	}
}

// inbox on --store: what is asked for wrong is refused with the next command;
// a bucket that cannot be used changes nothing; it is on only once the process
// that serves it can use the bucket too, and otherwise as it was before.
func TestInboxOnStore(t *testing.T) {
	//serial: sets HOME, the inbox's waits and its bucket
	inboxMachine(t, true)
	old, oldRetest := bucketWordWait, bucketRetest
	bucketWordWait, bucketRetest = 5*time.Second, 50*time.Millisecond
	t.Cleanup(func() { bucketWordWait, bucketRetest = old, oldRetest })
	b := newMemBucket(t)
	l, _ := s3.Parse(b.setting)
	on := []string{"on", "--store", l.Shown(), "--endpoint", l.Endpoint}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"on", "--store", "files"}, "write s3://BUCKET/PREFIX"},
		{[]string{"on", "--store", "s3://files", "--dir", "/x"}, "give one"},
		{[]string{"on", "--endpoint", "https://x"}, "nfltr inbox on --store s3://BUCKET/PREFIX --endpoint URL"},
		{[]string{"on", "--dir", "s3://files/x"}, "nfltr inbox on --store s3://files/x"},
	} {
		if code, _, errb := inboxRun(c.args...); code != 1 || !strings.Contains(errb, c.want) || cliconfig.InboxDir() != "" {
			t.Errorf("%q: exit %d, %q; want %q", c.args, code, errb, c.want)
		}
	}
	b.works(&s3.Error{Status: 404, Code: "NoSuchBucket"})
	if code, _, errb := inboxRun(on...); code != 1 || !strings.Contains(errb, "create it there") || !strings.Contains(errb, "Nothing was changed") || cliconfig.InboxDir() != "" {
		t.Fatalf("no such bucket: exit %d, %q", code, errb)
	}
	b.works(nil)

	// serving is the machine's service: it reads the setting and says its word.
	serving := func(says error) (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Go(func() {
			for cliconfig.InboxDir() != b.setting && ctx.Err() == nil {
				time.Sleep(5 * time.Millisecond) //realclock: the command waits for the service's word in a file
			}
			b.works(says)
			bucketAt(b.setting, itemsBeside(inboxLogPath()).dir).say(ctx)
		})
		return func() { cancel(); wg.Wait(); b.works(nil) }
	}
	dir := filepath.Join(t.TempDir(), "in")
	if code, _, errb := inboxRun("on", "--dir", dir); code != 0 {
		t.Fatal(errb)
	}
	for says, want := range map[error]string{
		s3.ErrNoKeys: "finds no keys: it does not see this terminal's environment. Put them into " + filepath.Join(os.Getenv("HOME"), ".aws", "credentials"),
		&s3.Error{Status: 403, Code: "AccessDenied"}: "not for this machine's service (nfltr daemon), which receives: the key may not use the bucket",
	} {
		stop := serving(says)
		code, out, errb := inboxRun(on...)
		stop()
		if code != 1 || !strings.Contains(errb, want) || !strings.Contains(errb, "The inbox is as it was before") || strings.Contains(out, "Inbox on") || cliconfig.InboxDir() != dir {
			t.Fatalf("%v: exit %d, %q %q; the setting is %q", says, code, out, errb, cliconfig.InboxDir())
		}
	}
	stop := serving(nil)
	code, out, errb := inboxRun(on...)
	stop()
	if code != 0 || cliconfig.InboxDir() != b.setting || !strings.Contains(out, "into s3://files/in box, end to end") || !strings.Contains(out, "the storage provider, and whoever may read the bucket, can read them") ||
		!strings.Contains(out, "nfltr cp <file> web-1/inbox") || !strings.Contains(errb, "plain HTTP") {
		t.Fatalf("on: exit %d, %q %q", code, out, errb)
	}
	if code, out, errb := inboxRun("on", "--links"); code != 0 || cliconfig.InboxDir() != b.setting || !cliconfig.InboxLinks() {
		t.Fatalf("on again for --links: exit %d, %q %q", code, out, errb)
	}
	if code, out, _ := inboxRun(); code != 0 || strings.Contains(out, "cannot save") {
		t.Fatalf("list: %q", out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	b.works(&s3.Error{Status: 403, Code: "InvalidAccessKeyId"})
	var wg sync.WaitGroup
	p := bucketAt(b.setting, itemsBeside(inboxLogPath()).dir)
	wg.Go(func() { p.say(ctx) })
	for w, _ := p.word(); w.Error == ""; w, _ = p.word() {
		time.Sleep(5 * time.Millisecond) //realclock: the service's word is a file
	}
	if _, out, _ := inboxRun(); !strings.Contains(out, "The inbox cannot save files now: ") || !strings.Contains(out, "make a new one there") {
		t.Errorf("list with a key that ended: %q", out)
	}
	b.works(nil) // and it comes back by itself
	wg.Wait()
	cancel()
	if _, out, _ := inboxRun(); strings.Contains(out, "cannot save") {
		t.Errorf("list once the key is good again: %q", out)
	}
	if code, out, _ := inboxRun("off"); code != 0 || !strings.Contains(out, "stays in s3://files/in box.") {
		t.Fatalf("off: exit %d, %q", code, out)
	}
	bucketWordWait = 100 * time.Millisecond
	if code, _, errb := inboxRun(on...); code != 1 || !strings.Contains(errb, "nfltr daemon status, then run nfltr inbox on again") {
		t.Fatalf("no word: exit %d, %q", code, errb)
	}
}

// A bucket is the inbox's alone: serve --recv, which anyone may start with any
// setting, takes a directory.
func TestServeRecvTakesNoBucket(t *testing.T) {
	t.Parallel()
	var v serveFlags
	if err := serveFlagSet(&v).Parse([]string{"--recv", "s3://files/x", "--e2ee", "--agent", "x"}); err != nil {
		t.Fatal(err)
	}
	if _, code := v.load(t.Context(), func() {}, []string{"files"}, map[string]bool{"recv": true, "e2ee": true}); code <= 0 {
		t.Fatalf("exit %d", code)
	}
}
