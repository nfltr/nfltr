// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// relayOfLinks is a relay in memory that carries links: an address reaches
// the listener that serves it now, or nothing.
type relayOfLinks struct {
	mu     sync.Mutex
	lns    map[string]*memListener
	refuse error
}

type memListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	gone  func()
	mu    sync.Mutex
	open  []net.Conn
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	_ = l.Shutdown(context.Background())
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.open {
		_ = c.Close()
	}
	return nil
}

func (l *memListener) Shutdown(context.Context) error {
	l.once.Do(func() { l.gone(); close(l.done) })
	return nil
}

func (r *relayOfLinks) listen(_ context.Context, nl *nf1.Listener, _ int64) (inboxd.LinkListener, error) {
	addr, err := capaddr.Format(nl.Address())
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuse != nil {
		return nil, r.refuse
	}
	l := &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
	l.gone = func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.lns[addr] == l {
			delete(r.lns, addr)
		}
	}
	r.lns[addr] = l
	return l, nil
}

var errNothingServes = errors.New("nothing serves it")

func (r *relayOfLinks) dial(addr string) (net.Conn, error) {
	r.mu.Lock()
	l := r.lns[addr]
	r.mu.Unlock()
	if l == nil {
		return nil, errNothingServes
	}
	a, b := net.Pipe()
	select {
	case l.conns <- b:
	case <-l.done:
		return nil, errNothingServes
	}
	l.mu.Lock()
	l.open = append(l.open, b)
	l.mu.Unlock()
	return a, nil
}

type memSession struct{ net.Conn }

func (s memSession) Reset() error { return s.Close() }

func claimOf(s string) func() (string, error) { return func() (string, error) { return s, nil } }

// downloadAs receives what addr serves into dir, as the device whose claim
// this is.
func (r *relayOfLinks) downloadAs(t *testing.T, addr, dir, claim string) (xfer.Answer, error) {
	t.Helper()
	c, err := r.dial(addr)
	if err != nil {
		return xfer.Answer{}, err
	}
	return xfer.ReceiveFrom(t.Context(), memSession{c}, xfer.Receiving{Dir: dir, K: 1, Claim: claimOf(claim)})
}

// download receives what addr serves into dir.
func (r *relayOfLinks) download(t *testing.T, addr, dir string) (xfer.Answer, error) {
	t.Helper()
	return r.downloadAs(t, addr, dir, "")
}

// serving runs the links of s until the returned stop (which waits).
func (r *relayOfLinks) serving(s items) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		linkServer{s: s, listen: r.listen, every: linksPoll}.run(ctx)
	}()
	return func() { cancel(); <-done }
}

func newRelayOfLinks() *relayOfLinks { return &relayOfLinks{lns: map[string]*memListener{}} }

func hereRelay() (string, error) { return "relay.test", nil }

// arrivedItem is one transfer of a.bin and photos/one.bin that landed in the
// inbox at path, by the inbox's own receive.
func arrivedItem(t *testing.T, path string) (dir string, id int) {
	t.Helper()
	dir = t.TempDir()
	_, id = arrivedItemIn(t, path, dir, 0)
	return dir, id
}

// arrivedItemIn is arrivedItem in the place of setting, its a.bin of size bytes
// (0: a few); src has the files as they were sent.
func arrivedItemIn(t *testing.T, path, setting string, size int) (src string, id int) {
	t.Helper()
	src = t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "photos"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a.bin", "photos/one.bin"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte("what is in "+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if size > 0 {
		b := make([]byte, size)
		_, _ = rand.Read(b)
		if err := os.WriteFile(filepath.Join(src, "a.bin"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin"), filepath.Join(src, "photos")})
	if err != nil {
		t.Fatal(err)
	}
	if r := serveAll(s, recvOver(t, recvSession(setting, nil, nil, &inboxLog{path: path}), transferOf(t, s, 1)))[0]; !r.a.OK {
		t.Fatalf("receive: %+v", r)
	}
	es, err := readInboxLog(path)
	if err != nil || len(es) == 0 {
		t.Fatalf("log %+v %v", es, err)
	}
	return src, es[len(es)-1].ID
}

func sameItem(t *testing.T, a, b string) {
	t.Helper()
	for _, n := range []string{"a.bin", "photos/one.bin"} {
		x, _ := os.ReadFile(filepath.Join(a, n))
		y, err := os.ReadFile(filepath.Join(b, n))
		if err != nil || !bytes.Equal(x, y) {
			t.Fatalf("%s: %q %v, want %q", n, y, err, x)
		}
	}
}

// Each thing nfltr inbox send, and end, cannot do is refused before anything
// is sent, naming the item and what to run next.
func TestInboxSendRefusals(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process; linkBytes
	inboxMachine(t, true)
	sent := 0
	old, oldMax := cpSource, inboxd.LinkBytes
	cpSource = func(*xfer.Source, []string) int { sent++; return 0 }
	t.Cleanup(func() { cpSource, inboxd.LinkBytes = old, oldMax })
	path := inboxLogPath()
	l := &inboxLog{path: path}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, e := range []inboxEntry{{Status: "partial", Sender: "laptop"}, {Status: "refused", Sender: "laptop", Message: "a.bin exists"}, {Status: "done", Name: "old.bin"}} {
		if err := l.append(e); err != nil {
			t.Fatal(err)
		}
	}
	_, whole := arrivedItem(t, path)
	moved, goneID := arrivedItem(t, path)
	changed, otherID := arrivedItem(t, path)
	touched, touchedID := arrivedItem(t, path)
	if err := os.Rename(filepath.Join(moved, "photos/one.bin"), filepath.Join(moved, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(changed, "a.bin"), []byte("longer than what arrived there"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(touched, "a.bin"), time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	n := strconv.Itoa
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"send"}, []string{"name the item", "nfltr inbox send <item> <machine>"}},
		{[]string{"send", "report.pdf", "nas"}, []string{`"report.pdf" is no item`, "nfltr inbox lists"}},
		{[]string{"send", "99", "nas"}, []string{"there is no item 99", "nfltr inbox lists them"}},
		{[]string{"send", "1", "nas"}, []string{"only a part of item 1 arrived", "nfltr cp again on laptop"}},
		{[]string{"send", "1"}, []string{"only a part of item 1 arrived"}},
		{[]string{"send", "2", "nas"}, []string{"nothing of item 2 was kept (a.bin exists)", "nfltr cp again on laptop"}},
		{[]string{"send", "3", "nas"}, []string{"item 3 has no record", "nfltr cp <file> nas/inbox"}},
		{[]string{"send", n(goneID), "nas"}, []string{"photos/one.bin was moved or deleted since it arrived", moved, "nfltr cp <file> nas/inbox"}},
		{[]string{"send", n(goneID)}, []string{"photos/one.bin was moved or deleted since it arrived"}},
		{[]string{"send", n(otherID), "nas"}, []string{"a.bin was changed since it arrived", "nfltr cp <file> nas/inbox"}},
		{[]string{"send", n(touchedID), "nas/in"}, []string{"a.bin was changed since it arrived", "nfltr cp <file> nas/in"}},
		{[]string{"send", n(whole), "--relay", "nas"}, []string{"the machine comes before --relay: nfltr inbox send " + n(whole) + " <machine> --relay"}},
		{[]string{"send", n(whole)}, []string{"nothing on this machine would serve the link", "nfltr daemon install"}},
		{[]string{"revoke"}, []string{"nfltr inbox revoke <item>", "nfltr inbox revoke <g...>"}},
		{[]string{"revoke", "99"}, []string{"there is no item 99"}},
		{[]string{"revoke", n(whole)}, []string{"item " + n(whole) + " has no link", "nfltr inbox send " + n(whole)}},
	} {
		code, stdout, stderr := inboxRun(c.args...)
		if code != 1 || stdout != "" {
			t.Errorf("%v: exit %d, stdout %q; want 1 and none", c.args, code, stdout)
		}
		for _, w := range c.want {
			if !strings.Contains(stderr, w) {
				t.Errorf("%v: %q lacks %q", c.args, stderr, w)
			}
		}
	}
	inboxd.LinkBytes = 10
	if code, _, stderr := inboxRun("send", n(whole)); code != 1 || !strings.Contains(stderr, "a link serves at most 10 bytes, and item "+n(whole)+" is ") || !strings.Contains(stderr, "nfltr inbox send "+n(whole)+" <machine>") {
		t.Errorf("over the limit: exit %d, %q", code, stderr)
	}
	if sent != 0 {
		t.Fatalf("a refused send sent %d times", sent)
	}
	if es, _ := os.ReadDir(itemsBeside(path).dir); slices.ContainsFunc(es, func(e os.DirEntry) bool { return strings.HasSuffix(e.Name(), ".link") }) {
		t.Fatal("a refused send left a link")
	}
}

// nfltr inbox send gives nfltr cp exactly what the transfer brought, not
// what was put beside it since, with cp's flags and cp's exit status; the
// list shows where it went, once it landed.
func TestInboxSendOn(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	dir, id := arrivedItem(t, inboxLogPath())
	for _, n := range []string{"later.bin", "photos/later.bin"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("later"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := cpSource
	t.Cleanup(func() { cpSource = old })
	exit := 3 // the machine is not online: nfltr cp says so
	var names, args []string
	cpSource = func(s *xfer.Source, a []string) int {
		names, args = nil, a
		for _, e := range s.Manifest.Entries {
			names = append(names, e.Path)
		}
		return exit
	}
	if code, _, _ := inboxRun("send", strconv.Itoa(id), "laptop", "--direct=off"); code != 3 {
		t.Fatalf("exit %d, want cp's 3", code)
	}
	if want := []string{"a.bin", "photos", "photos/one.bin"}; !slices.Equal(names, want) || !slices.Equal(args, []string{"laptop/inbox", "--direct=off"}) {
		t.Fatalf("cp of %v with %v, want %v to laptop/inbox --direct=off", names, args, want)
	}
	if _, list, _ := inboxRun(); strings.Contains(list, "laptop") {
		t.Fatalf("the list says a failed send went on:\n%s", list)
	}
	exit = 0
	for _, to := range []string{"laptop", "nas/in"} {
		if code, _, stderr := inboxRun("send", "#"+strconv.Itoa(id), to); code != 0 {
			t.Fatalf("send to %s: exit %d, %q", to, code, stderr)
		}
	}
	_, list, _ := inboxRun()
	if !strings.Contains(list, "to laptop ") || !strings.Contains(list, "to nas/in ") {
		t.Fatalf("the list does not say where it went:\n%s", list)
	}
	_, out, _ := inboxRun("--json")
	var es []inboxEntry
	if err := json.Unmarshal([]byte(out), &es); err != nil || len(es) != 1 || es[0].ID != id || len(es[0].Sent) != 2 || es[0].Sent[0].To != "laptop" || es[0].Sent[0].Time.IsZero() {
		t.Fatalf("--json %v: %s", err, out)
	}
}

// An item keeps its number: when the oldest entries leave the list, and for
// entries from before there were numbers. What is kept of an item goes with
// its entry.
func TestInboxItemNumbersStay(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, false)
	path := inboxLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"name\":\"x\",\"status\":\"done\"}\n{\"name\":\"y\",\"status\":\"done\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, id := arrivedItem(t, path)
	if id != 3 {
		t.Fatalf("the item after two without a number is %d, want 3", id)
	}
	s := itemsBeside(path)
	if _, err := s.make(id, "relay.test", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	l := &inboxLog{path: path}
	more := func(n int) { // written at once: each append writes the whole list
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(strings.Repeat("{\"status\":\"done\"}\n", n))
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	more(inboxLogMax - 2)
	if err := l.append(inboxEntry{Status: "done"}); err != nil { // the first two leave the list
		t.Fatal(err)
	}
	if es, _ := readInboxLog(path); es[0].ID != 3 || es[len(es)-1].ID != inboxLogMax+2 {
		t.Fatalf("items %d to %d, want 3 to %d", es[0].ID, es[len(es)-1].ID, inboxLogMax+2)
	}
	if len(s.live(time.Now())) != 1 {
		t.Fatal("the link of an item still listed is gone")
	}
	if err := l.append(inboxEntry{Status: "done"}); err != nil {
		t.Fatal(err)
	}
	if es, err := os.ReadDir(s.dir); err != nil || len(es) != 0 {
		t.Fatalf("kept of an item that left the list: %v %v", es, err)
	}
}

// A number given again (the list was deleted by hand) never serves the new
// files on the old link.
func TestInboxNumberAgainHasNoOldLink(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "inbox.log")
	_, id := arrivedItem(t, path)
	s := itemsBeside(path)
	if _, err := s.make(id, "relay.test", time.Now(), false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, again := arrivedItem(t, path); again != id {
		t.Fatalf("item %d, want the number %d again", again, id)
	}
	if n := len(s.live(time.Now())); n != 0 {
		t.Fatalf("%d links live, want none", n)
	}
}

// linkLab is an item with a link, served by a relay in memory.
type linkLab struct {
	r    *relayOfLinks
	s    items
	path string
	dir  string // the item's files, as they arrived
	id   int
	link itemLink
	stop func()

	bucket *memBucket // it is in there, not in dir
}

// eachPlace are the places an item can lie in: what a link promises is the same.
var eachPlace = map[string]bool{"directory": false, "bucket": true}

func newLinkLab(t *testing.T, bucket bool) *linkLab { t.Helper(); return newLinkLabOf(t, bucket, 0) }

// newLinkLabOf is newLinkLab whose a.bin has size bytes.
func newLinkLabOf(t *testing.T, bucket bool, size int) *linkLab {
	t.Helper()
	b := &linkLab{r: newRelayOfLinks(), path: filepath.Join(t.TempDir(), "inbox.log")}
	if bucket {
		b.bucket = newMemBucket(t)
		b.dir, b.id = arrivedItemIn(t, b.path, b.bucket.setting, size)
	} else {
		b.dir = t.TempDir()
		_, b.id = arrivedItemIn(t, b.path, b.dir, size)
	}
	b.s = itemsBeside(b.path)
	b.stop = b.r.serving(b.s)
	x := b.s.give(b.id, hereRelay, false)
	if x.Error != "" || x.Address == "" || x.Item != b.id || x.Downloads != linkDownloads || x.Expires <= time.Now().Unix() || x.Expires > time.Now().Add(7*24*time.Hour).Unix() {
		b.stop()
		t.Fatalf("link %+v", x)
	}
	b.link, _, _ = b.s.link(b.id, time.Now())
	return b
}

// hour lets the link end in an hour: its server reads the links each second,
// which is slow over seven days.
func (b *linkLab) hour(t *testing.T) {
	t.Helper()
	b.link.Expires = time.Now().Add(time.Hour)
	if err := b.s.write(b.id, ".link", b.link); err != nil {
		t.Fatal(err)
	}
}

func (b *linkLab) state(t *testing.T) (string, int) {
	t.Helper()
	_, s, had := b.s.link(b.id, time.Now())
	return s, had
}

// A link serves what arrived, whole, and counts each finished download; a
// restart of nfltr up serves it again; the same link is given again while it
// is live.
func TestLinkServesTheItemAlsoAfterARestart(t *testing.T) {
	t.Parallel()
	for place, bucket := range eachPlace {
		t.Run(place, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newLinkLab(t, bucket)
				got := t.TempDir()
				if a, err := b.r.download(t, b.link.Address, got); err != nil || !a.OK {
					t.Fatalf("%+v %v", a, err)
				}
				sameItem(t, b.dir, got)
				b.stop()
				if _, err := b.r.download(t, b.link.Address, t.TempDir()); !errors.Is(err, errNothingServes) {
					t.Fatalf("with nfltr up stopped: %v", err)
				}
				b.stop = b.r.serving(b.s)
				defer func() { b.stop() }()
				time.Sleep(2 * time.Second)
				got = t.TempDir()
				if a, err := b.r.download(t, b.link.Address, got); err != nil || !a.OK {
					t.Fatalf("after the restart: %+v %v", a, err)
				}
				sameItem(t, b.dir, got)
				synctest.Wait()
				if s, had := b.state(t); s != linkLive || had != 2 {
					t.Fatalf("link %s with %d downloads, want live with 2", s, had)
				}
				if x := b.s.give(b.id, hereRelay, false); x.Address != b.link.Address {
					t.Fatal("another link was made while one is live")
				}
			})
		})
	}
}

// A link ends after its downloads, after its days, and when it is ended. Its
// holder is told which, also after a restart, until 30 days after it was
// made; the next one is another.
func TestLinkEnds(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		end   func(t *testing.T, b *linkLab)
		state string
		word  string
	}{
		"its downloads are used up": {func(t *testing.T, b *linkLab) {
			for i := range linkDownloads {
				if a, err := b.r.download(t, b.link.Address, t.TempDir()); err != nil || !a.OK {
					t.Fatalf("download %d of %d: %+v %v", i+1, linkDownloads, a, err)
				}
				synctest.Wait()
			}
		}, linkUsedUp, "used_up"},
		"its days are over": {func(t *testing.T, b *linkLab) {
			b.hour(t)
			time.Sleep(time.Hour - time.Minute)
			if a, err := b.r.download(t, b.link.Address, t.TempDir()); err != nil || !a.OK {
				t.Fatalf("a minute before its end: %+v %v", a, err)
			}
			time.Sleep(time.Minute)
		}, linkExpired, "expired"},
		"it is ended": {func(t *testing.T, b *linkLab) {
			if err := b.s.end(b.id); err != nil {
				t.Fatal(err)
			}
		}, linkEnded, "revoked"},
	} {
		for place, bucket := range eachPlace {
			t.Run(name+", in a "+place, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newLinkLab(t, bucket)
					defer func() { b.stop() }()
					c.end(t, b)
					// At once, before the server read the links again (InboxLink.tla
					// open-unchecked), after it did, and after a restart.
					told := func(when string) {
						t.Helper()
						if a, err := b.r.download(t, b.link.Address, t.TempDir()); a.OK || xfer.RefusedWord(err) != c.word {
							t.Fatalf("%s: %+v %v, want %q", when, a, err, c.word)
						}
					}
					told("at once")
					time.Sleep(2 * linksPoll)
					told("after a poll")
					b.stop()
					b.stop = b.r.serving(b.s)
					time.Sleep(2 * linksPoll)
					told("after a restart")
					if s, _ := b.state(t); s != c.state {
						t.Fatalf("state %q, want %q", s, c.state)
					}
					b.link, _, _ = b.s.link(b.id, time.Now())
					b.link.Made, b.link.Ended = b.link.Made.Add(-linkSaid), true // 30 days are slow with a read each second
					if err := b.s.write(b.id, ".link", b.link); err != nil {
						t.Fatal(err)
					}
					time.Sleep(2 * linksPoll)
					if _, err := b.r.download(t, b.link.Address, t.TempDir()); !errors.Is(err, errNothingServes) {
						t.Fatalf("30 days after it was made: %v", err)
					}
					x := b.s.give(b.id, hereRelay, false)
					if x.Error != "" || x.Address == b.link.Address {
						t.Fatalf("the next link: %q, the same %v", x.Error, x.Address == b.link.Address)
					}
					if a, err := b.r.download(t, x.Address, t.TempDir()); err != nil || !a.OK {
						t.Fatalf("the next link: %+v %v", a, err)
					}
				})
			})
		}
	}
}

// A link ends at the date its owner was shown, by the machine's clock, however
// that clock came there: one set forward past the date ends it, one set back
// before the date gives it again, and one that stood still while the machine
// slept adds nothing. A link its owner ended stays ended.
func TestLinkEndsByTheClockOnTheWall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newLinkLab(t, false)
		defer b.stop()
		b.hour(t)
		l, _, _ := b.s.link(b.id, time.Now())
		if l.Expires != l.Expires.Round(0) {
			t.Error("its end is measured by the time since a start, which stands still in a sleep")
		}
		states := func(want ...string) {
			t.Helper()
			for i, at := range []time.Duration{-time.Second, 0, 24 * time.Hour, -time.Second} { // the last: set back
				if _, got, _ := b.s.link(b.id, l.Expires.Add(at)); got != want[i] {
					t.Errorf("%v from its date: %s, want %s", at, got, want[i])
				}
			}
		}
		states(linkLive, linkExpired, linkExpired, linkLive)
		if err := b.s.end(b.id); err != nil {
			t.Fatal(err)
		}
		states(linkEnded, linkEnded, linkEnded, linkEnded)
	})
}

// Ending a link cuts a download under way within two polls; its days being
// over lets one finish.
func TestLinkEndCutsADownloadUnderWay(t *testing.T) {
	t.Parallel()
	for name, ended := range map[string]bool{"ended": true, "expired": false} {
		for place, bucket := range eachPlace {
			t.Run(name+", in a "+place, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newLinkLab(t, bucket)
					defer func() { b.stop() }()
					c, err := b.r.dial(b.link.Address)
					if err != nil {
						t.Fatal(err)
					}
					synctest.Wait() // its session is open, the offer not read yet
					if ended {
						if err := b.s.end(b.id); err != nil {
							t.Fatal(err)
						}
					} else {
						b.hour(t)
						time.Sleep(time.Hour)
					}
					time.Sleep(2 * linksPoll)
					synctest.Wait()
					a, err := xfer.ReceiveFrom(t.Context(), memSession{c}, xfer.Receiving{Dir: t.TempDir(), K: 1})
					if a.OK == ended {
						t.Fatalf("%+v %v", a, err)
					}
				})
			})
		}
	}
}

// A file that was changed after the link was made is not served, and the
// receiver is told why.
func TestLinkRefusesAFileThatChanged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newLinkLab(t, false)
		b.stop()
		if err := os.WriteFile(filepath.Join(b.dir, "a.bin"), []byte("what is on a.bin"), 0o600); err != nil {
			t.Fatal(err)
		}
		b.stop = b.r.serving(b.s)
		defer func() { b.stop() }()
		time.Sleep(2 * time.Second)
		_, err := b.r.download(t, b.link.Address, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "does not have the files as they were") {
			t.Fatalf("%v", err)
		}
	})
}

// The same bytes count and time, another content (a disk that lies, a tool
// that sets the time back): the hashes say it.
func TestItemSourceChecksTheHashes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "inbox.log")
	dir, id := arrivedItem(t, path)
	s := itemsBeside(path)
	var it item
	if err := s.read(id, ".json", &it); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "a.bin")
	fi, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("What is in a.bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(f, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := it.check(); err != nil {
		t.Fatalf("the test's change shows in the size or time: %v", err)
	}
	if _, err := it.source(s.dir); err == nil || !strings.Contains(err.Error(), itemChanged) {
		t.Fatalf("source: %v", err)
	}
	c, err := s.choose([]pick{{id, "a.bin"}}, "") // chosen from it: the same
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.source(s.dir); err == nil || !strings.Contains(err.Error(), itemChanged) {
		t.Fatalf("source of a choice: %v", err)
	}
}

// One link takes linkSessions downloads at once; the next is told to come
// again.
func TestLinkSessionsAreBounded(t *testing.T) {
	t.Parallel()
	for place, bucket := range eachPlace {
		t.Run(place, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newLinkLab(t, bucket)
				defer func() { b.stop() }()
				var open []net.Conn
				for range linkSessions {
					c, err := b.r.dial(b.link.Address)
					if err != nil {
						t.Fatal(err)
					}
					open = append(open, c)
				}
				_, err := b.r.download(t, b.link.Address, t.TempDir())
				if err == nil || !strings.Contains(err.Error(), "try again later") {
					t.Fatalf("one more: %v", err)
				}
				_ = open[0].Close()
				synctest.Wait()
				if a, err := b.r.download(t, b.link.Address, t.TempDir()); err != nil || !a.OK {
					t.Fatalf("after one ended: %+v %v", a, err)
				}
			})
		})
	}
}

// A machine has linksMax links at once, and the refusal names the command
// that ends one.
func TestLinksAreBounded(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "inbox.log")
	s := itemsBeside(path)
	for i := range linksMax {
		if _, err := s.make(1000+i, "relay.test", time.Now(), false); err != nil {
			t.Fatal(err)
		}
	}
	_, id := arrivedItem(t, path)
	if _, err := s.make(id, "relay.test", time.Now(), false); err == nil || !strings.Contains(err.Error(), "nfltr inbox revoke <item>") {
		t.Fatalf("one more: %v", err)
	}
	l := &inboxLog{path: path, links: func() bool { return true }, linkRelay: hereRelay}
	if why := l.noLinks(); !strings.Contains(why, "nfltr inbox revoke <item>") || !strings.Contains(why, "Nothing was sent") {
		t.Fatalf("cp --link hears %q", why)
	}
	if err := s.end(1000); err != nil {
		t.Fatal(err)
	}
	if _, err := s.make(id, "relay.test", time.Now(), false); err != nil {
		t.Fatalf("after one ended: %v", err)
	}
}

// A link the relay does not take is told with the relay's reason, and is not
// left live; one that nobody serves in time likewise.
func TestLinkNotServedIsNotGiven(t *testing.T) {
	t.Parallel()
	for name, refuse := range map[string]error{"refused": errors.New("the relay has no room"), "nobody serves": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "inbox.log")
				_, id := arrivedItem(t, path)
				s, want := itemsBeside(path), inboxd.ErrNotServed.Error()
				if refuse != nil {
					r := newRelayOfLinks()
					r.refuse, want = refuse, refuse.Error()
					defer r.serving(s)()
				}
				x := s.give(id, hereRelay, false)
				if x.Address != "" || x.Error != want || x.Item != id {
					t.Fatalf("%+v, want the error %q", x, want)
				}
				if _, state, _ := s.link(id, time.Now()); state != linkEnded {
					t.Fatalf("the link is %q, want ended", state)
				}
			})
		})
	}
}

// An item over what a link serves gets none, by hand and by cp --link.
func TestLinkGivesAtMostItsLimit(t *testing.T) {
	//serial: linkBytes
	path := filepath.Join(t.TempDir(), "inbox.log")
	_, id := arrivedItem(t, path)
	old := inboxd.LinkBytes
	inboxd.LinkBytes = 10
	t.Cleanup(func() { inboxd.LinkBytes = old })
	x := itemsBeside(path).give(id, hereRelay, false)
	if x.Address != "" || !strings.Contains(x.Error, "a link serves at most 10 bytes") || !strings.Contains(x.Error, "nfltr inbox send <item> <machine>") {
		t.Fatalf("%+v", x)
	}
}

// A relay that stays away is noted once, not at each try, and the link works
// once it is back.
func TestLinkNotServedIsNotedOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newLinkLab(t, false)
		b.stop()
		b.r.refuse = errors.New("the relay is away")
		b.stop = b.r.serving(b.s)
		defer func() { b.stop() }()
		before := len(b.s.notes(b.id))
		time.Sleep(20 * inboxd.LinkRetry)
		if n := len(b.s.notes(b.id)) - before; n != 1 {
			t.Fatalf("%d notes in %s, want 1", n, 20*inboxd.LinkRetry)
		}
		b.r.mu.Lock()
		b.r.refuse = nil
		b.r.mu.Unlock()
		time.Sleep(inboxd.LinkRetry + 2*linksPoll)
		if a, err := b.r.download(t, b.link.Address, t.TempDir()); err != nil || !a.OK {
			t.Fatalf("once the relay is back: %+v %v", a, err)
		}
	})
}

// askFor sends src to serve, wanting a link: what the service answers.
func askFor(t *testing.T, serve func(net.Conn), src *xfer.Source) (xfer.Answer, error) {
	t.Helper()
	tr := transferOf(t, src, 1)
	tr.Link = true
	c := recvOver(t, serve, tr)
	hello := make([]byte, len(push.LinkHello))
	if _, err := io.ReadFull(c, hello); err != nil || string(hello) != push.LinkHello {
		t.Fatalf("the word on links: %q %v", hello, err)
	}
	r := serveAll(src, c)[0]
	return r.a, r.err
}

// A cp --link's answer carries a link that works already, to what it just
// sent; a cp without it gets none.
func TestCpLinkAnswersWithALinkThatWorks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "inbox.log")
	s, r := itemsBeside(path), newRelayOfLinks()
	defer r.serving(s)()
	src, a, _ := twoFiles(t)
	serve := recvSession(dir, nil, nil, &inboxLog{path: path, links: func() bool { return true }, linkRelay: hereRelay})
	one, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := askFor(t, serve, one)
	if err != nil || !ans.OK || ans.Link == nil || ans.Link.Error != "" || ans.Link.Item != 1 {
		t.Fatalf("%+v %+v %v", ans, ans.Link, err)
	}
	got := t.TempDir()
	if a, err := r.download(t, ans.Link.Address, got); err != nil || !a.OK { // at once: it is served
		t.Fatalf("download: %+v %v", a, err)
	}
	if b, _ := os.ReadFile(filepath.Join(got, "a.bin")); !bytes.Equal(b, a) {
		t.Fatal("the link served something else")
	}
	two, err := xfer.NewSource([]string{filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	if r := serveAll(two, recvOver(t, serve, transferOf(t, two, 1)))[0]; !r.a.OK || r.a.Link != nil {
		t.Fatalf("a cp without --link: %+v, link %v", r, r.a.Link)
	}
	if n := len(s.live(time.Now())); n != 1 {
		t.Fatalf("%d links live, want the one asked for", n)
	}
	// The address is in the link's file alone.
	secret := ans.Link.Address[len(ans.Link.Address)/2:]
	for _, f := range []string{path, s.path(1, ".json"), s.path(1, ".log")} {
		if b, err := os.ReadFile(f); err != nil || bytes.Contains(b, []byte(secret)) {
			t.Fatalf("%s: %v, or it holds the link", f, err)
		}
	}
	if fi, err := os.Stat(s.path(1, ".link")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("link file %v %v, want 0600", fi, err)
	}
}

// A cp --link that gets no link is refused before a file is there: links
// off, too much for one, a service that is no inbox.
func TestCpLinkRefusedBeforeAFile(t *testing.T) {
	//serial: linkBytes
	src, _, _ := twoFiles(t)
	one, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	old := inboxd.LinkBytes
	inboxd.LinkBytes = 1 << 20 // a.bin is a little more
	t.Cleanup(func() { inboxd.LinkBytes = old })
	on := func(v bool) func() bool { return func() bool { return v } }
	for name, c := range map[string]struct {
		log  *inboxLog
		want []string
	}{
		"links off":    {&inboxLog{links: on(false), linkRelay: hereRelay}, []string{"links are off there, and nothing was sent", "nfltr inbox on --links", "without --link"}},
		"too much":     {&inboxLog{links: on(true), linkRelay: hereRelay}, []string{"a link serves at most 1.0 MB", "without --link"}},
		"not an inbox": {nil, []string{"this service makes no links, and nothing was sent", "without --link"}},
	} {
		dir := t.TempDir()
		if c.log != nil {
			c.log.path = filepath.Join(t.TempDir(), "inbox.log")
		}
		serve, over := recvSession(dir, nil, nil, c.log), make(chan struct{})
		a, err := askFor(t, func(c net.Conn) { defer close(over); serve(c) }, one)
		<-over // its entry is written after the answer
		if a.OK || a.Link != nil {
			t.Errorf("%s: %+v", name, a)
		}
		said := a.Message
		if err != nil {
			said += err.Error()
		}
		for _, w := range c.want {
			if !strings.Contains(said, w) {
				t.Errorf("%s: %q lacks %q", name, said, w)
			}
		}
		if es, _ := os.ReadDir(dir); slices.ContainsFunc(es, func(e os.DirEntry) bool { return !strings.HasPrefix(e.Name(), ".") }) {
			t.Errorf("%s: a file is there: %v", name, es)
		}
	}
}

// nfltr inbox send <item> prints the link alone on stdout, and nfltr inbox
// end ends it; both say what to run next. The list never shows the address.
func TestInboxLinkByHand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	old := linkHost
	linkHost = hereRelay
	t.Cleanup(func() { linkHost = old })
	_, id := arrivedItem(t, inboxLogPath())
	n := strconv.Itoa(id)
	release, err := agenthold.Hold(inboxRelay(), linksHold, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	r := newRelayOfLinks()
	defer r.serving(itemsBeside(inboxLogPath()))()
	code, link, stderr := inboxRun("send", n)
	link = strings.TrimSuffix(link, "\n")
	kind, addr, perr := capaddr.ParseLink(link)
	if code != 0 || perr != nil || kind != capaddr.LinkGet || strings.Contains(link, "\n") || strings.Contains(stderr, link) || !strings.Contains(stderr, "nfltr inbox revoke "+n) || !strings.Contains(stderr, "nfltr receive") {
		t.Fatalf("exit %d, stdout %d bytes, stderr %q", code, len(link), stderr)
	}
	link, _ = capaddr.Format(addr)
	if code, plain, _ := inboxRun("send", n, "--address"); code != 0 || plain != link+"\n" {
		t.Fatalf("--address: exit %d, the link's address %v", code, plain == link+"\n")
	}
	if a, err := r.download(t, link, t.TempDir()); err != nil || !a.OK {
		t.Fatalf("%+v %v", a, err)
	}
	for _, args := range [][]string{{}, {"--json"}} {
		if _, list, _ := inboxRun(args...); !strings.Contains(list, "live") || strings.Contains(list, link[len(link)/2:]) {
			t.Fatalf("the list lacks the link's state, or shows its address:\n%s", list)
		}
	}
	if _, off, _ := inboxRun("off"); !strings.Contains(off, "off") {
		t.Fatal(off)
	}
	if code, out, _ := inboxRun("revoke", n); code != 0 || !strings.Contains(out, "Ended: the link of item "+n) || !strings.Contains(out, "nfltr inbox send "+n) {
		t.Fatalf("end: exit %d, %q", code, out)
	}
	if code, out, _ := inboxRun("revoke", n); code != 0 || !strings.Contains(out, "had ended already") {
		t.Fatalf("end again: exit %d, %q", code, out)
	}
	if _, list, _ := inboxRun(); !strings.Contains(list, "link ended") {
		t.Fatalf("the list:\n%s", list)
	}
}
