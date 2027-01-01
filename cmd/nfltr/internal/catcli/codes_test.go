// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"errors"
	"fmt"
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

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

func init() {
	codesServed = func() bool { return true } // no process of its own runs them here
	Codes = OpenCode                          // as cmd/nfltr; each test gives its codeServer another
}

// fakeShares opens shares that end as the test says. Their relay, pairing
// and transfer are anoncli's own tests', and conformance TestInboxCode's.
type fakeShares struct {
	mu     sync.Mutex
	made   int
	refuse error         // open's
	alter  bool          // the offer's hashes are not those that arrived
	open   int           // shares whose run or close has not returned
	paired chan func()   // each share's word that a receiver paired
	end    chan error    // how the next to end ends
	drain  time.Duration // how long a run cut by its ctx still takes
}

func newFakeShares() *fakeShares {
	return &fakeShares{paired: make(chan func(), 10), end: make(chan error)}
}

func (f *fakeShares) share(_ context.Context, files []xfer.Item, cache string) (*codeShare, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse != nil {
		return nil, f.refuse
	}
	src, err := xfer.NewSourceFiles(files, cache)
	if err != nil {
		return nil, err
	}
	es := slices.Clone(src.Manifest.Entries)
	if f.alter {
		es[len(es)-1].BLAKE3 = strings.Repeat("0", 64)
	}
	f.made++
	f.open++
	var once sync.Once
	closed := func() { once.Do(func() { f.mu.Lock(); f.open--; f.mu.Unlock() }) }
	return &codeShare{
		code: fmt.Sprintf("2%02d03-memory-toast-beyond", f.made), expires: time.Now().Add(anonshare.Unclaimed), entries: es, //realclock: the bubble's clock
		run: func(ctx context.Context, paired func()) error {
			f.paired <- paired
			select {
			case err := <-f.end:
				if err == nil {
					closed()
				}
				return err
			case <-ctx.Done():
				time.Sleep(f.drain) //realclock: the bubble's clock
				closed()
				return ctx.Err()
			}
		},
		close: closed,
	}, nil
}

func (f *fakeShares) count() (made, open int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.made, f.open
}

// codeLab is an item whose codes f shares.
type codeLab struct {
	f    *fakeShares
	s    items
	path string
	dir  string
	id   int
	stop func()
}

func newCodeLab(t *testing.T) *codeLab {
	t.Helper()
	l := &codeLab{f: newFakeShares(), path: filepath.Join(t.TempDir(), "inbox.log")}
	l.dir, l.id = arrivedItem(t, l.path)
	l.s = itemsBeside(l.path)
	l.start()
	return l
}

// start runs the codes until l.stop, which waits.
func (l *codeLab) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); codeServer{s: l.s, open: l.f.share, every: linksPoll}.run(ctx) }()
	l.stop = func() { cancel(); <-done }
}

func (l *codeLab) give(t *testing.T) string {
	t.Helper()
	x := l.s.giveCode(l.id)
	if x.Error != "" || x.Code == "" || x.Address != "" || x.Item != l.id || x.Expires <= time.Now().Unix() {
		t.Fatalf("%+v, want a code", x)
	}
	return x.Code
}

func (l *codeLab) state(t *testing.T, state, message string) {
	t.Helper()
	synctest.Wait()
	c := l.s.code(l.id, time.Now())
	if c == nil || c.State != state || !strings.Contains(c.Message, message) || (message == "") != (c.Message == "") {
		t.Fatalf("the list says %+v, want %s, %q", c, state, message)
	}
	_, err := os.Stat(l.s.path(l.id, ".share"))
	if there := err == nil; there != (state == codeOut) {
		t.Fatalf("%s: the file with the code is there: %v", state, there)
	}
}

// A code is one share. Asked for again while it is out it is the same one;
// once somebody paired there is none to give, and its secret is off the disk;
// each end is listed as what it was, and after it a new code is made.
func TestCodeEnds(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		end            error
		pair           bool
		state, message string
	}{
		"downloaded":  {nil, true, codeDownloaded, ""},
		"nobody came": {anonshare.ErrExpired, false, codeExpired, ""},
		"a guess":     {anonshare.ErrWrongGuess, false, codeFailed, "somebody tried a wrong code"},
		"declined":    {anonshare.ErrDeclined, true, codeFailed, "declined"},
		"relay lost":  {errors.New("the relay went away"), false, codeFailed, "the relay went away"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newCodeLab(t)
				defer func() { l.stop() }()
				code := l.give(t)
				l.state(t, codeOut, "")
				if fi, err := os.Stat(l.s.path(l.id, ".share")); err != nil || fi.Mode().Perm() != 0o600 {
					t.Fatalf("the file with the code: %v %v, want 0600", fi, err)
				}
				if again := l.give(t); again != code {
					t.Fatal("another code while the first is out")
				}
				paired := <-l.f.paired
				if c.pair {
					paired()
					l.state(t, codeInUse, "")
					if x := l.s.giveCode(l.id); x.Code != "" || x.Error != errCodeInUse.Error() {
						t.Fatalf("while somebody downloads: %+v", x)
					}
				}
				l.f.end <- c.end
				l.state(t, c.state, c.message)
				if _, open := l.f.count(); open != 0 {
					t.Fatal("the share stays open")
				}
				if second := l.give(t); second == code {
					t.Fatal("the same code again")
				}
				for _, f := range []string{l.path, l.s.path(l.id, ".log"), l.s.path(l.id, ".json"), l.s.path(l.id, ".code")} {
					if b, err := os.ReadFile(f); err != nil || strings.Contains(string(b), "memory-toast") {
						t.Fatalf("%s: %v, or it holds the code", f, err)
					}
				}
			})
		})
	}
}

// Ten minutes are over by the list's own clock too, whatever its service
// noted.
func TestCodeListedExpired(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		l.give(t)
		time.Sleep(anonshare.Unclaimed)
		if c := l.s.code(l.id, time.Now()); c.State != codeExpired {
			t.Fatalf("%+v, want expired", c)
		}
	})
}

// The end that nfltr inbox revoke asks for cuts the share, also a download
// under way, and is told only once the share is over.
func TestCodeEndWaitsForTheShare(t *testing.T) {
	t.Parallel()
	for _, use := range []bool{false, true} {
		t.Run(fmt.Sprint("in use ", use), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newCodeLab(t)
				defer func() { l.stop() }()
				l.f.drain = 3 * time.Second
				l.give(t)
				if paired := <-l.f.paired; use {
					paired()
				}
				if had, err := l.s.endCode(l.id); !had || err != nil {
					t.Fatalf("%v %v", had, err)
				}
				if _, open := l.f.count(); open != 0 {
					t.Fatal("told that it ended while the share is open")
				}
				l.state(t, codeEnded, "")
				if had, err := l.s.endCode(l.id); had || err != nil {
					t.Fatalf("ended again: %v %v", had, err)
				}
			})
		})
	}
}

// An end that the service does not make is no end.
func TestCodeEndUnsaid(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		l.f.drain = time.Minute
		l.give(t)
		if had, err := l.s.endCode(l.id); !had || err == nil || !strings.Contains(err.Error(), "nfltr daemon status") {
			t.Fatalf("%v %v, want an error that says it is not known", had, err)
		}
		time.Sleep(time.Minute)
	})
}

// A code goes with its service: the next one opens nothing for it, and a new
// one is made on request. One asked for while no service ran, by somebody who
// has given up since, is not made.
func TestCodeGoesWithItsService(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		first := l.give(t)
		l.stop()
		l.state(t, codeFailed, codeStopped)
		// Killed before it could note that: what it noted last is that the code
		// is out, and the file is there.
		a := codeAsk{Made: time.Now().UTC()}
		until := time.Now().Add(time.Minute)
		for _, err := range []error{
			l.s.write(l.id, ".code", a),
			l.s.write(l.id, ".share", codeShown{Made: a.Made, Code: first, Expires: until}),
			l.s.note(l.id, itemNote{Code: a.Made.UnixNano(), State: codeOut, Until: &until}),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
		l.start()
		l.state(t, codeFailed, codeStopped)
		if made, _ := l.f.count(); made != 1 {
			t.Fatalf("%d shares, want no new one", made)
		}
		time.Sleep(time.Second) // a request is known by its time
		if second := l.give(t); second == first {
			t.Fatal("the same code")
		}
		l.stop()
		x := l.s.giveCode(l.id) // nobody takes the request
		if x.Error != errCodeUntaken.Error() || x.Code != "" {
			t.Fatalf("%+v", x)
		}
		l.start()
		synctest.Wait()
		if made, _ := l.f.count(); made != 2 {
			t.Fatalf("%d shares, want none for who gave up", made)
		}
		if err := l.s.write(l.id, ".code", codeAsk{Made: time.Now().Add(-time.Hour).UTC()}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * linksPoll)
		l.state(t, codeFailed, errCodeUntaken.Error())
	})
}

// A file that is not what arrived is not shared: known by its time, or only
// by its hash, before a code is shown.
func TestCodeOfAChangedItem(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(l *codeLab) error{
		"by its time": func(l *codeLab) error { return os.WriteFile(filepath.Join(l.dir, "a.bin"), []byte("other"), 0o600) },
		"by its hash": func(l *codeLab) error { l.f.alter = true; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newCodeLab(t)
				defer func() { l.stop() }()
				if err := change(l); err != nil {
					t.Fatal(err)
				}
				if x := l.s.giveCode(l.id); x.Code != "" || !strings.Contains(x.Error, itemChanged) {
					t.Fatalf("%+v", x)
				}
				if _, open := l.f.count(); open != 0 {
					t.Fatal("the share stays open")
				}
			})
		})
	}
}

// At most codesMax are out; one that ended makes room. A relay's refusal is
// said in its words.
func TestCodesAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		l.give(t)
		for range codesMax - 1 {
			_, id := arrivedItem(t, l.path)
			if x := l.s.giveCode(id); x.Error != "" {
				t.Fatal(x.Error)
			}
		}
		_, id := arrivedItem(t, l.path)
		log := &inboxLog{path: l.path, links: func() bool { return true }}
		if x := l.s.giveCode(id); x.Code != "" || x.Error != errCodesFull().Error() {
			t.Fatalf("one more: %+v", x)
		}
		if why := log.NoCodes(); !strings.Contains(why, "Nothing was sent") {
			t.Fatalf("cp --code reads %q", why)
		}
		if _, err := l.s.endCode(l.id); err != nil {
			t.Fatal(err)
		}
		if why := log.NoCodes(); why != "" {
			t.Fatalf("with room again cp --code reads %q", why)
		}
		l.f.mu.Lock()
		l.f.refuse = errors.New("the relay has no room")
		l.f.mu.Unlock()
		if x := l.s.giveCode(id); x.Code != "" || x.Error != "the relay has no room" {
			t.Fatalf("%+v", x)
		}
	})
}

// A service without nfltr send's engine (nfltr-browser's) answers a request at
// once, and refuses a cp --code before a file.
func TestCodeOfAServiceThatMakesNone(t *testing.T) {
	//serial: Codes
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		l.stop()
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); codeServer{s: l.s, every: linksPoll}.run(ctx) }()
		defer func() { stop(); <-done }()
		if x := l.s.giveCode(l.id); x.Code != "" || x.Error != errNoCodesHere.Error() {
			t.Fatalf("%+v", x)
		}
		old := Codes
		Codes = nil
		defer func() { Codes = old }()
		if why := (&inboxLog{path: l.path, links: func() bool { return true }}).NoCodes(); !strings.Contains(why, "Nothing was sent") {
			t.Fatalf("cp --code reads %q", why)
		}
	})
}

// A number given again has no code of the files it named before.
func TestCodeGoesWithItsItem(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		l.give(t)
		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		if _, again := arrivedItem(t, l.path); again != l.id {
			t.Fatalf("item %d, want the number %d again", again, l.id)
		}
		if c := l.s.code(l.id, time.Now()); c != nil {
			t.Fatalf("a code: %+v", c)
		}
		time.Sleep(2 * linksPoll)
		if _, open := l.f.count(); open != 0 {
			t.Fatal("the old files are still shared")
		}
	})
}

// askCode sends src to serve, wanting a code: what the service answers.
func askCode(t *testing.T, serve func(net.Conn), src *xfer.Source) (xfer.Answer, error) {
	t.Helper()
	tr := transferOf(t, src, 1)
	tr.Code = true
	c := recvOver(t, serve, tr)
	hello := make([]byte, len(push.CodeHello))
	if _, err := io.ReadFull(c, hello); err != nil || string(hello) != push.CodeHello {
		t.Fatalf("the word on codes: %q %v", hello, err)
	}
	r := serveAll(src, c)[0]
	return r.a, r.err
}

// A cp --code's answer carries a code of what it just sent.
func TestCpCodeAnswersWithACode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newCodeLab(t)
		defer func() { l.stop() }()
		src, _, _ := twoFiles(t)
		one, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
		if err != nil {
			t.Fatal(err)
		}
		serve := recvSession(t.TempDir(), nil, nil, &inboxLog{path: l.path, links: func() bool { return true }, linkRelay: hereRelay})
		a, err := askCode(t, serve, one)
		if err != nil || !a.OK || a.Link == nil || a.Link.Error != "" || a.Link.Code == "" || a.Link.Address != "" || a.Link.Item != l.id+1 {
			t.Fatalf("%+v %+v %v", a, a.Link, err)
		}
		l.id = a.Link.Item
		l.state(t, codeOut, "")
	})
}

// A cp --code that gets none is refused before a file is there: links and
// codes off, too much for a share, no inbox.
func TestCpCodeRefusedBeforeAFile(t *testing.T) {
	//serial: linkBytes
	src, _, _ := twoFiles(t)
	one, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	old := inboxd.LinkBytes
	inboxd.LinkBytes = 1 << 20 // a.bin is a little more
	t.Cleanup(func() { inboxd.LinkBytes = old })
	for name, c := range map[string]struct {
		log  *inboxLog
		want []string
	}{
		"codes off":    {&inboxLog{links: func() bool { return false }}, []string{"codes are off there, and nothing was sent", "nfltr inbox on --links", "without --code"}},
		"too much":     {&inboxLog{links: func() bool { return true }}, []string{"a code gives at most 1.0 MB", "without an account", "without --code"}},
		"not an inbox": {nil, []string{"this service makes no codes, and nothing was sent", "without --code"}},
	} {
		dir := t.TempDir()
		if c.log != nil {
			c.log.path = filepath.Join(t.TempDir(), "inbox.log")
		}
		serve, over := recvSession(dir, nil, nil, c.log), make(chan struct{})
		a, err := askCode(t, func(c net.Conn) { defer close(over); serve(c) }, one)
		<-over
		said := a.Message
		if err != nil {
			said += err.Error()
		}
		for _, w := range c.want {
			if a.OK || a.Link != nil || !strings.Contains(said, w) {
				t.Errorf("%s: %+v, %q lacks %q", name, a, said, w)
			}
		}
		if es, _ := os.ReadDir(dir); slices.ContainsFunc(es, func(e os.DirEntry) bool { return !strings.HasPrefix(e.Name(), ".") }) {
			t.Errorf("%s: a file is there: %v", name, es)
		}
	}
	path := filepath.Join(t.TempDir(), "inbox.log")
	_, id := arrivedItem(t, path)
	inboxd.LinkBytes = 10
	if x := itemsBeside(path).giveCode(id); x.Code != "" || !strings.Contains(x.Error, "a code gives at most 10 bytes") {
		t.Fatalf("by hand: %+v", x)
	}
}

// nfltr inbox send <item> --code prints the code and its link alone on
// stdout, nfltr inbox revoke ends it, and both name the next command. With a
// machine named, --code is nfltr cp's.
func TestInboxCodeByHand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	inboxMachine(t, true)
	_, id := arrivedItem(t, inboxLogPath())
	n := strconv.Itoa(id)
	served := codesServed
	codesServed = func() bool { return false }
	if code, out, stderr := inboxRun("send", n, "--code"); code != 1 || out != "" || !strings.Contains(stderr, "nfltr daemon install") {
		t.Fatalf("with no service: exit %d, %q %q", code, out, stderr)
	}
	codesServed = served
	if code, _, stderr := inboxRun("send", "--code"); code != 1 || !strings.Contains(stderr, "name the item") {
		t.Fatalf("no item: exit %d, %q", code, stderr)
	}
	l := &codeLab{f: newFakeShares(), s: itemsBeside(inboxLogPath()), id: id}
	l.start()
	defer l.stop()
	for _, args := range [][]string{{"send", n, "--code"}, {"send", "--code", n}} {
		code, out, stderr := inboxRun(args...)
		want := "20103-memory-toast-beyond\nhttps://ferry.nfltr.xyz/s#20103-memory-toast-beyond\n"
		if code != 0 || out != want || strings.Contains(stderr, "toast") || !strings.Contains(stderr, "nfltr inbox revoke "+n) || !strings.Contains(stderr, "nfltr receive") {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
	for _, args := range [][]string{{}, {"--json"}} {
		if _, list, _ := inboxRun(args...); !strings.Contains(list, "out") || strings.Contains(list, "toast") {
			t.Fatalf("the list lacks the code's state, or shows the code:\n%s", list)
		}
	}
	if code, out, stderr := inboxRun("revoke", n); code != 0 || !strings.Contains(out, "Ended: the code of item "+n) || !strings.Contains(out, "nfltr inbox send "+n+" --code") {
		t.Fatalf("revoke: exit %d, %q %q", code, out, stderr)
	}
	if _, list, _ := inboxRun(); !strings.Contains(list, "code ended") {
		t.Fatalf("the list:\n%s", list)
	}
	if code, _, stderr := inboxRun("revoke", n); code != 1 || !strings.Contains(stderr, "no link and no code out") {
		t.Fatalf("revoke again: exit %d, %q", code, stderr)
	}
	old := cpSource
	t.Cleanup(func() { cpSource = old })
	var got []string
	cpSource = func(_ *xfer.Source, args []string) int { got = args; return 0 }
	if code, _, stderr := inboxRun("send", n, "nas", "--code"); code != 0 || !slices.Equal(got, []string{"nas/inbox", "--code"}) {
		t.Fatalf("to a machine: exit %d, cp %v, %q", code, got, stderr)
	}
}
