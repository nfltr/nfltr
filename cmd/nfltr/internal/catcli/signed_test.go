// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
	"github.com/nfltr/nfltr/send/xfer"
)

// A memBucket signs nothing: what is straight from a bucket is tested with a
// store that checks signatures (signedLab).
func (b *memBucket) Sign(context.Context, string, string, string) (string, time.Time, error) {
	return "", time.Time{}, s3.ErrNoName
}
func (b *memBucket) Try(context.Context, string, string, string) error  { return s3.ErrSignedRefused }
func (b *memBucket) Copy(context.Context, string, string, string) error { return errors.ErrUnsupported }
func (b *memBucket) Delete(context.Context, string) error               { return errors.ErrUnsupported }

// signedLab is this machine's inbox in a bucket of a store that checks each
// signature, and its links in a relay in memory.
type signedLab struct {
	*s3test.Store
	setting string
	r       *relayOfLinks
	s       items
	log     *inboxLog
	serve   func(net.Conn)
}

func newSignedLab(t *testing.T, usual string) *signedLab {
	t.Helper()
	inboxMachine(t, true)
	s3test.Env(t, false)
	if err := os.MkdirAll(filepath.Dir(inboxLogPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	b := &signedLab{Store: s3test.New(t, "files"), r: newRelayOfLinks(), s: itemsBeside(inboxLogPath())}
	l, err := s3.New("s3://files/in box", b.URL)
	if err != nil {
		t.Fatal(err)
	}
	b.setting = l.String()
	b.usual(t, usual)
	b.log = newInboxLog()
	b.log.links, b.log.linkRelay = func() bool { return true }, hereRelay
	recv := newRecvService(b.setting, nil, nil, b.log)
	var open sync.WaitGroup
	t.Cleanup(open.Wait) // a receive writes its end after its sender has the answer
	b.serve = func(c net.Conn) { open.Add(1); defer open.Done(); recv.Session(c) }
	t.Cleanup(b.r.serving(b.s))
	return b
}

func (b *signedLab) usual(t *testing.T, from string) {
	t.Helper()
	cfg := cliconfig.LoadConfig()
	cfg.Inbox, cfg.InboxLinkFrom = b.setting, from
	if err := cliconfig.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

// send sends files, by their names, as nfltr cp --link does (a name with "/":
// its folder): the answer's link.
func (b *signedLab) send(t *testing.T, once bool, files map[string]string) *xfer.Link {
	t.Helper()
	dir := t.TempDir()
	var in []string
	for n, what := range files {
		p := filepath.Join(dir, n)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(what), 0o600)); err != nil {
			t.Fatal(err)
		}
		top, _, _ := strings.Cut(n, "/")
		if in = append(in, filepath.Join(dir, top)); strings.HasPrefix(n, "/") {
			t.Fatal(n)
		}
	}
	src, err := xfer.NewSource(in)
	if err != nil {
		t.Fatal(err)
	}
	return b.sendSource(t, once, src)
}

func (b *signedLab) sendSource(t *testing.T, once bool, src *xfer.Source) *xfer.Link {
	t.Helper()
	tr := transferOf(t, src, 1)
	tr.Link, tr.Once = true, once
	c := recvOver(t, b.serve, tr)
	if _, err := io.ReadFull(c, make([]byte, len("\x00nfltr-link/1\n"))); err != nil {
		t.Fatal(err)
	}
	r := serveAll(src, c)[0]
	if !r.a.OK || r.a.Link == nil {
		t.Fatalf("%+v", r)
	}
	return r.a.Link
}

// anybody fetches a URL with nothing but it.
func anybody(t *testing.T, at string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, at, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck
	p, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(p), res.Header
}

func isSigned(l string) bool { return strings.Contains(l, "X-Amz-Signature=") }

// A sender's link comes straight from the bucket where that is the inbox's
// default: the sender's own bytes under the file's own name, for as long as the
// URL says and no longer, with nothing here serving it. The list names it and
// never says it, the same one is given again, and the secret key is in no file,
// link or word.
func TestStraightLinkGivesTheSendersBytes(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	const name, what = `Größe? 100% #1+2 "x".html`, "<script>as it was sent</script>"
	l := b.send(t, false, map[string]string{name: what})
	if l.Error != "" || !isSigned(l.Address) || l.Item != 1 || l.Downloads != 0 || l.Once {
		t.Fatalf("%+v", l)
	}
	status, got, h := anybody(t, l.Address)
	if status != 200 || got != what {
		t.Fatalf("%d %q", status, got)
	}
	if d := h.Get("Content-Disposition"); !strings.HasPrefix(d, "attachment;") || !strings.HasSuffix(d, "''Gr%C3%B6%C3%9Fe%3F%20100%25%20%231%2B2%20%22x%22.html") || h.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("it comes as %q, %q", d, h.Get("Content-Type"))
	}
	if len(b.r.lns) != 0 {
		t.Error("this machine serves it too")
	}
	b.Clock(func() time.Time { return time.Unix(l.Expires+1, 0) })
	if status, _, _ := anybody(t, l.Address); status != 403 {
		t.Errorf("after the end that was said: %d", status)
	}
	b.Clock(time.Now)

	var said strings.Builder
	run := func(args ...string) (int, string, string) {
		code, out, errb := inboxRun(args...)
		said.WriteString(out + errb)
		return code, out, errb
	}
	until := time.Unix(l.Expires, 0).Local()
	code, out, errb := run("send", "1")
	if code != 0 || out != l.Address+"\n" {
		t.Fatalf("again: exit %d, %q, %q", code, out, errb)
	}
	for _, w := range []string{"straight from the bucket until " + until.Format("2006-01-02 15:04"), "also with this machine off", "sees each download and could read the file", "not counted", "cannot be ended on its own", "nfltr inbox revoke 1", "plain HTTP", "--link-from machine"} {
		if !strings.Contains(errb, w) {
			t.Errorf("the words beside it lack %q:\n%s", w, errb)
		}
	}
	if _, out, _ = run(); !strings.Contains(out, "link from the bucket live until "+until.Format("01-02 15:04")+", downloads not counted") || strings.Contains(out, "Signature") {
		t.Errorf("the list:\n%s", out)
	}
	if _, out, _ = run("--json"); !strings.Contains(out, `"bucket_link"`) || !strings.Contains(out, `"state": "live"`) || strings.Contains(out, "Signature") {
		t.Errorf("the list for scripts:\n%s", out)
	}
	// One through the machine beside it, asked for by name.
	code, out, errb = run("send", "1", "--link-from=machine")
	if code == 0 || !strings.Contains(errb, "nothing on this machine would serve the link") { // no nfltr up in this test
		t.Fatalf("through the machine: exit %d %q %q", code, out, errb)
	}
	if x := b.s.give(1, hereRelay, false); x.Error != "" || !strings.HasPrefix(x.Address, "nf1") {
		t.Fatalf("%+v", x)
	}
	// The store does not take it any more, as after a new key: another one.
	refused := 0
	b.OnRequest(func(op, _ string) *s3test.Fault {
		if op == "Signed" && refused == 0 {
			refused++
			return &s3test.Fault{Status: 403, Code: "InvalidAccessKeyId"}
		}
		return nil
	})
	if code, out, errb = run("send", "1", "--link-from", "bucket"); code != 0 || !isSigned(out) || refused != 1 {
		t.Fatalf("a URL that ended: exit %d, %q", code, errb)
	}
	b.OnRequest(nil)
	if run("off"); !strings.Contains(said.String(), "Links straight from the bucket stay: 1") {
		t.Error("inbox off does not say that the link stays")
	}
	err := filepath.WalkDir(filepath.Dir(cliconfig.ConfigPath()), func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		f, err := os.ReadFile(p)
		if bytes.Contains(f, []byte(s3test.Secret)) || bytes.Contains(f, []byte(s3test.KeyID)) && filepath.Ext(p) != ".signed" {
			t.Errorf("a key is in %s", p)
		}
		if fi, _ := e.Info(); filepath.Ext(p) == ".signed" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has the mode %v", p, fi.Mode())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(said.String()+l.Address, s3test.Secret) {
		t.Error("the secret key was said")
	}
	if err := b.s.clear(1); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(b.s.dir, "1.*")); len(left) != 0 {
		t.Errorf("%q are left of an item", left)
	}
}

// What no signed URL can do goes through the machine without being asked, and
// is refused, with the way out, when the bucket was asked for by name.
func TestWhatGoesThroughTheMachine(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	one := map[string]string{"a.txt": "a"}
	machine := func(what string, l *xfer.Link, once bool) {
		t.Helper()
		if l.Error != "" || !strings.HasPrefix(l.Address, "nf1") || l.Once != once {
			t.Errorf("%s: %+v, want a link through the machine", what, l)
		}
	}
	machine("one device", b.send(t, true, one), true) // item 1
	machine("a folder", b.send(t, false, map[string]string{"d/a.txt": "a"}), false)
	machine("several files", b.send(t, false, map[string]string{"a.txt": "a", "b.txt": "b"}), false)
	n := strconv.Itoa
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"send", "1", "--link-from", "bucket", "--once"}, "leave --link-from or --once out"},
		{[]string{"send", "1", "--address", "--link-from=bucket"}, "leave --link-from or --address out"},
		{[]string{"send", "1", "--code", "--link-from=bucket"}, "leave --link-from out"},
		{[]string{"send", "2", "--link-from", "bucket"}, "leave --link-from out"},
		{[]string{"send", "3", "--link-from", "bucket"}, "leave --link-from out"},
		{[]string{"send", "3", "lap", "--link-from", "bucket"}, "with no machine"},
		{[]string{"send", "3", "--link-from", "cloud"}, "takes bucket (straight from the bucket) or machine (through this machine)"},
		{[]string{"send", "3", "--link-from"}, "takes bucket"},
		{[]string{"send", "--link-from", "bucket"}, "the item comes before"},
	} {
		if code, out, errb := inboxRun(c.args...); code != 1 || out != "" || !strings.Contains(errb, c.want) || strings.Count(errb, "\n") != 1 {
			t.Errorf("%q: exit %d, %q %q; want %q", c.args, code, out, errb, c.want)
		}
	}
	in := filepath.Join(t.TempDir(), "in")
	if err := os.Mkdir(in, 0o700); err != nil {
		t.Fatal(err)
	}
	_, id := arrivedItemIn(t, inboxLogPath(), in, 0)
	if code, _, errb := inboxRun("send", n(id), "--link-from", "bucket"); code != 1 || !strings.Contains(errb, "directory here: leave --link-from out") {
		t.Errorf("an item in a directory: exit %d, %q", code, errb)
	}
	if code, _, errb := inboxRun("on", "--dir", in, "--link-from", "bucket"); code != 1 || !strings.Contains(errb, "Nothing was changed") || cliconfig.InboxDir() != b.setting {
		t.Errorf("a directory's default: exit %d, %q", code, errb)
	}
	if code, _, errb := inboxRun("on", "--link-from", "cloud"); code != 1 || !strings.Contains(errb, "takes bucket") {
		t.Errorf("another default: exit %d, %q", code, errb)
	}
	// The other defaults: the machine, and nothing said, with a store that
	// others cannot reach.
	for _, usual := range []string{fromMachine, ""} {
		b.usual(t, usual)
		machine("the default "+usual, b.send(t, false, map[string]string{"a" + usual: "a"}), false)
	}
	for at, want := range map[string]bool{"": true, "https://203.0.113.9": true, "http://203.0.113.9": false, "https://192.168.1.9:9000": false} {
		l, err := s3.New("s3://files/in", at)
		if err != nil {
			t.Fatal(err)
		}
		if got := straightly(l.String(), []xfer.Entry{{Path: "a"}}, ""); got != want {
			t.Errorf("nothing said, a store at %q: straight %v", at, got)
		}
		if words := usualLinks(l.String(), ""); strings.Contains(words, "straight from the bucket: it works with this machine off") != want {
			t.Errorf("a store at %q: %s", at, words)
		}
	}
	for _, e := range []xfer.Entry{{Path: "empty", Dir: true}, {Path: "d/a"}} {
		if straightly("s3://files/in", []xfer.Entry{e}, fromBucket) {
			t.Errorf("%+v alone: a link comes from the bucket", e)
		}
	}
	if straightly("s3://files/in", []xfer.Entry{{Path: "a"}}, fromMachine) {
		t.Error("the machine is the default, and a link comes from the bucket")
	}
	// A link that is live is given again, of its kind.
	b.usual(t, fromBucket)
	es, err := readInboxLog(inboxLogPath())
	if err != nil {
		t.Fatal(err)
	}
	last := es[len(es)-1].ID
	was, _, _ := b.s.link(last, time.Now())
	if l := b.s.giveUsual(last, hereRelay, false, fromBucket); l.Address != was.Address {
		t.Errorf("a live link of the machine became %+v", l)
	}
	// Keys that end by themselves, and a store that drops the name.
	t.Setenv("AWS_SESSION_TOKEN", "for-an-hour")
	machine("temporary keys", b.send(t, false, map[string]string{"t": "t"}), false)
	t.Setenv("AWS_SESSION_TOKEN", "")
	b.Nameless()
	machine("a store that drops the name", b.send(t, false, map[string]string{"n": "n"}), false)
	if code, out, errb := inboxRun("send", n(last+2), "--link-from", "bucket"); code != 1 || out != "" || !strings.Contains(errb, "--link-from machine") {
		t.Errorf("by name: exit %d %q %q", code, out, errb)
	}
	if _, state := b.s.signed(last+2, time.Now()); state != "" {
		t.Error("a link that was given to nobody is listed")
	}
}

// A link from the bucket has no limit of the machine's links: neither their
// number nor their size.
func TestStraightLinkHasNoLimitOfTheMachines(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process; linkBytes
	b := newSignedLab(t, fromBucket)
	old := inboxd.LinkBytes
	t.Cleanup(func() { inboxd.LinkBytes = old })
	inboxd.LinkBytes = 1
	if l := b.send(t, false, map[string]string{"a.txt": "larger"}); !isSigned(l.Address) {
		t.Errorf("a large file: %+v", l)
	}
	for id := range linksMax {
		if err := b.s.write(100+id, ".link", itemLink{Made: time.Now(), Expires: time.Now().Add(time.Hour), Downloads: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if l := b.send(t, false, map[string]string{"b.txt": "b"}); !isSigned(l.Address) {
		t.Errorf("beside %d links of the machine: %+v", linksMax, l)
	}
	inboxd.LinkBytes = old
	src := t.TempDir()
	for _, n := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	two, err := xfer.NewSource([]string{src})
	if err != nil {
		t.Fatal(err)
	}
	if a, err := askFor(t, b.serve, two); a.OK || !strings.Contains(a.Message, "Nothing was sent") {
		t.Errorf("a folder beside %d links: %+v, %v; want it refused before a byte", linksMax, a, err)
	}
}

// nfltr inbox revoke ends what it can and says plainly of a link from the
// bucket that it goes on; with --rename the store refuses the URL, and the item
// is as good as before. Whatever step fails, or the process ends after it,
// nothing is lost and the same command ends the link.
func TestStraightLinkEndsByARename(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	const what = "still the same"
	works := func(at string) bool { _, got, _ := anybody(t, at); return got == what }
	id := 0
	for _, step := range []string{"", "Copy", "Copy lost", "Head", "Delete", "Delete lost", "Signed"} {
		id++
		n := strconv.Itoa(id)
		l := b.send(t, false, map[string]string{"r&d ü" + n + ".txt": what})
		if l.Item != id || !works(l.Address) {
			t.Fatalf("%+v", l)
		}
		if x := b.s.give(id, hereRelay, false); x.Error != "" {
			t.Fatal(x.Error)
		}
		code, out, errb := inboxRun("revoke", n)
		if code != 1 || !strings.Contains(out, "Ended: the link of item "+n+" gives nothing more") || !works(l.Address) {
			t.Fatalf("exit %d %q %q", code, out, errb)
		}
		for _, w := range []string{"Not ended", "works until " + time.Unix(l.Expires, 0).Local().Format("2006-01-02 15:04"), "by its time", "deleted or renamed", "key is replaced", "nfltr inbox revoke " + n + " --rename"} {
			if !strings.Contains(errb, w) {
				t.Errorf("it lacks %q:\n%s", w, errb)
			}
		}
		var before string
		for k := range b.Files() {
			if strings.HasSuffix(k, "ü"+n+".txt") {
				before = k
			}
		}
		if op, lost, _ := strings.Cut(step, " "); step != "" {
			b.OnRequest(func(o, _ string) *s3test.Fault {
				if o == op && lost != "" { // it had its effect, and nobody here heard so
					b.OnRequest(func(string, string) *s3test.Fault { return &s3test.Fault{Status: 403, Code: "AccessDenied"} })
					return &s3test.Fault{Lost: true}
				}
				if o == op {
					return &s3test.Fault{Status: 400, Code: "Odd"}
				}
				return nil
			})
			code, out, errb := inboxRun("revoke", n, "--rename")
			b.OnRequest(nil)
			if code != 1 || out != "" || !strings.Contains(errb, "may still work") || !strings.Contains(errb, "nfltr inbox revoke "+n+" --rename") || strings.Contains(errb, "Signature=") {
				t.Fatalf("%s fails: exit %d %q %q", step, code, out, errb)
			}
			if _, state := b.s.signed(id, time.Now()); state != linkLive {
				t.Fatalf("%s fails: the list says %s", step, state)
			}
			var it item
			if err := errors.Join(b.s.read(id, ".json", &it), it.check()); err != nil {
				t.Fatalf("%s fails: the item is not whole: %v", step, err)
			}
			if x := b.s.giveUsual(id, hereRelay, false, fromBucket); isSigned(x.Address) && x.Address != l.Address {
				t.Fatalf("%s fails: a second link is out", step)
			}
			if err := b.s.end(id); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		code, out, errb = inboxRun("revoke", n, "--rename")
		if code != 0 || !strings.Contains(out, "the store refuses the link of item "+n) {
			t.Fatalf("after %q: exit %d %q %q", step, code, out, errb)
		}
		if status, _, _ := anybody(t, l.Address); status != 404 {
			t.Fatalf("after %q: the URL answers %d", step, status)
		}
		var keys []string
		for k, f := range b.Files() {
			if strings.HasSuffix(k, "ü"+n+".txt") && string(f) == what {
				keys = append(keys, k)
			}
		}
		if len(keys) != 1 || keys[0] == before || filepath.Dir(filepath.Dir(keys[0])) != "in box" {
			t.Fatalf("after %q: the bucket has %q, it was %q", step, keys, before)
		}
		es, err := readInboxLog(inboxLogPath())
		if err != nil || es[len(es)-1].Folder != "s3://files/"+filepath.Dir(keys[0]) {
			t.Fatalf("the list has %q (%v), the bucket %q", es[len(es)-1].Folder, err, keys)
		}
		if _, out, _ := inboxRun(); !strings.Contains(out, "link from the bucket ended") {
			t.Errorf("the list:\n%s", out)
		}
		// The item goes on: a new link from the bucket, and one of the machine.
		if x := b.s.giveUsual(id, hereRelay, false, fromBucket); !works(x.Address) || x.Address == l.Address {
			t.Fatalf("a new link: %+v", x)
		}
		if x := b.s.give(id, hereRelay, false); x.Error != "" {
			t.Fatal(x.Error)
		} else if _, err := b.r.download(t, x.Address, t.TempDir()); err != nil {
			t.Fatalf("through the machine: %v", err)
		}
	}
	// Over by its time, or none: nothing to rename.
	b.send(t, false, map[string]string{"last.txt": what})
	id++
	n := strconv.Itoa(id)
	l, _ := b.s.signed(id, time.Now())
	l.Expires = time.Now().Add(-time.Second)
	if err := b.s.write(id, ".signed", l); err != nil {
		t.Fatal(err)
	}
	asked := len(b.Requests())
	if code, _, errb := inboxRun("revoke", n, "--rename"); code != 1 || !strings.Contains(errb, "Nothing was changed") {
		t.Errorf("exit %d %q", code, errb)
	}
	if code, out, _ := inboxRun("revoke", n); code != 0 || !strings.Contains(out, "had ended already") {
		t.Errorf("exit %d %q", code, out)
	}
	// A file that the store does not copy in one request.
	var it item
	if err := b.s.read(id, ".json", &it); err != nil {
		t.Fatal(err)
	}
	it.Entries[0].Size = s3.CopyMax + 1
	l.Expires = time.Now().Add(time.Hour)
	if err := errors.Join(b.s.write(id, ".json", it), b.s.write(id, ".signed", l)); err != nil {
		t.Fatal(err)
	}
	if code, _, errb := inboxRun("revoke", n, "--rename"); code != 1 || !strings.Contains(errb, "delete in box/") {
		t.Errorf("a file too large: exit %d %q", code, errb)
	}
	if r := b.Requests()[asked:]; len(r) != 0 {
		t.Errorf("the store was asked %q", r)
	}
}

// A store that takes no condition with the tag of a file in parts, as Google
// Cloud Storage: the rename ends the link there too.
func TestRenameWhereTheConditionIsRefused(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	b.Google()
	l := b.send(t, false, map[string]string{"a.txt": "a"})
	if code, out, errb := inboxRun("revoke", "1", "--rename"); code != 0 || !strings.Contains(out, "the store refuses the link of item 1") {
		t.Fatalf("exit %d %q %q", code, out, errb)
	}
	if status, _, _ := anybody(t, l.Address); status != 404 {
		t.Errorf("the URL answers %d", status)
	}
	if x := b.s.giveUsual(1, hereRelay, false, fromBucket); !isSigned(x.Address) {
		t.Errorf("a new link: %+v", x)
	} else if _, got, _ := anybody(t, x.Address); got != "a" || len(b.Files()) != 1 {
		t.Errorf("it gives %q, and the bucket has %d files", got, len(b.Files()))
	}
}

// The same files sent again after the rename are another item: the stage says
// they are in a folder where they are not.
func TestSentAgainAfterARename(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := newSignedLab(t, fromBucket)
	p := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(p, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := xfer.NewSource([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	b.sendSource(t, false, src)
	if code, _, errb := inboxRun("revoke", "1", "--rename"); code != 0 {
		t.Fatal(errb)
	}
	l := b.sendSource(t, false, src)
	if _, got, _ := anybody(t, l.Address); got != "a" || l.Item != 2 {
		t.Fatalf("%+v gives %q", l, got)
	}
	keys := []string{}
	for k := range b.Files() {
		keys = append(keys, k)
	}
	if slices.Sort(keys); len(keys) != 2 {
		t.Fatalf("the bucket has %q", keys)
	}
}
