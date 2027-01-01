// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"bytes"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
)

// storeAt is a bucket and its keys; fake is its store when it is one of the
// test's own, which can fail.
type storeAt struct {
	url, bucket, id, secret string
	fake                    *s3test.Store
}

// TestInboxStoreGivesAndTakes is storeJourney with a store of the test's own.
func TestInboxStoreGivesAndTakes(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	f := s3test.New(t, "files")
	storeJourney(t, storeAt{f.URL, "files", s3test.KeyID, s3test.Secret, f})
}

// TestInboxRealStore is storeJourney in the store that the environment names
// (scripts/test-inbox-minio.sh).
func TestInboxRealStore(t *testing.T) {
	//serial: a store in a container, whose keys are in the environment
	at := storeAt{url: os.Getenv("NFLTR_TEST_S3_ENDPOINT"), bucket: os.Getenv("NFLTR_TEST_S3_BUCKET"), id: os.Getenv("AWS_ACCESS_KEY_ID"), secret: os.Getenv("AWS_SECRET_ACCESS_KEY")}
	if at.url == "" {
		t.Skip("NFLTR_TEST_S3_ENDPOINT is not set (scripts/test-inbox-minio.sh sets it)")
	}
	storeJourney(t, at)
	straightJourney(t, at)
}

// TestInboxStoreLinksStraight is straightJourney with a store of the test's own.
func TestInboxStoreLinksStraight(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	f := s3test.New(t, "files")
	straightJourney(t, storeAt{f.URL, "files", s3test.KeyID, s3test.Secret, f})
}

// straightJourney: nfltr cp --link to an inbox in a bucket ends with a link
// that the store itself serves, whole and under the file's name, while the
// inbox's machine is off. Its owner reads of it in nfltr inbox and ends it with
// revoke --rename. The secret key is in nothing that anybody said or kept, the
// key's id in the link alone.
func straightJourney(t *testing.T, at storeAt) {
	l := newCodeLab(t, 3<<20)
	nas, prefix := l.nas, "straight"
	nas.keysOf(t, at.id, at.secret)
	var said strings.Builder // all that was printed beside a link
	code, out, errb := nas.run("inbox", "on", "--store", "s3://"+at.bucket+"/"+prefix, "--endpoint", at.url, "--links", "--link-from", "bucket")
	if said.WriteString(out + errb); code != 0 || !strings.Contains(out, "comes straight from the bucket") {
		t.Fatalf("inbox on: exit %d\n%s%s\n%s", code, out, errb, nas.log())
	}
	name := "Bericht für 100% #1.html"
	file := randomFile(t, l.src, name, 3<<20)
	whole := func(link string) bool {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, link, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close() //nolint:errcheck
		b, err := io.ReadAll(res.Body)
		want, rerr := os.ReadFile(file) // #nosec G304 -- the test's own file
		if err != nil || rerr != nil {
			t.Fatal(err, rerr)
		}
		_, p, _ := mime.ParseMediaType(res.Header.Get("Content-Disposition"))
		return res.StatusCode == http.StatusOK && bytes.Equal(b, want) && p["filename"] == name
	}
	l.eventually(t, "cp --link", func() bool {
		code, out, errb = l.cp(file, "web/inbox", "--link")
		said.WriteString(errb)
		return code == 0
	})
	link := strings.TrimSpace(out)
	t.Logf("the sender reads:\n%s", errb)
	if strings.Contains(link, at.secret) || !strings.Contains(link, "X-Amz-Signature=") || !strings.Contains(errb, "straight from the bucket until") || !strings.Contains(errb, "also with web off") || !strings.Contains(errb, "on web: nfltr inbox revoke 1") {
		t.Fatalf("cp says:\n%s", errb)
	}
	if code, out, errb = l.cp(file, "web/inbox", "--link", "--once"); code != 0 || !strings.HasPrefix(out, "https://ferry.nfltr.xyz/i#g1.") {
		t.Fatalf("for one device: exit %d\n%s", code, errb)
	}
	said.WriteString(errb)
	nas.stop(t)
	if !whole(link) {
		t.Fatal("with the machine off, the link does not give the file")
	}
	out, errb = nas.ok(t, "inbox")
	if said.WriteString(out + errb); !strings.Contains(out, "link from the bucket live until") {
		t.Fatalf("the list:\n%s", out)
	}
	if code, out, errb = nas.run("inbox", "revoke", "1"); code != 1 || !strings.Contains(errb, "Not ended") || !whole(link) {
		t.Fatalf("revoke: exit %d\n%s%s", code, out, errb)
	}
	said.WriteString(out + errb)
	t.Logf("the owner reads:\n%s", errb)
	out, errb = nas.ok(t, "inbox", "revoke", "1", "--rename")
	if said.WriteString(out + errb); whole(link) {
		t.Fatal("the link of a renamed file still gives it")
	}
	js, errb := nas.ok(t, "inbox", "--json")
	said.WriteString(js + errb + nas.log() + l.r.proc.output())
	if s := said.String(); strings.Contains(s, at.id) || strings.Contains(s, at.secret) || strings.Contains(s, "X-Amz-Signature") {
		t.Errorf("a key or a link is in what was said:\n%s", s)
	}
	for _, m := range []*inboxMachine{nas, l.cli} {
		err := filepath.WalkDir(filepath.Dir(m.config), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() || strings.HasSuffix(p, filepath.Join(".aws", "credentials")) {
				return err
			}
			b, err := os.ReadFile(p) // #nosec G304 -- the test's own machine
			if strings.Contains(string(b), at.secret) || strings.Contains(string(b), at.id) && filepath.Ext(p) != ".signed" {
				t.Errorf("a key of the bucket is in %s", p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// storeJourney: an inbox in a bucket takes what a member, the holder of a
// receive link and a paired device send, and gives it on by a link, a link for
// one device, a code and nfltr inbox send, whole each time. A download goes on
// after the machine was cut off, an upload that was given up leaves nothing in
// the bucket, a store that refuses is told to both ends with what to do, and
// the bucket's keys are in nothing that nfltr said or kept.
func storeJourney(t *testing.T, at storeAt) {
	l := newCodeLab(t, 40<<20)
	nas, prefix := l.nas, "journey"
	nas.keysOf(t, at.id, at.secret)
	var said strings.Builder // all that any command here printed
	heard := func(exit int, out, errb string) (int, string, string) {
		said.WriteString(out + errb)
		return exit, out, errb
	}
	if code, out, errb := heard(nas.run("inbox", "on", "--store", "s3://"+at.bucket+"/"+prefix, "--endpoint", at.url, "--links", "--link-from", "machine")); code != 0 {
		t.Fatalf("inbox on --store: exit %d\n%s%s\n%s", code, out, errb, nas.log())
	}
	lap := newInboxMachine(t, l.r, "lap", "web")
	lapIn := filepath.Join(t.TempDir(), "in")
	lap.ok(t, "inbox", "on", "--dir", lapIn)

	// Taken in from a member, with a link to it.
	var code int
	var out, errb string
	l.eventually(t, "cp --link", func() bool { code, out, errb = heard(l.cp(l.report, "web/inbox", "--link")); return code == 0 })
	link := strings.TrimSpace(out)
	folder := nas.folderOf(t, "report.bin")
	l.inBucket(t, at, prefix+"/"+folder+"/report.bin", l.report)
	item := nas.item(t, "report.bin").Item

	receive := func(link, dir string) (int, string, string) {
		c := exec.Command(l.r.bin, "receive", "--yes", "--to", dir) // #nosec G204 -- the test's own binary
		home := dir + ".device"                                     // each dir is another device, whose claim on a link lies here
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, kv := range l.r.env("NFLTR_CONFIG="+filepath.Join(home, "config.json"), "HOME="+dir) {
			if !strings.HasPrefix(kv, "NFLTR_SERVER=") {
				c.Env = append(c.Env, kv)
			}
		}
		c.Stdin = strings.NewReader(link + "\n")
		return heard(ran(c))
	}
	got := func(what, link, dir string) {
		t.Helper()
		l.eventually(t, what, func() bool { code, out, errb = receive(link, dir); return code == 0 })
		sameTree(t, l.src, dir, "report.bin")
	}
	got("the link", link, t.TempDir())

	if at.fake != nil {
		// The machine is cut off in the middle of a download, and is back: the
		// same nfltr receive ends with the whole file.
		cut, back := make(chan struct{}), make(chan struct{})
		var once sync.Once
		gets, pid := 0, nas.pid(t)
		at.fake.OnRequest(func(op, _ string) *s3test.Fault {
			if op != "Get" {
				return nil
			}
			if gets++; gets != 2 {
				return nil
			}
			if p, err := os.FindProcess(pid); err != nil || p.Kill() != nil {
				t.Error("the machine could not be cut off")
			}
			once.Do(func() { close(cut) })
			return &s3test.Fault{Cut: true}
		})
		go func() {
			defer close(back)
			select {
			case <-cut:
			case <-t.Context().Done():
				return
			}
			nas.stop(t)
			if code, out, errb := ran(nas.cmd("daemon", "install")); code != 0 {
				t.Errorf("start it again: exit %d\n%s%s", code, out, errb)
			}
		}()
		dir := t.TempDir()
		if code, out, errb = receive(link, dir); code != 0 {
			t.Fatalf("a download over a restart: exit %d\n%s%s\n%s", code, out, errb, nas.log())
		}
		select {
		case <-cut:
			<-back
		default:
			t.Fatal("nothing was cut")
		}
		sameTree(t, l.src, dir, "report.bin")

		// The store refuses to give a file: whoever downloads is told to come
		// again, the owner why.
		at.fake.OnRequest(func(op, _ string) *s3test.Fault {
			if op == "Get" {
				return &s3test.Fault{Status: 403, Code: "AccessDenied"}
			}
			return nil
		})
		dir = t.TempDir()
		if code, out, errb = receive(link, dir); code == 0 || !strings.Contains(errb, "cannot read") || !strings.Contains(errb, "try again") || strings.Contains(errb, "bucket") {
			t.Fatalf("a store that refuses: exit %d\n%s%s", code, out, errb)
		}
		t.Logf("whoever has the link reads: %s", errb)
		l.eventually(t, "the owner reads why", func() bool {
			_, out, _ = heard(nas.run("inbox"))
			return strings.Contains(out, "gives nothing now") && strings.Contains(out, "s3:GetObject")
		})
		t.Logf("the owner reads:\n%s", out)
		if code, _, errb = heard(nas.run("inbox", "send", strconv.Itoa(item), "lap", "--server", l.r.httpAddr())); code == 0 || !strings.Contains(errb, "s3:GetObject") {
			t.Fatalf("inbox send of it: exit %d\n%s", code, errb)
		}
		t.Logf("inbox send reads: %s", errb)
		at.fake.OnRequest(nil)
		got("the same link later", link, dir)
		if out, _ = nas.ok(t, "inbox"); strings.Contains(out, "gives nothing now") {
			t.Fatalf("the list still says that the link gives nothing:\n%s", out)
		}
	}

	// To another machine, by a code, and to one device alone.
	n := strconv.Itoa(item)
	l.eventually(t, "inbox send to a machine", func() bool {
		code, _, errb = heard(nas.run("inbox", "send", n, "lap", "--server", l.r.httpAddr()))
		return code == 0
	})
	sameTree(t, l.src, lapIn, "report.bin")
	if code, s := l.receive(t, l.r.bin, l.send(t, item)); code != 0 {
		t.Fatalf("the code: exit %d\n%s", code, s)
	}
	nas.ok(t, "inbox", "revoke", n)
	if code, _, errb = receive(link, t.TempDir()); code == 0 || !strings.Contains(errb, "ended by the owner") {
		t.Fatalf("an ended link: exit %d\n%s", code, errb)
	}
	out, errb = nas.ok(t, "inbox", "send", n, "--once")
	said.WriteString(out + errb)
	one := strings.TrimSpace(out)
	got("the first device", one, t.TempDir())
	if code, _, errb = receive(one, t.TempDir()); code == 0 || !strings.Contains(errb, "already used") {
		t.Fatalf("a second device: exit %d\n%s", code, errb)
	}

	// Taken in from outside: a receive link's holder, and a paired device.
	l.eventually(t, "nfltr inbox link", func() bool { code, out, errb = heard(nas.run("inbox", "link", "Support")); return code == 0 })
	into := strings.TrimSpace(out)
	guest, phone := newOutsideMachine(t, l.r), newOutsideMachine(t, l.r)
	l.eventually(t, "a send with the link", func() bool { code, out, errb = heard(ran(guest.cmd(t, "send", into, l.report))); return code == 0 })
	receipt := strings.TrimSpace(out)
	called := pairAt(t, nas, phone, "Anna's phone", func(w string, f func() bool) { t.Helper(); l.eventually(t, w, f) })
	l.eventually(t, "a send of the paired device", func() bool {
		code, out, errb = heard(ran(phone.cmd(t, "send", "--to", called, l.report)))
		return code == 0
	})
	for _, r := range []string{receipt, strings.TrimSpace(out)} { // g1-7f3a91c2 <hash>
		id, hash, _ := strings.Cut(r, " ")
		grant, transfer, _ := strings.Cut(id, "-")
		key := l.keyLike(t, at, prefix+"/"+grant+" ", " "+transfer+"/report.bin")
		if len(hash) != 64 {
			t.Fatalf("the receipt %q", r)
		}
		l.inBucket(t, at, key, l.report)
	}
	before := len(l.keys(t, at, prefix))

	if at.fake != nil {
		// A stranger's upload that the store refuses: said to both.
		other := randomFile(t, l.src, "other.bin", 40<<20)
		at.fake.OnRequest(func(op, _ string) *s3test.Fault {
			if op == "Part" {
				return &s3test.Fault{Status: 507, Code: "XMinioStorageFull"}
			}
			return nil
		})
		if code, out, errb = heard(ran(guest.cmd(t, "send", into, other))); code == 0 || out != "" || !strings.Contains(errb, "cannot save files at the moment") || strings.Contains(errb, "bucket") {
			t.Fatalf("a full store: exit %d %q\n%s", code, out, errb)
		}
		t.Logf("whoever sends reads: %s", errb)
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) { //realclock: a real nfltr writes the end after its sender has the answer
			if out, _ = nas.ok(t, "inbox"); strings.Contains(out, "could not be saved") && strings.Contains(out, "no room left") {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("the owner reads:\n%s", out)
			}
		}
		t.Logf("the owner reads:\n%s", out)
		// Its sender is stopped in the middle and never comes back, and the owner
		// ends the link: nothing of it is there, then or later.
		cut := make(chan struct{})
		var once sync.Once
		at.fake.OnRequest(func(op, _ string) *s3test.Fault {
			if op == "Part" {
				once.Do(func() { close(cut) })
				return &s3test.Fault{Late: 200 * time.Millisecond}
			}
			return nil
		})
		c := guest.cmd(t, "send", into, other)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-cut:
		case <-time.After(30 * time.Second): //realclock: a real nfltr-send process
			t.Error("the upload did not begin")
		}
		_ = c.Process.Kill()
		_ = c.Wait()
		at.fake.OnRequest(nil)
		if n := len(l.keys(t, at, prefix)); n != before {
			t.Fatalf("a stopped upload shows: %q", l.keys(t, at, prefix))
		}
		nas.ok(t, "inbox", "revoke", "g1")
		l.eventually(t, "what the stopped upload left is removed", func() bool { return at.fake.Under() == 0 })
		if n := len(l.keys(t, at, prefix)); n != before {
			t.Fatalf("after its end: %q", l.keys(t, at, prefix))
		}
	}

	// The keys.
	for _, m := range []string{"nas", "cli", "lap"} {
		c := map[string]*inboxMachine{"nas": nas, "cli": l.cli, "lap": lap}[m]
		list, e1 := c.ok(t, "inbox")
		js, e2 := c.ok(t, "inbox", "--json")
		said.WriteString(list + e1 + js + e2)
		err := filepath.WalkDir(filepath.Dir(c.config), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() || strings.HasSuffix(p, filepath.Join(".aws", "credentials")) {
				return err
			}
			b, err := os.ReadFile(p) // #nosec G304 -- the test's own machine
			if strings.Contains(string(b), at.id) || strings.Contains(string(b), at.secret) {
				t.Errorf("a key of the bucket is in %s's %s", m, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for where, s := range map[string]string{"what the commands printed": said.String(), "the relay's log": l.r.proc.output()} {
		if s == "" {
			t.Errorf("%s: nothing was looked at", where)
		}
		if strings.Contains(s, at.id) || strings.Contains(s, at.secret) {
			t.Errorf("a key of the bucket is in %s", where)
		}
	}
}

// bucket is at's, asked by the test itself.
func (l *codeLab) bucket(t *testing.T, at storeAt, prefix string) *s3.Bucket {
	t.Helper()
	loc, err := s3.New("s3://"+at.bucket+"/"+prefix, at.url)
	if err != nil {
		t.Fatal(err)
	}
	return s3.Open(loc)
}

// keys are the objects under prefix.
func (l *codeLab) keys(t *testing.T, at storeAt, prefix string) (keys []string) {
	t.Helper()
	if at.fake != nil {
		for k := range at.fake.Files() {
			keys = append(keys, k)
		}
		return keys
	}
	if err := l.bucket(t, at, prefix).List(t.Context(), prefix+"/", func(o s3.Object) error { keys = append(keys, o.Key); return nil }); err != nil {
		t.Fatal(err)
	}
	return keys
}

// keyLike is the one object whose key begins and ends so.
func (l *codeLab) keyLike(t *testing.T, at storeAt, begin, end string) string {
	t.Helper()
	var found []string
	keys := l.keys(t, at, begin[:strings.Index(begin, "/")])
	for _, k := range keys {
		if strings.HasPrefix(k, begin) && strings.HasSuffix(k, end) {
			found = append(found, k)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d objects %q...%q, want 1: %q", len(found), begin, end, keys)
	}
	return found[0]
}

// inBucket wants object key to be file.
func (l *codeLab) inBucket(t *testing.T, at storeAt, key, file string) {
	t.Helper()
	var b []byte
	if at.fake != nil {
		b = at.fake.Files()[key]
	} else {
		o := l.bucket(t, at, "journey")
		size, tag, err := o.Stat(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		b = make([]byte, size)
		if _, err := o.Reader(t.Context(), key, tag, size).ReadAt(b, 0); err != nil {
			t.Fatal(err)
		}
	}
	copied := filepath.Join(t.TempDir(), "copied")
	if err := os.WriteFile(copied, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if sha256File(t, copied) != sha256File(t, file) {
		t.Fatalf("%s, %d bytes, is not what was sent", key, len(b))
	}
}
