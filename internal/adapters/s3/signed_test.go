// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
)

// The example that Amazon publishes for a signature in the query
// (docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html). The
// test store's own check has to agree, or it would prove nothing below.
func TestSignedURLOfThePublishedExample(t *testing.T) {
	t.Parallel()
	const (
		at     = "https://examplebucket.s3.amazonaws.com/test.txt"
		id     = "AKIAIOSFODNN7EXAMPLE"
		secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" // #nosec G101 -- Amazon's published example
		want   = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	)
	b := s3.Open(s3.Location{Bucket: "examplebucket"}).At(func() time.Time { return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC) })
	got, ends, err := b.SignWith(t.Context(), at, id, secret, "us-east-1", 24*time.Hour)
	must(t, err)
	u, err := url.Parse(got)
	must(t, err)
	if sig := u.Query().Get("X-Amz-Signature"); sig != want {
		t.Errorf("signed %s, the example is %s", sig, want)
	}
	if sig := s3test.Signature(secret, "GET", u.Host, u.EscapedPath(), u.RawQuery); sig != want {
		t.Errorf("the test store wants %s, the example is %s", sig, want)
	}
	if !ends.Equal(time.Date(2013, 5, 25, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("it ends at %s", ends)
	}
}

// fetched is what a request of a URL brings, as anybody makes it.
func fetched(t testing.TB, method, at string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, at, strings.NewReader(""))
	must(t, err)
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	defer res.Body.Close() //nolint:errcheck
	p, err := io.ReadAll(res.Body)
	must(t, err)
	return res.StatusCode, res.Header, p
}

// Names that an address, a header or a signature could take for something else.
var oddNames = []string{"report.pdf", "a?b#c.txt", "100% + 1&x=y;z.txt", `say "hi"\now.txt`, "übergroß 報告.html", "a+b c.svg", "%2e%2F%00.txt", "'(1)*~!$,:@[].txt"}

// signedContract is what holds of a signed URL at every store: it gives one
// object to a GET under its own name as a download, and nothing else to anybody.
func signedContract(t *testing.T, b *s3.Bucket) {
	in := func(name string) string { return b.Location().Key("20 1/" + name) }
	for i, name := range oddNames {
		want := []byte("what is in " + name)
		must(t, b.Put(t.Context(), in(name), want))
		_, tag, err := b.Stat(t.Context(), in(name))
		must(t, err)
		before := time.Now()
		at, ends, err := b.Sign(t.Context(), in(name), tag, name)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if ends.After(time.Now().Add(7*24*time.Hour)) || ends.Before(before.Add(7*24*time.Hour-2*time.Second)) {
			t.Errorf("%q ends at %s", name, ends)
		}
		status, h, got := fetched(t, "GET", at)
		if status != 200 || !bytes.Equal(got, want) {
			t.Fatalf("%q: %d %q", name, status, got)
		}
		kind, p, err := mime.ParseMediaType(h.Get("Content-Disposition"))
		if err != nil || kind != "attachment" || p["filename"] != name || h.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("%q comes as %q %q (%v), %q", name, kind, p["filename"], err, h.Get("Content-Type"))
		}
		if i > 1 {
			continue
		}
		// Nothing else: no other method, name, list, upload, version or end.
		other := in(oddNames[1-i])
		must(t, b.Put(t.Context(), other, []byte("another file")))
		u, err := url.Parse(at)
		must(t, err)
		base, dir := u.Scheme+"://"+u.Host, u.EscapedPath()[:strings.LastIndex(u.EscapedPath(), "/")]
		root := dir[:strings.Index(dir[1:], "/")+1] // the bucket
		for what, c := range map[string]struct{ method, at string }{
			"a write":              {"PUT", at},
			"a delete":             {"DELETE", at},
			"a post":               {"POST", at},
			"a look at its header": {"HEAD", at},
			"another file":         {"GET", base + dir + "/" + url.PathEscape(oddNames[1-i]) + "?" + u.RawQuery},
			"the folder":           {"GET", base + dir + "/?" + u.RawQuery},
			"the bucket's list":    {"GET", base + root + "/?" + u.RawQuery + "&list-type=2"},
			"the bucket":           {"GET", base + root + "?" + u.RawQuery},
			"its uploads":          {"GET", at + "&uploads="},
			"an upload to it":      {"POST", at + "&uploads="},
			"its rights":           {"GET", at + "&acl="},
			"another version":      {"GET", at + "&versionId=1"},
			"a longer life":        {"GET", strings.Replace(at, "X-Amz-Expires=604800", "X-Amz-Expires=604799", 1)},
			"another day":          {"GET", strings.Replace(at, "X-Amz-Date=20", "X-Amz-Date=21", 1)},
			"shown as a page":      {"GET", strings.Replace(at, "=attachment", "=inline", 1)},
			"another type":         {"GET", strings.Replace(at, "octet-stream", "xhtml%2Bxml", 1)},
		} {
			if c.at == at && c.method == "GET" {
				t.Fatalf("%s: the same request", what)
			}
			// Google answers a HEAD of a URL signed for GET: no more than whoever has it gets anyway.
			if status, _, p := fetched(t, c.method, c.at); status/100 == 2 && (c.method != "HEAD" || len(p) > 0) || bytes.Contains(p, want) {
				t.Errorf("%s: %d %q", what, status, p)
			}
		}
		if _, _, got := fetched(t, "GET", at); !bytes.Equal(got, want) {
			t.Fatalf("a refused request changed the file: %q", got)
		}
	}
	// A file with nothing in it, and one that is another by now, or gone.
	name := in("empty")
	must(t, b.Empty(t.Context(), name))
	_, tag, err := b.Stat(t.Context(), name)
	must(t, err)
	at, _, err := b.Sign(t.Context(), name, tag, "empty")
	must(t, err)
	if status, _, p := fetched(t, "GET", at); status != 200 || len(p) != 0 {
		t.Errorf("an empty file: %d %q", status, p)
	}
	must(t, b.Put(t.Context(), name, []byte("another")))
	if _, _, err := b.Sign(t.Context(), name, tag, "empty"); !errors.Is(err, s3.ErrOther) {
		t.Errorf("a file that was replaced: %v", err)
	}
	must(t, b.Put(t.Context(), in("full"), []byte("full")))
	_, full, err := b.Stat(t.Context(), in("full"))
	must(t, err)
	must(t, b.Empty(t.Context(), in("full")))
	if _, _, err := b.Sign(t.Context(), in("full"), full, "full"); !errors.Is(err, s3.ErrOther) {
		t.Errorf("a file that was replaced by an empty one: %v", err)
	}
	// Copied under another name and deleted, the URL ends.
	_, tag, err = b.Stat(t.Context(), name)
	must(t, err)
	at, _, err = b.Sign(t.Context(), name, tag, "empty")
	must(t, err)
	if err := b.Copy(t.Context(), name, `"other"`, name+" moved"); !errors.Is(err, s3.ErrOther) {
		t.Errorf("a copy of another file: %v", err)
	}
	must(t, b.Copy(t.Context(), name, tag, in("a?b#c.txt")+" moved"))
	must(t, b.Try(t.Context(), at, tag, "empty"))
	must(t, b.Delete(t.Context(), name))
	if err := b.Try(t.Context(), at, tag, "empty"); !errors.Is(err, s3.ErrSignedRefused) {
		t.Errorf("the URL of a deleted file: %v", err)
	}
	if _, _, err := b.Sign(t.Context(), name, tag, "empty"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a deleted file: %v", err)
	}
	if err := b.Copy(t.Context(), name, tag, name+" 2"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a copy of a deleted file: %v", err)
	}
	// The same of a file that was stored in parts, as every file of an inbox
	// is: its tag has another form.
	name = in("in parts")
	parts := func(what string) string {
		must(t, inParts(t.Context(), b, name, what))
		_, tag, err := b.Stat(t.Context(), name)
		must(t, err)
		return tag
	}
	was, now := parts("one"), parts("two")
	for what, tag := range map[string]string{"in parts": was, "in one": tag} {
		if err := b.Copy(t.Context(), name, tag, name+" moved"); !errors.Is(err, s3.ErrOther) {
			t.Errorf("a copy of another file, stored %s: %v", what, err)
		}
	}
	if _, _, err := b.Stat(t.Context(), name+" moved"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("another file was copied: %v", err)
	}
	must(t, b.Copy(t.Context(), name, now, name+" moved"))
	if size, _, err := b.Stat(t.Context(), name+" moved"); err != nil || size != 3 {
		t.Errorf("the copy of a file in parts: %d, %v", size, err)
	}
	must(t, b.Delete(t.Context(), name))
	if err := b.Copy(t.Context(), name, now, name+" 2"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a copy of a deleted file in parts: %v", err)
	}
	size, _, err := b.Stat(t.Context(), in("a?b#c.txt")+" moved")
	if err != nil || size != 7 {
		t.Errorf("the copy: %d, %v", size, err)
	}
	// Over, by the store's clock: made 7 days and a minute ago, and one that
	// has some minutes left.
	name = in("report.pdf")
	_, tag, err = b.Stat(t.Context(), name)
	must(t, err)
	defer b.At(time.Now)
	b.At(func() time.Time { return time.Now().Add(-s3.SignedLife - time.Minute) })
	if at, ends, err := b.Sign(t.Context(), name, tag, "x"); !errors.Is(err, s3.ErrSignedRefused) || ends.After(time.Now()) {
		t.Errorf("a URL that is over: %v, ends %s", err, ends)
	} else if status, _, p := fetched(t, "GET", at); status != 403 && status != 400 { // 400: Google's word for it, ExpiredToken
		t.Errorf("a URL that is over: %d %q", status, p)
	}
	b.At(func() time.Time { return time.Now().Add(-s3.SignedLife + 10*time.Minute) })
	if _, _, err := b.Sign(t.Context(), name, tag, "x"); err != nil {
		t.Errorf("a URL with minutes left: %v", err)
	}
	must(t, b.List(t.Context(), b.Location().Key(""), func(o s3.Object) error { return b.Delete(t.Context(), o.Key) }))
}

// inParts stores what as name, as the inbox stores a file.
func inParts(ctx context.Context, b *s3.Bucket, name, what string) error {
	up, err := b.Begin(ctx, name)
	if err != nil {
		return err
	}
	tag, err := b.Part(ctx, name, up, 1, strings.NewReader(what), int64(len(what)), sha256.Sum256([]byte(what)))
	if err != nil {
		return err
	}
	return b.Complete(ctx, name, up, []string{tag})
}

func TestSignedURLWithoutConditionalCopies(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	s.Google()
	signedContract(t, b)
}

// A store that refuses the condition itself: a file that is another one at any
// moment of the copy is never taken for the one that was noted, and nothing is
// left of it.
func TestCopyWhereTheConditionIsRefused(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	for _, c := range []struct {
		name   string
		before func(op string, n int, put func(string)) // the nth request op comes
		want   error
		asked  []string
	}{
		{"the same all along", func(string, int, func(string)) {}, nil, []string{"Copy", "Head", "Copy", "Head"}},
		{"another before, the same again after", func(op string, n int, put func(string)) {
			switch {
			case op == "Copy" && n == 1:
				put("other")
			case op == "Head" && n == 2:
				put("noted")
			}
		}, s3.ErrOther, []string{"Copy", "Head"}},
		{"another as it is copied", func(op string, n int, put func(string)) {
			if op == "Copy" && n == 2 {
				put("other")
			}
		}, s3.ErrOther, []string{"Copy", "Head", "Copy", "Head", "Delete"}},
		{"deleted after it was copied", func(op string, n int, put func(string)) {
			if op == "Head" && n == 2 {
				put("")
			}
		}, s3.ErrOther, []string{"Copy", "Head", "Copy", "Head", "Delete"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, b := bucket(t)
			s.Google()
			const from, to = "in box/x", "in box/moved/x"
			must(t, inParts(t.Context(), b, from, "noted"))
			_, tag, err := b.Stat(t.Context(), from)
			must(t, err)
			began := len(s.Requests())
			seen := map[string]int{}
			s.OnRequest(func(op, _ string) *s3test.Fault {
				seen[op]++
				c.before(op, seen[op], func(what string) {
					if s.Set(from, nil); what != "" {
						s.SetInParts(from, []byte(what))
					}
				})
				return nil
			})
			if err := b.Copy(t.Context(), from, tag, to); !errors.Is(err, c.want) {
				t.Errorf("%v, want %v", err, c.want)
			}
			if got := s.Requests()[began:]; !slices.Equal(got, c.asked) {
				t.Errorf("the store was asked %q, want %q", got, c.asked)
			}
			if got, there := s.Files()[to]; there != (c.want == nil) || there && string(got) != "noted" {
				t.Errorf("the copy: %q, there: %v", got, there)
			}
		})
	}
}

func TestSignedURLInProcess(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	signedContract(t, b)
	// The URL lives to the second that was said, by the store's clock.
	s.Set("in box/x", []byte("x"))
	_, tag, err := b.Stat(t.Context(), "in box/x")
	must(t, err)
	at, ends, err := b.Sign(t.Context(), "in box/x", tag, "x")
	must(t, err)
	for d, want := range map[time.Duration]int{-time.Second: 200, 0: 200, time.Second: 403} {
		s.Clock(func() time.Time { return ends.Add(d) })
		if status, _, _ := fetched(t, "GET", at); status != want {
			t.Errorf("%s after its end: %d, want %d", d, status, want)
		}
	}
	s.Clock(time.Now)
	// Neither the URL nor a key is in what goes wrong with it.
	b.Patient(time.Millisecond, 200*time.Millisecond)
	for _, f := range []s3test.Fault{{Cut: true}, {Late: time.Minute}, {Status: 503, Code: "SlowDown"}} {
		s.OnRequest(func(op, _ string) *s3test.Fault {
			if op == "Signed" {
				return &f
			}
			return nil
		})
		err := b.Try(t.Context(), at, tag, "x")
		if err == nil || errors.Is(err, s3.ErrSignedRefused) {
			t.Fatalf("%+v: %v", f, err)
		}
		for _, said := range []string{err.Error(), b.Location().Next(err)} {
			if strings.Contains(said, "Signature") || strings.Contains(said, s3test.KeyID) || strings.Contains(said, s3test.Secret) {
				t.Errorf("%+v: %s", f, said)
			}
		}
	}
	s.OnRequest(nil)
	b.Patient(time.Second, 5*time.Second)
	// A store that does not take the name would show the file as it likes.
	s.Nameless()
	if _, _, err := b.Sign(t.Context(), "in box/x", tag, "x"); !errors.Is(err, s3.ErrNoName) {
		t.Fatalf("a store that drops the name: %v", err)
	}
}

// The secret is in no URL; the key's id is, and nothing signs with keys that
// end by themselves.
func TestSignedURLAndTheKeys(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	s.Set("in box/x", []byte("x"))
	_, tag, err := b.Stat(t.Context(), "in box/x")
	must(t, err)
	at, _, err := b.Sign(t.Context(), "in box/x", tag, "x")
	must(t, err)
	if strings.Contains(at, s3test.Secret) || !strings.Contains(at, s3test.KeyID) {
		t.Errorf("the URL is %s", at)
	}
	// Learned from the store, not assumed: the region is in what is signed.
	asked := 0
	s.OnRequest(func(op, _ string) *s3test.Fault {
		if asked++; asked == 1 {
			return &s3test.Fault{Status: 400, Code: "AuthorizationHeaderMalformed", Region: "eu-central-1"}
		}
		return nil
	})
	at, _, err = s3.Open(b.Location()).Sign(t.Context(), "in box/x", tag, "x")
	if err != nil || !strings.Contains(at, "%2Feu-central-1%2Fs3") {
		t.Errorf("in another region: %s, %v", at, err)
	}
	s.OnRequest(nil)
	t.Setenv("AWS_SESSION_TOKEN", "for-an-hour")
	if at, _, err := s3.Open(b.Location()).Sign(t.Context(), "in box/x", tag, "x"); !errors.Is(err, s3.ErrKeysEnd) || at != "" {
		t.Errorf("with a session token: %q, %v", at, err)
	}
}

func TestDisposition(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"report.pdf":             `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`,
		"größe 報.txt":            `attachment; filename="gr__e _.txt"; filename*=UTF-8''gr%C3%B6%C3%9Fe%20%E5%A0%B1.txt`,
		`a"b\c%d/e` + "\r\nX: y": `attachment; filename="a_b_c_d_e__X: y"; filename*=UTF-8''a%22b%5Cc%25d%2Fe%0D%0AX%3A%20y`,
	} {
		if got := s3.Disposition(name); got != want {
			t.Errorf("%q:\n%s\nwant\n%s", name, got, want)
		}
	}
}

// Who can reach a store, by its address.
func TestNear(t *testing.T) {
	t.Parallel()
	for at, want := range map[string]bool{
		"": false, "https://203.0.113.7": false, "https://[2001:db8::1]:9000": false,
		"http://127.0.0.1:9000": true, "https://192.168.1.5": true, "https://10.0.0.1": true, "https://100.64.3.4": true, "https://[fd00::1]": true, "https://[::ffff:10.0.0.1]": true, "https://169.254.1.1": true,
		"https://nas": true, "https://nas.local:9000": true, "https://minio.lan.": true, "https://localhost": true,
	} {
		if got := (s3.Location{Bucket: "files", Endpoint: at}).Near(context.Background()); got != want {
			t.Errorf("%q: %v", at, got)
		}
	}
}
