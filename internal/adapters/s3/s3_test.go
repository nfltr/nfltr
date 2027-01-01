// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/internal/adapters/s3/s3test"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/send/xfer"
	"github.com/nfltr/nfltr/send/xfer/xfertest"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func location(t testing.TB, store, endpoint string) s3.Location {
	t.Helper()
	l, err := s3.New(store, endpoint)
	must(t, err)
	return l
}

func bucket(t testing.TB) (*s3test.Store, *s3.Bucket) {
	t.Helper()
	s3test.Env(t, false)
	s := s3test.New(t, "files")
	return s, s3.Open(location(t, "s3://files/in box", s.URL)).Patient(5*time.Second, 5*time.Second)
}

func contract(t *testing.T, b *s3.Bucket) {
	name := b.Location().Key("contract-" + rand.Text())
	xfertest.ObjectsContract(t, b, name, 5<<20, func(name string) ([]byte, error) {
		size, tag, err := b.Stat(t.Context(), name)
		if err != nil {
			return nil, err
		}
		p := make([]byte, size)
		r := b.Reader(t.Context(), name, tag, size)
		_, err = r.ReadAt(p, 0)
		return p, errors.Join(err, r.Close())
	})
	must(t, b.Test(t.Context()))
	var keys []string
	list := func(prefix string) []string {
		keys = nil
		must(t, b.List(t.Context(), prefix, func(o s3.Object) error {
			if _, tag, err := b.Stat(t.Context(), o.Key); err != nil || tag != o.ETag {
				t.Errorf("%q is listed with the tag %s, and has %s, %v", o.Key, o.ETag, tag, err)
			}
			keys = append(keys, o.Key)
			return nil
		}))
		return keys
	}
	if got := list(name); len(got) != 4 || !slices.Contains(got, name+"/a ü+%&=?#'(1)*~.txt") {
		t.Fatalf("listed %q", got)
	}
	for _, k := range slices.Clone(list(name)) {
		must(t, b.Delete(t.Context(), k))
		must(t, b.Delete(t.Context(), k))
	}
	if got := list(b.Location().Key("")); len(got) != 0 {
		t.Fatalf("%q are left", got)
	}
}

func TestContractInProcess(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	_, b := bucket(t)
	contract(t, b)
}

// TestContractRealStore runs against a store given in the environment, with its
// keys in the standard places (scripts/test-inbox-minio.sh: MinIO in a
// container on this machine).
func TestContractRealStore(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	at, name := os.Getenv("NFLTR_TEST_S3_ENDPOINT"), os.Getenv("NFLTR_TEST_S3_BUCKET")
	if at == "" {
		t.Skip("NFLTR_TEST_S3_ENDPOINT is not set (scripts/test-inbox-minio.sh sets it)")
	}
	contract(t, s3.Open(location(t, "s3://"+name+"/"+rand.Text(), at)))
	signedContract(t, s3.Open(location(t, "s3://"+name+"/"+rand.Text(), at)))
}

func TestLocation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ store, endpoint, want string }{
		{"s3://files", "", "s3://files"},
		{"s3://files/", "", "s3://files"},
		{"s3://files/in box/2/", "https://s3.example.com/", "s3://files/in box/2?endpoint=https%3A%2F%2Fs3.example.com"},
		{"s3://my.files", "http://127.0.0.1:9000", "s3://my.files?endpoint=http%3A%2F%2F127.0.0.1%3A9000"},
	} {
		l, err := s3.New(c.store, c.endpoint)
		if err != nil || l.String() != c.want {
			t.Errorf("%q at %q: %q, %v; want %q", c.store, c.endpoint, l, err, c.want)
		}
		if back, err := s3.Parse(l.String()); err != nil || back != l {
			t.Errorf("%q reads back as %+v, %v", l, back, err)
		}
	}
	for _, c := range []struct{ store, endpoint, want string }{
		{"files/x", "", "write s3://BUCKET/PREFIX"},
		{"s3://", "", "no bucket's name"},
		{"s3://Files", "", "no bucket's name"},
		{"s3://a..b", "", "no bucket's name"},
		{"s3://ab", "", "no bucket's name"},
		{"s3://files-", "", "no bucket's name"},
		{"s3://" + strings.Repeat("a", 64), "", "no bucket's name"},
		{"s3://files/../x", "", "cannot be the start"},
		{"s3://files//x", "", "cannot be the start"},
		{"s3://files/a?b", "", "cannot be the start"},
		{"s3://files/a\nb", "", "cannot be the start"},
		{"s3://files", "s3.example.com", "wants the store's address"},
		{"s3://files", "ftp://x", "wants the store's address"},
		{"s3://files", "https://id:secret@x", "takes no key"},
		{"s3://files", "https://x/files", "the bucket goes into --store"},
	} {
		if l, err := s3.New(c.store, c.endpoint); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q at %q: %v, %v; want an error with %q", c.store, c.endpoint, l, err, c.want)
		}
	}
}

// Each way a store can fail has a next step that a person can take, and
// neither says what the store said nor any part of a key.
func TestEachFailureNamesTheNextStep(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	b.Patient(10*time.Millisecond, 200*time.Millisecond)
	next := func(b *s3.Bucket) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		err := b.Test(ctx)
		if err == nil || ctx.Err() != nil {
			t.Fatalf("%v after 30 s: want an error before", err)
		}
		return b.Location().Next(err)
	}
	for _, c := range []struct {
		f    s3test.Fault
		want string
	}{
		{s3test.Fault{Status: 404, Code: "NoSuchBucket"}, "create it there, or correct the name after --store"},
		{s3test.Fault{Status: 403, Code: "AccessDenied"}, "s3:PutObject"},
		{s3test.Fault{Status: 403, Code: "InvalidAccessKeyId"}, "make a new one there and put it into ~/.aws/credentials"},
		{s3test.Fault{Status: 400, Code: "ExpiredToken"}, "make a new one"},
		{s3test.Fault{Status: 403, Code: "SignatureDoesNotMatch"}, "copy both again"},
		{s3test.Fault{Status: 403, Code: "RequestTimeTooSkewed"}, "set the time"},
		{s3test.Fault{Status: 301, Code: "PermanentRedirect"}, "set AWS_REGION"},
		{s3test.Fault{Status: 507, Code: "XMinioStorageFull"}, "delete files there"},
		{s3test.Fault{Status: 503, Code: "SlowDown"}, "try again in some minutes"},
		{s3test.Fault{Status: 400, Code: "odd " + s3test.KeyID}, "check the bucket's settings"},
		{s3test.Fault{Cut: true}, "cannot be reached"},
		{s3test.Fault{Late: time.Minute}, "does not answer"},
	} {
		s.OnRequest(func(string, string) *s3test.Fault { return &c.f })
		got := next(b)
		if !strings.Contains(got, c.want) || strings.Contains(got, s3test.KeyID) || strings.Contains(got, s3test.Secret) || strings.Contains(got, "message") {
			t.Errorf("%+v: %q, want %q in it", c.f, got, c.want)
		}
	}
	s.OnRequest(nil)
	at := func(endpoint string) *s3.Bucket {
		return s3.Open(location(t, "s3://files", endpoint)).Patient(10*time.Millisecond, 2*time.Second)
	}
	tls := httptest.NewTLSServer(s)
	defer tls.Close()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", "x")
		_, _ = io.WriteString(w, "<html>hello")
	}))
	defer page.Close()
	for endpoint, want := range map[string]string{
		fmt.Sprintf("http://127.0.0.1:%d", nfltrtestbin.RefusedPort(t)): "cannot be reached",
		"https://" + strings.TrimPrefix(s.URL, "http://"):               "write --endpoint http://",
		tls.URL:                       "certificate",
		"http://no-such-host.invalid": "is not known",
	} {
		if got := next(at(endpoint)); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q in it", endpoint, got, want)
		}
	}
	if err := at(page.URL).List(t.Context(), "", nil); err == nil || !strings.Contains(err.Error(), "S3 interface") {
		t.Errorf("a web page: %v", err)
	}
	s3test.Env(t, true)
	if got := next(at(s.URL)); !strings.Contains(got, "there are no keys for the bucket: put them into ~/.aws/credentials") {
		t.Errorf("no keys: %q", got)
	}
	t.Setenv("AWS_PROFILE", "inbox")
	if got := next(at(s.URL)); !strings.Contains(got, `the profile "inbox"`) {
		t.Errorf("no such profile: %q", got)
	}
}

// Keys are found where the AWS tools look, in their order, and new ones in the
// file are taken when the store refuses the old: without a restart.
func TestKeysFromTheStandardPlaces(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, _ := bucket(t)
	open := func() *s3.Bucket { return s3.Open(location(t, "s3://files", s.URL)).Patient(time.Second, time.Second) }
	from := func(want string) {
		t.Helper()
		b := open()
		if err := b.Test(t.Context()); err != nil || !strings.HasSuffix(b.KeysFrom(), want) {
			t.Fatalf("keys from %q, %v; want %q", b.KeysFrom(), err, want)
		}
	}
	from("the environment")
	s3test.Env(t, true)
	dir := t.TempDir()
	creds, config := filepath.Join(dir, "credentials"), filepath.Join(dir, "config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", creds)
	t.Setenv("AWS_CONFIG_FILE", config)
	good := "aws_access_key_id = " + s3test.KeyID + "\naws_secret_access_key=" + s3test.Secret + "\n"
	must(t, os.WriteFile(creds, []byte("# mine\n[other]\naws_access_key_id = x\naws_secret_access_key = y\n[default]\n"+good), 0o600))
	from("credentials")
	b := open()
	must(t, os.WriteFile(creds, []byte("[default]\naws_access_key_id = old\naws_secret_access_key = old\n"), 0o600))
	if err := b.Test(t.Context()); err == nil {
		t.Fatal("the old key works")
	}
	must(t, os.WriteFile(creds, []byte("[default]\n"+good), 0o600))
	must(t, b.Test(t.Context()))
	must(t, os.WriteFile(creds, nil, 0o600))
	must(t, os.WriteFile(config, []byte("[profile inbox]\nregion = eu-west-1\ns3 =\n  aws_access_key_id = nested\n"+good), 0o600))
	t.Setenv("AWS_PROFILE", "inbox")
	from("config")

	// Roles: a container's, then the instance's, each with its token.
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "none"))
	role := fmt.Sprintf(`{"Code":"Success","AccessKeyId":%q,"SecretAccessKey":%q,"Token":"t","Expiration":%q}`, s3test.KeyID, s3test.Secret, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/container" && r.Header.Get("Authorization") == "tok":
			_, _ = io.WriteString(w, role)
		case r.URL.Path == "/latest/api/token" && r.Method == http.MethodPut:
			w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "600")
			_, _ = io.WriteString(w, "session")
		case r.Header.Get("X-Aws-Ec2-Metadata-Token") != "session":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			_, _ = io.WriteString(w, "inbox-role")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/inbox-role":
			_, _ = io.WriteString(w, role)
		case r.URL.Path == "/latest/dynamic/instance-identity/document":
			_, _ = io.WriteString(w, `{"region":"eu-west-1"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer meta.Close()
	t.Setenv("AWS_EC2_METADATA_DISABLED", "")
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", meta.URL)
	from("the instance's role")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", meta.URL+"/container")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "tok")
	from("the container's role")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://192.0.2.1/x")
	if err := open().Test(t.Context()); !errors.Is(err, s3.ErrNoKeys) || !strings.Contains(err.Error(), "wants https, or this machine") {
		t.Fatalf("a token went to another machine over plain HTTP: %v", err)
	}
}

// A fault that passes is not seen: the request is made again, with the whole
// body. One that does not is told at once.
func TestRequestsAreMadeAgain(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	p := bytes.Repeat([]byte("0123456789"), 60000)
	for _, f := range []s3test.Fault{{Cut: true}, {Lost: true}, {Status: 503, Code: "SlowDown"}, {Status: 500, Code: "InternalError"}, {Status: 429}, {Status: 400, Code: "RequestTimeout"}} {
		n := map[string]int{}
		s.OnRequest(func(op, _ string) *s3test.Fault {
			if n[op]++; n[op] == 1 && op != "Complete" && op != "Begin" && (op != "Head" || f.Status != 400) { // a HEAD has no code
				return &f
			}
			return nil
		})
		up, err := b.Begin(t.Context(), "x")
		must(t, err)
		tag, err := b.Part(t.Context(), "x", up, 1, bytes.NewReader(p), int64(len(p)), sha256.Sum256(p))
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		must(t, b.Complete(t.Context(), "x", up, []string{tag}))
		size, tag, err := b.Stat(t.Context(), "x")
		must(t, err)
		got := make([]byte, size)
		if _, err := b.Reader(t.Context(), "x", tag, size).ReadAt(got, 0); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("%+v: read back %d bytes, %v", f, size, err)
		}
	}
	n := 0
	s.OnRequest(func(string, string) *s3test.Fault { n++; return &s3test.Fault{Status: 403, Code: "AccessDenied"} })
	if _, err := b.Begin(t.Context(), "x"); err == nil || n != 1 {
		t.Fatalf("%v after %d requests, want one", err, n)
	}
	n = 0 // nor is one with no room: whoever sends would wait to hear the same
	s.OnRequest(func(string, string) *s3test.Fault { n++; return &s3test.Fault{Status: 507, Code: "XMinioStorageFull"} })
	if _, err := b.Begin(t.Context(), "x"); err == nil || n != 1 {
		t.Fatalf("a full store: %v after %d requests, want one", err, n)
	}
	// No byte for the quiet time is a fault too; and the caller's end ends it.
	b.Patient(time.Millisecond, 100*time.Millisecond)
	s.OnRequest(func(string, string) *s3test.Fault { return &s3test.Fault{Late: time.Minute} })
	if err := b.Put(t.Context(), "x", p); err == nil {
		t.Fatal("no error of a store that does not answer")
	}
	ctx, cancel := context.WithCancel(t.Context())
	b.Patient(time.Minute, time.Minute)
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := b.Put(ctx, "x", p); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v, want canceled", err)
	}
}

// The store that knows the bucket in another region says which: it is asked
// there, once.
func TestRegionIsLearned(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	s.OnRequest(func(string, string) *s3test.Fault {
		if len(s.Requests()) == 1 {
			return &s3test.Fault{Status: 400, Code: "AuthorizationHeaderMalformed", Region: "eu-central-1"}
		}
		return nil
	})
	must(t, b.Put(t.Context(), "x", nil))
	if n := len(s.Requests()); n != 2 {
		t.Fatalf("%d requests, want 2", n)
	}
	s.OnRequest(func(string, string) *s3test.Fault {
		return &s3test.Fault{Status: 301, Code: "PermanentRedirect", Region: "us-west-2"}
	})
	if err := b.Put(t.Context(), "x", nil); err == nil {
		t.Fatal("a store that sends on for ever is no error")
	}
}

// Complete can fail in an answer of 200.
func TestCompleteThatFailsInItsBody(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s3test.Env(t, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "\n<?xml version=\"1.0\"?>\n<Error><Code>NoSuchUpload</Code></Error>")
	}))
	defer srv.Close()
	b := s3.Open(location(t, "s3://files", srv.URL))
	if err := b.Complete(t.Context(), "x", "u", []string{"t"}); !errors.Is(err, xfer.ErrNoUpload) {
		t.Fatalf("%v", err)
	}
}

// A file is read by ranges at any place; one that was replaced or deleted in
// the bucket is not read as if it were the old.
func TestReader(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	p := make([]byte, 40<<20)
	_, _ = rand.Read(p)
	s.Set("x", p)
	size, tag, err := b.Stat(t.Context(), "x")
	must(t, err)
	r := b.Reader(t.Context(), "x", tag, size)
	defer r.Close() //nolint:errcheck
	buf := make([]byte, 256<<10)
	for at := 0; at < len(p); at += len(buf) {
		if n, err := r.ReadAt(buf, int64(at)); err != nil || !bytes.Equal(buf[:n], p[at:at+n]) {
			t.Fatalf("at %d: %d bytes, %v", at, n, err)
		}
	}
	if n := len(s.Requests()); n != 1+10 { // the Stat, and ten ranges of 4 MiB
		t.Errorf("%d requests for a file read in order", n)
	}
	if n, err := r.ReadAt(buf, size-10); n != 10 || !errors.Is(err, io.EOF) || !bytes.Equal(buf[:10], p[size-10:]) {
		t.Fatalf("the end: %d, %v", n, err)
	}
	other := bytes.Clone(p)
	other[0]++
	s.Set("x", other)
	if _, err := r.ReadAt(buf, 0); !errors.Is(err, s3.ErrOther) {
		t.Fatalf("replaced: %v", err)
	}
	s.Set("x", nil)
	if _, err := r.ReadAt(buf, 0); !errors.Is(err, s3.ErrOther) {
		t.Fatalf("deleted: %v", err)
	}
	if _, _, err := b.Stat(t.Context(), "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat: %v", err)
	}
}

// The test of a bucket leaves nothing there, also when it fails half way.
func TestTestLeavesNothing(t *testing.T) {
	//serial: the keys are in the environment (t.Setenv)
	s, b := bucket(t)
	for _, op := range []string{"", "Head", "Get", "List", "Begin", "Abort", "Uploads"} {
		s.OnRequest(func(o, _ string) *s3test.Fault {
			if o == op {
				return &s3test.Fault{Status: 403, Code: "AccessDenied"}
			}
			return nil
		})
		if err := b.Test(t.Context()); (err == nil) != (op == "") {
			t.Fatalf("%q refused: %v", op, err)
		}
		if n := len(s.Files()); n != 0 {
			t.Fatalf("%q refused: %d files are left", op, n)
		}
	}
	s.OnRequest(func(o, _ string) *s3test.Fault {
		if o == "Delete" {
			return &s3test.Fault{Status: 403, Code: "AccessDenied"}
		}
		return nil
	})
	if err := b.Test(t.Context()); err == nil {
		t.Fatal("a key that may not delete passes")
	}
}
