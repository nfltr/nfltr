// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package s3test is an S3 store in this process, for tests: the requests that
// package s3 makes, checked as a store checks them, over HTTP on loopback, and
// faults on request.
package s3test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The keys that the store takes.
const (
	KeyID  = "s3test-key"
	Secret = "s3test-secret"
)

// Fault is what happens to a request in place of its answer.
type Fault struct {
	Status int           // answered with this error, without effect
	Code   string        // of it
	Region string        // of it
	Cut    bool          // the connection is cut before the request has an effect
	Lost   bool          // it has its effect and the connection is cut
	Late   time.Duration // the answer comes so late
	Rate   int           // the answer's body comes at so many bytes a second
}

// Store is an S3 store with one bucket.
type Store struct {
	URL string

	asking sync.Mutex // f of OnRequest runs once at a time

	mu     sync.Mutex
	bucket string
	fault  func(op, key string) *Fault
	files  map[string]object
	ups    map[string]*upload
	next   int
	light  bool
	ops    []string
	now    func() time.Time
	plain  bool
	google bool
}

type object struct {
	b    []byte
	tag  string
	size int
}

// Light makes the store keep no byte of a part, but its size, for files larger
// than the memory of a test: they cannot be read back.
func (s *Store) Light() { s.mu.Lock(); defer s.mu.Unlock(); s.light = true }

// Sizes are the objects' sizes.
func (s *Store) Sizes() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, o := range s.files {
		out[k] = o.size
	}
	return out
}

// Clock sets the store's clock, by which signed URLs end.
func (s *Store) Clock(now func() time.Time) { s.mu.Lock(); defer s.mu.Unlock(); s.now = now }

// Nameless makes the store give signed URLs' files without the name asked for.
func (s *Store) Nameless() { s.mu.Lock(); defer s.mu.Unlock(); s.plain = true }

// Google makes the store refuse, as Google Cloud Storage does, a copy whose
// condition names a tag that is no plain hash, right or wrong: a file that was
// stored in parts has such a tag ("...-1").
func (s *Store) Google() { s.mu.Lock(); defer s.mu.Unlock(); s.google = true }

type upload struct {
	key   string
	parts map[int]object
}

// New starts a store that holds bucket until the test ends.
func New(t testing.TB, bucket string) *Store {
	s := &Store{bucket: bucket, files: map[string]object{}, ups: map[string]*upload{}, now: time.Now}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Env points the standard places of keys at the store's, or with none at
// nothing, for the test.
func Env(t testing.TB, none bool) {
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI"} {
		t.Setenv(k, "")
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	if !none {
		t.Setenv("AWS_ACCESS_KEY_ID", KeyID)
		t.Setenv("AWS_SECRET_ACCESS_KEY", Secret)
	}
}

// OnRequest sets what may go wrong: f is asked at every request, by its name
// (Begin, Part, Complete, Abort, Uploads, Put, Copy, Get, Head, Delete, List; Signed: any
// request with a signature in its URL).
func (s *Store) OnRequest(f func(op, key string) *Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = f
}

// Files are the objects.
func (s *Store) Files() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for k, o := range s.files {
		out[k] = o.b
	}
	return out
}

// Under is the number of uploads under way.
func (s *Store) Under() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.ups) }

// Requests are the names of all requests so far.
func (s *Store) Requests() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.ops) }

// Drop forgets the uploads under way.
func (s *Store) Drop() { s.mu.Lock(); defer s.mu.Unlock(); clear(s.ups) }

// Set makes an object, or with nil removes it.
func (s *Store) Set(key string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if delete(s.files, key); b != nil {
		s.files[key] = object{b, tag(b), len(b)}
	}
}

// SetInParts makes an object as an upload in one part does.
func (s *Store) SetInParts(key string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[key] = object{b, partsTag(b, 1), len(b)}
}

func partsTag(b []byte, n int) string { return fmt.Sprintf(`"%x-%d"`, sha256.Sum256(b), n) }

func tag(b []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(b)) }

func name(r *http.Request, key string) string {
	q := r.URL.Query()
	switch {
	case q.Has("X-Amz-Signature"):
		return "Signed"
	case r.Method == "PUT" && r.Header.Get("X-Amz-Copy-Source") != "":
		return "Copy"
	case r.Method == "POST" && q.Has("uploads"):
		return "Begin"
	case r.Method == "POST":
		return "Complete"
	case r.Method == "PUT" && q.Has("uploadId"):
		return "Part"
	case r.Method == "PUT":
		return "Put"
	case r.Method == "DELETE" && q.Has("uploadId"):
		return "Abort"
	case r.Method == "DELETE":
		return "Delete"
	case r.Method == "HEAD":
		return "Head"
	case key == "" && q.Has("uploads"):
		return "Uploads"
	case key == "":
		return "List"
	}
	return "Get"
}

func fail(w http.ResponseWriter, status int, code, region string) {
	w.Header().Set("Content-Type", "application/xml")
	if region != "" {
		w.Header().Set("X-Amz-Bucket-Region", region)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, fmt.Sprintf("<Error><Code>%s</Code><Message>the key %s is in this message</Message><Region>%s</Region></Error>", code, KeyID, region)) // nosemgrep: no-io-writestring-to-responsewriter -- a test's store: XML of its own words
}

// slow is a connection to a store far away: each has a rate of its own.
type slow struct {
	http.ResponseWriter
	rate int
}

func (w *slow) Write(p []byte) (n int, err error) {
	const a = 20 // times a second
	for n < len(p) && err == nil {
		var m int
		m, err = w.ResponseWriter.Write(p[n:min(len(p), n+max(1, w.rate/a))])
		n += m
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		if err == nil && n < len(p) { // what is short comes at once: the store may hold its lock
			time.Sleep(time.Second / a)
		}
	}
	return n, err
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	op := name(r, key)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.ops = append(s.ops, op)
	fault := s.fault
	s.mu.Unlock()
	var f Fault
	if fault != nil {
		s.asking.Lock()
		if p := fault(op, key); p != nil {
			f = *p
		}
		s.asking.Unlock()
	}
	select {
	case <-time.After(f.Late):
	case <-r.Context().Done():
		return
	}
	if f.Rate > 0 {
		w = &slow{w, f.Rate}
	}
	sum := sha256.Sum256(body)
	switch auth := r.Header.Get("Authorization"); {
	case f.Cut:
		panic(http.ErrAbortHandler)
	case f.Status != 0:
		fail(w, f.Status, f.Code, f.Region)
	case op == "Signed":
		s.signed(w, r, bucket, key)
	case !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+KeyID+"/"):
		fail(w, http.StatusForbidden, "InvalidAccessKeyId", "")
	case r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]):
		fail(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "")
	case bucket != s.bucket:
		fail(w, http.StatusNotFound, "NoSuchBucket", "")
	case f.Lost:
		s.serve(httptest.NewRecorder(), r, op, key, body)
		panic(http.ErrAbortHandler)
	default:
		s.serve(w, r, op, key, body)
	}
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = io.WriteString(h, s)
	return h.Sum(nil)
}

// Signature is the signature that a request to this host, with this path and
// query as they were sent, has to bring in its query for the secret (AWS
// Signature Version 4, written from its description and not from any signer),
// "" when it names none.
func Signature(secret, method, host, path, query string) string {
	var in []string
	q := map[string]string{}
	for _, kv := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if v, err := url.PathUnescape(v); err == nil {
			q[k] = v
		}
		if k != "X-Amz-Signature" {
			in = append(in, kv)
		}
	}
	slices.Sort(in)
	_, scope, ok := strings.Cut(q["X-Amz-Credential"], "/")
	parts := strings.Split(scope, "/")
	if !ok || len(parts) != 4 || q["X-Amz-SignedHeaders"] != "host" || q["X-Amz-Algorithm"] != "AWS4-HMAC-SHA256" {
		return ""
	}
	asked := sha256.Sum256([]byte(method + "\n" + path + "\n" + strings.Join(in, "&") + "\nhost:" + host + "\n\nhost\nUNSIGNED-PAYLOAD"))
	key := []byte("AWS4" + secret)
	for _, p := range parts {
		key = mac(key, p)
	}
	return hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n"+q["X-Amz-Date"]+"\n"+scope+"\n"+hex.EncodeToString(asked[:])))
}

// signed answers a request whose signature is in its URL.
func (s *Store) signed(w http.ResponseWriter, r *http.Request, bucket, key string) {
	q := r.URL.Query()
	s.mu.Lock()
	now, plain, google := s.now(), s.plain, s.google
	s.mu.Unlock()
	from, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
	life, lerr := strconv.Atoi(q.Get("X-Amz-Expires"))
	want := Signature(Secret, r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery)
	switch {
	case !strings.HasPrefix(q.Get("X-Amz-Credential"), KeyID+"/"):
		fail(w, http.StatusForbidden, "InvalidAccessKeyId", "")
	case want == "" || want != q.Get("X-Amz-Signature"):
		fail(w, http.StatusForbidden, "SignatureDoesNotMatch", "")
	case err != nil || lerr != nil || life < 1 || life > 7*24*3600:
		fail(w, http.StatusBadRequest, "AuthorizationQueryParametersError", "")
	case from.After(now.Add(15*time.Minute)) || now.After(from.Add(time.Duration(life)*time.Second)):
		if google {
			fail(w, http.StatusBadRequest, "ExpiredToken", "")
			break
		}
		fail(w, http.StatusForbidden, "AccessDenied", "")
	case bucket != s.bucket:
		fail(w, http.StatusNotFound, "NoSuchBucket", "")
	case r.Method != http.MethodGet: // signed by somebody for something else
		fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "")
	default:
		for h, k := range map[string]string{"Content-Disposition": "response-content-disposition", "Content-Type": "response-content-type"} {
			if v := q.Get(k); v != "" && !plain {
				w.Header().Set(h, v)
			}
		}
		s.serve(w, r, "Get", key, nil)
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(v)
}

func (s *Store) serve(w http.ResponseWriter, r *http.Request, op, key string, body []byte) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	up := s.ups[q.Get("uploadId")]
	if (op == "Part" || op == "Complete" || op == "Abort") && (up == nil || up.key != key) {
		fail(w, http.StatusNotFound, "NoSuchUpload", "")
		return
	}
	switch op {
	case "Begin":
		s.next++
		id := fmt.Sprintf("up/%d+", s.next) // characters a query has to escape
		s.ups[id] = &upload{key, map[int]object{}}
		reply(w, struct {
			XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
			UploadId string   //nolint:revive // S3's name
		}{UploadId: id})
	case "Part":
		n, _ := strconv.Atoi(q.Get("partNumber"))
		if n < 1 || n > 10000 {
			fail(w, http.StatusBadRequest, "InvalidArgument", "")
			return
		}
		up.parts[n] = object{body, tag(body), len(body)}
		if s.light {
			up.parts[n] = object{nil, tag(body), len(body)}
		}
		w.Header().Set("Etag", tag(body))
	case "Complete":
		var c struct {
			Part []struct {
				PartNumber int
				ETag       string
			}
		}
		if err := xml.Unmarshal(body, &c); err != nil || len(c.Part) == 0 {
			fail(w, http.StatusBadRequest, "MalformedXML", "")
			return
		}
		var all []byte
		size := 0
		for i, p := range c.Part {
			have, ok := up.parts[p.PartNumber]
			switch {
			case !ok || have.tag != p.ETag:
				fail(w, http.StatusBadRequest, "InvalidPart", "")
				return
			case i > 0 && p.PartNumber <= c.Part[i-1].PartNumber:
				fail(w, http.StatusBadRequest, "InvalidPartOrder", "")
				return
			case i < len(c.Part)-1 && have.size < 5<<20:
				fail(w, http.StatusBadRequest, "EntityTooSmall", "")
				return
			}
			all = append(all, have.b...)
			size += have.size
		}
		s.files[key] = object{all, partsTag(all, len(c.Part)), size}
		delete(s.ups, q.Get("uploadId"))
		reply(w, struct {
			XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
			Key     string
		}{Key: key})
	case "Abort":
		delete(s.ups, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)
	case "Uploads":
		type u struct{ Key, UploadId string } //nolint:revive // S3's names
		out := struct {
			XMLName xml.Name `xml:"ListMultipartUploadsResult"`
			Upload  []u
		}{}
		for id, up := range s.ups {
			if up.key == q.Get("prefix") { // as MinIO: the uploads of that name alone
				out.Upload = append(out.Upload, u{url.QueryEscape(up.key), id})
			}
		}
		reply(w, out)
	case "Put":
		s.files[key] = object{body, tag(body), len(body)}
		w.Header().Set("Etag", tag(body))
	case "Copy":
		if m := r.Header.Get("X-Amz-Copy-Source-If-Match"); s.google && strings.Trim(m, `"0123456789abcdef`) != "" {
			fail(w, http.StatusBadRequest, "InvalidArgument", "")
			return
		}
		from, err := url.PathUnescape(strings.TrimPrefix(r.Header.Get("X-Amz-Copy-Source"), "/"+s.bucket+"/"))
		o, ok := s.files[from]
		if err != nil || !ok {
			fail(w, http.StatusNotFound, "NoSuchKey", "")
			return
		}
		if m := r.Header.Get("X-Amz-Copy-Source-If-Match"); m != "" && m != o.tag {
			fail(w, http.StatusPreconditionFailed, "PreconditionFailed", "")
			return
		}
		o.tag = tag(o.b) // a file of several parts has another tag as one
		s.files[key] = o
		reply(w, struct {
			XMLName xml.Name `xml:"CopyObjectResult"`
			ETag    string
		}{ETag: o.tag})
	case "Delete":
		delete(s.files, key)
		w.WriteHeader(http.StatusNoContent)
	case "Head", "Get":
		o, ok := s.files[key]
		if !ok {
			fail(w, http.StatusNotFound, "NoSuchKey", "")
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && m != o.tag {
			fail(w, http.StatusPreconditionFailed, "PreconditionFailed", "")
			return
		}
		w.Header().Set("Etag", o.tag)
		if op == "Head" {
			w.Header().Set("Content-Length", strconv.Itoa(o.size))
			return
		}
		b, status := o.b, http.StatusOK
		if h := r.Header.Get("Range"); h != "" {
			var from, to int
			if _, err := fmt.Sscanf(h, "bytes=%d-%d", &from, &to); err != nil || from >= len(b) {
				fail(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "")
				return
			}
			b, status = b[from:min(to+1, len(b))], http.StatusPartialContent
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(status)
		s.mu.Unlock()     // whoever reads slowly holds nobody up
		_, _ = w.Write(b) // nosemgrep: no-direct-write-to-responsewriter -- a test's store: XML and a test's bytes
		s.mu.Lock()
	case "List":
		type c struct {
			Key  string
			Size int
			ETag string
		}
		out := struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			Contents              []c
			IsTruncated           bool
			NextContinuationToken string
		}{}
		const page = 3
		for _, k := range slices.Sorted(maps.Keys(s.files)) {
			if !strings.HasPrefix(k, q.Get("prefix")) || k <= q.Get("continuation-token") {
				continue
			}
			if len(out.Contents) == page {
				out.IsTruncated = true
				break
			}
			out.Contents = append(out.Contents, c{url.QueryEscape(k), s.files[k].size, s.files[k].tag})
			out.NextContinuationToken = k
		}
		reply(w, out)
	}
}
