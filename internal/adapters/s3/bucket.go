// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mrand "math/rand/v2" // nosemgrep: math-random-used -- a retry's jitter, not a secret
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/nfltr/nfltr/send/xfer"
)

// Bucket is a Location's bucket, an xfer.Objects. Every request is tried again
// while it may pass, until patience is over.
type Bucket struct {
	l        Location
	client   *http.Client
	signer   *v4.Signer
	patience time.Duration // how long a request that may pass is tried again
	quiet    time.Duration // how long a request may move no byte
	find     func(context.Context) (keys, error)
	now      func() time.Time // of a signed URL

	mu     sync.Mutex
	keys   keys
	region string // the bucket's, as the store said
}

var _ xfer.Objects = (*Bucket)(nil)

const (
	patience = 2 * time.Minute
	quiet    = 60 * time.Second
	// answerMax bounds an answer that is read whole.
	answerMax = 4 << 20
)

// errStuck: no byte moved for Bucket.quiet.
var errStuck = errors.New("the store did not answer in time")

// Open is l's bucket. It asks nothing of it yet: a request looks for the keys
// (package doc), and again when the store says they are no good.
func Open(l Location) *Bucket {
	return &Bucket{l: l, signer: v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }),
		patience: patience, quiet: quiet, find: findKeys, now: time.Now,
		client: &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: dialer.DialContext,
				TLSHandshakeTimeout: 10 * time.Second, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second},
			// A signature is for one address: a redirect is an answer (Error).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
}

// Patient is b with other times: how long a request is tried again, and how
// long one may move no byte.
func (b *Bucket) Patient(patience, quiet time.Duration) *Bucket {
	b.patience, b.quiet = patience, quiet
	return b
}

// Location is where b's files are.
func (b *Bucket) Location() Location { return b.l }

// KeysFrom names the place the keys came from, "" before the first request.
func (b *Bucket) KeysFrom() string { b.mu.Lock(); defer b.mu.Unlock(); return b.keys.from }

// request is one request of the bucket, or of an object in it.
type request struct {
	method string
	key    string // "": the bucket itself
	query  url.Values
	header map[string]string
	body   io.ReadSeeker // nil: none
	size   int64
	sum    [32]byte // of the body
}

var noBody = sha256.Sum256(nil)

// do makes q, again while it may pass, and returns the answer, 2xx, its body
// for the caller to read and close.
func (b *Bucket) do(ctx context.Context, q request) (*http.Response, error) {
	if q.body == nil {
		q.sum = noBody
	}
	end := time.Now().Add(b.patience)
	again := 200 * time.Millisecond
	renewed, moved := false, false
	for {
		k, region, err := b.with(ctx)
		if err != nil {
			return nil, err
		}
		res, err := b.once(ctx, q, k, region)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e, ok := errors.AsType[*Error](err); ok {
			if e.Region != "" && e.Region != region && !moved { // the bucket's own: once
				moved = true
				b.mu.Lock()
				b.region = e.Region
				b.mu.Unlock()
				continue
			}
			if (e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized || e.Code == "ExpiredToken" || e.Code == "InvalidToken") && !renewed {
				renewed = true // the owner may have changed them, or a role's ended
				if now, ferr := b.find(ctx); ferr == nil && now.Credentials != k.Credentials {
					b.mu.Lock()
					b.keys = now
					b.mu.Unlock()
					continue
				}
			}
		}
		if !passes(err) || time.Now().Add(again).After(end) {
			return nil, err
		}
		select {
		case <-time.After(again/2 + mrand.N(again/2)): // #nosec G404 -- a retry's jitter, not a secret
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		again = min(2*again, 10*time.Second)
	}
}

// with are the keys and the region to sign with.
func (b *Bucket) with(ctx context.Context) (keys, string, error) {
	b.mu.Lock()
	k, region := b.keys, b.region
	b.mu.Unlock()
	if k.AccessKeyID == "" || k.CanExpire && time.Until(k.Expires) < 5*time.Minute {
		now, err := b.find(ctx)
		if err != nil && k.AccessKeyID == "" {
			return keys{}, "", err
		}
		if err == nil {
			k = now
			b.mu.Lock()
			b.keys = k
			b.mu.Unlock()
		}
	}
	return k, or(region, or(k.region, "us-east-1")), nil
}

// url is the address of q's object. A bucket of Amazon's is in the host's
// name, unless a dot in it would break the certificate.
func (b *Bucket) url(q request, region string) string {
	query := ""
	if len(q.query) > 0 {
		query = "?" + strings.ReplaceAll(q.query.Encode(), "+", "%20")
	}
	at, p := b.l.Endpoint, "/"+q.key
	if at == "" {
		host := "s3." + region + ".amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			host += ".cn"
		}
		if !strings.Contains(b.l.Bucket, ".") {
			return "https://" + b.l.Bucket + "." + host + escape(p) + query
		}
		at = "https://" + host
	}
	return at + escape("/"+b.l.Bucket+p) + query
}

// escape is a path as S3 signs it: all but unreserved characters and "/" in
// hexadecimal.
func escape(p string) string {
	var out strings.Builder
	for i := range len(p) {
		switch c := p[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', strings.IndexByte("-_.~/", c) >= 0:
			out.WriteByte(c)
		default:
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

// moving is a body that ends its request when no byte of it moved for quiet.
type moving struct {
	io.Reader
	io.Closer
	t     *time.Timer
	quiet time.Duration
}

func (m *moving) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	if err == nil {
		m.t.Reset(m.quiet)
	}
	return n, err
}

type closer func() error

func (c closer) Close() error { return c() }

func (b *Bucket) once(ctx context.Context, q request, k keys, region string) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	t := time.AfterFunc(b.quiet, func() { cancel(errStuck) })
	stop := func() { t.Stop(); cancel(nil) }
	req, err := http.NewRequestWithContext(ctx, q.method, b.url(q, region), nil)
	if err != nil {
		stop()
		return nil, err
	}
	if q.body != nil {
		if _, err := q.body.Seek(0, io.SeekStart); err != nil {
			stop()
			return nil, err
		}
		if req.ContentLength = q.size; q.size > 0 {
			req.Body = &moving{io.LimitReader(q.body, q.size), io.NopCloser(nil), t, b.quiet}
		}
	}
	for h, v := range q.header {
		req.Header.Set(h, v)
	}
	sum := hex.EncodeToString(q.sum[:])
	req.Header.Set("X-Amz-Content-Sha256", sum)
	if err := b.signer.SignHTTP(ctx, k.Credentials, req, sum, "s3", region, time.Now()); err != nil {
		stop()
		return nil, err
	}
	res, err := b.client.Do(req)
	if err != nil {
		stuck := errors.Is(context.Cause(ctx), errStuck)
		stop()
		if stuck {
			return nil, errStuck
		}
		return nil, err
	}
	t.Reset(b.quiet)
	body := res.Body
	res.Body = &moving{body, closer(func() error { stop(); return body.Close() }), t, b.quiet}
	if res.StatusCode/100 == 2 {
		return res, nil
	}
	defer res.Body.Close() //nolint:errcheck
	e := &Error{Status: res.StatusCode, Region: word(res.Header.Get("X-Amz-Bucket-Region"))}
	p, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	e.read(p)
	return nil, e
}

// read takes the code and the region of an error's XML.
func (e *Error) read(p []byte) {
	var x struct {
		XMLName xml.Name
		Code    string
		Region  string
	}
	if xml.Unmarshal(p, &x) == nil && x.XMLName.Local == "Error" {
		e.Code, e.Region = word(x.Code), or(e.Region, word(x.Region))
	}
}

// word is s when it is a short word, as a code and a region are.
func word(s string) string {
	if len(s) > 64 || strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
	}) {
		return ""
	}
	return s
}

// ask makes q and reads its answer into out (nil: dropped).
func (b *Bucket) ask(ctx context.Context, q request, out any) (http.Header, error) {
	res, err := b.do(ctx, q)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close() //nolint:errcheck
	p, err := io.ReadAll(io.LimitReader(res.Body, answerMax))
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := xml.Unmarshal(p, out); err != nil {
			return nil, errors.New("the store's answer is not S3's: is --endpoint the address of its S3 interface?")
		}
	}
	return res.Header, nil
}

// again makes f until it does not end in an answer that was cut, a few times:
// do tries a request again, not the reading of its answer.
func again(f func() error) (err error) {
	for range 3 {
		if err = f(); err == nil || !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, errStuck) {
			return err
		}
	}
	return err
}

func noUpload(err error) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Code == "NoSuchUpload" {
		return xfer.ErrNoUpload
	}
	return err
}

// Begin is xfer.Objects'. An answer that was lost leaves an upload behind that
// has no name here: Uploads finds it.
func (b *Bucket) Begin(ctx context.Context, name string) (string, error) {
	var x struct{ UploadId string } //nolint:revive // the XML's name
	_, err := b.ask(ctx, request{method: "POST", key: name, query: url.Values{"uploads": {""}}, header: map[string]string{"Content-Type": "application/octet-stream"}}, &x)
	if err == nil && x.UploadId == "" {
		err = errors.New("the store began an upload and gave no name for it")
	}
	return x.UploadId, err
}

func (b *Bucket) Part(ctx context.Context, name, upload string, n int, body io.ReadSeeker, size int64, sum [32]byte) (string, error) {
	h, err := b.ask(ctx, request{method: "PUT", key: name, query: url.Values{"partNumber": {strconv.Itoa(n)}, "uploadId": {upload}}, body: body, size: size, sum: sum}, nil)
	if err != nil {
		return "", noUpload(err)
	}
	if h.Get("Etag") == "" {
		return "", errors.New("the store took a part and gave no tag for it")
	}
	return h.Get("Etag"), nil
}

type completed struct {
	XMLName xml.Name        `xml:"CompleteMultipartUpload"`
	Part    []completedPart `xml:"Part"`
}

type completedPart struct {
	PartNumber int
	ETag       string
}

// Complete is xfer.Objects'. The store may answer 200 and say then that it
// failed: the body tells.
func (b *Bucket) Complete(ctx context.Context, name, upload string, tags []string) error {
	var c completed
	for i, t := range tags {
		c.Part = append(c.Part, completedPart{i + 1, t})
	}
	p, err := xml.Marshal(c)
	if err != nil {
		return err
	}
	q := request{method: "POST", key: name, query: url.Values{"uploadId": {upload}}, body: bytes.NewReader(p), size: int64(len(p)), sum: sha256.Sum256(p)}
	for try := 0; ; try++ {
		var x struct {
			XMLName xml.Name
			Code    string
		}
		_, err := b.ask(ctx, q, &x)
		if err == nil && x.XMLName.Local == "Error" {
			err = &Error{Status: http.StatusInternalServerError, Code: word(x.Code)}
			if try < 5 && x.Code != "NoSuchUpload" {
				select {
				case <-time.After(time.Second << try):
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		return noUpload(err)
	}
}

func (b *Bucket) Abort(ctx context.Context, name, upload string) error {
	_, err := b.ask(ctx, request{method: "DELETE", key: name, query: url.Values{"uploadId": {upload}}}, nil)
	if err = noUpload(err); errors.Is(err, xfer.ErrNoUpload) {
		return nil
	}
	return err
}

// Uploads is xfer.Objects'. The prefix is the whole name: some stores (MinIO)
// list the uploads of no other.
func (b *Bucket) Uploads(ctx context.Context, name string) (ids []string, err error) {
	var x struct {
		Upload []struct{ Key, UploadId string } //nolint:revive // the XML's names
	}
	err = again(func() error {
		x.Upload = nil
		_, err := b.ask(ctx, request{method: "GET", query: url.Values{"uploads": {""}, "prefix": {name}, "encoding-type": {"url"}}}, &x)
		return err
	})
	for _, u := range x.Upload {
		if k, kerr := url.QueryUnescape(u.Key); kerr == nil && k == name || u.Key == name {
			ids = append(ids, u.UploadId)
		}
	}
	return ids, err
}

func (b *Bucket) Empty(ctx context.Context, name string) error { return b.Put(ctx, name, nil) }

// Put makes a small object.
func (b *Bucket) Put(ctx context.Context, name string, p []byte) error {
	_, err := b.ask(ctx, request{method: "PUT", key: name, body: bytes.NewReader(p), size: int64(len(p)), sum: sha256.Sum256(p)}, nil)
	return err
}

func (b *Bucket) Stat(ctx context.Context, name string) (int64, string, error) {
	res, err := b.do(ctx, request{method: "HEAD", key: name})
	if err != nil {
		return 0, "", missing(err)
	}
	defer res.Body.Close() //nolint:errcheck
	return res.ContentLength, res.Header.Get("Etag"), nil
}

// missing is err, fs.ErrNotExist when there is no such object; that there is
// no such bucket is another matter.
func missing(err error) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusNotFound && e.Code != "NoSuchBucket" {
		return fmt.Errorf("%w in the bucket", fs.ErrNotExist)
	}
	return err
}

// Delete deletes an object; one that is not there is no error.
func (b *Bucket) Delete(ctx context.Context, name string) error {
	_, err := b.ask(ctx, request{method: "DELETE", key: name}, nil)
	if err = missing(err); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Object is an entry of List.
type Object struct {
	Key  string
	Size int64
	ETag string // Stat's tag
}

// List calls f for each object whose name begins with prefix.
func (b *Bucket) List(ctx context.Context, prefix string, f func(Object) error) error {
	next := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "encoding-type": {"url"}}
		if next != "" {
			q.Set("continuation-token", next)
		}
		var x struct {
			Contents              []Object
			IsTruncated           bool
			NextContinuationToken string
		}
		if err := again(func() error {
			x.Contents = nil
			_, err := b.ask(ctx, request{method: "GET", query: q}, &x)
			return err
		}); err != nil {
			return err
		}
		for _, o := range x.Contents {
			k, err := url.QueryUnescape(o.Key)
			if err != nil {
				return err
			}
			if err := f(Object{k, o.Size, o.ETag}); err != nil {
				return err
			}
		}
		if next = x.NextContinuationToken; !x.IsTruncated || next == "" {
			return nil
		}
	}
}

// Test writes a small object into l, reads it back, lists it and deletes it,
// and begins an upload and gives it up: what an inbox does there. The error's advice is Location.Next's.
func (b *Bucket) Test(ctx context.Context) error {
	name, want := b.l.Key(".nfltr-test-"+strings.ToLower(rand.Text()[:12])), []byte("nfltr tests that it can use this bucket. This file may be deleted.\n")
	if err := b.Put(ctx, name, want); err != nil {
		return err
	}
	err := func() error {
		size, tag, err := b.Stat(ctx, name)
		if err != nil {
			return err
		}
		got := make([]byte, len(want))
		r := b.Reader(ctx, name, tag, size)
		defer r.Close() //nolint:errcheck
		if _, err := r.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if !bytes.Equal(got, want) {
			return errors.New("the store gave back other bytes than were written")
		}
		listed := false
		if err := b.List(ctx, name, func(o Object) error { listed = listed || o.Key == name; return nil }); err != nil {
			return err
		}
		if !listed {
			return errors.New("the store does not list what was written")
		}
		// An upload begun and given up: a key that cannot give one up would
		// leave its parts there, unseen and paid for.
		id, err := b.Begin(ctx, name)
		if err != nil {
			return err
		}
		err = b.Abort(ctx, name, id)
		if _, lerr := b.Uploads(ctx, name); err == nil {
			err = lerr
		}
		return err
	}()
	if derr := b.Delete(context.WithoutCancel(ctx), name); err == nil {
		err = derr
	}
	return err
}

// alone is how many bytes a Reader asks for at once when it goes on outside the
// window: one that goes away leaves no more than this on its way.
const alone = 16 << 20

// Reader reads an object by ranges, only while its tag is tag. Its ctx ends it.
// It reads in the window that the object's readers share, or else alone.
type Reader struct {
	b   *Bucket
	ctx context.Context
	o   object

	mu   sync.Mutex
	w    *window
	body io.ReadCloser // alone: the bytes from at to end
	at   int64
	end  int64
}

// ErrOther: the object is not the one that was stored: overwritten or deleted.
var ErrOther = errors.New("the file in the bucket is not the one that was received: it was replaced or deleted there")

func (b *Bucket) Reader(ctx context.Context, name, tag string, size int64) *Reader {
	return &Reader{b: b, ctx: ctx, o: object{b.l, name, tag, size}}
}

// Read is Reader as xfer's port has it.
func (b *Bucket) Read(ctx context.Context, name, tag string, size int64) xfer.FileReader {
	return b.Reader(ctx, name, tag, size)
}

func (r *Reader) ReadAt(p []byte, off int64) (n int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.w == nil {
		r.w = r.b.share(r.o)
	}
	fails := 0
	for n < len(p) {
		at := off + int64(n)
		if at >= r.o.size {
			return n, io.EOF
		}
		if r.body == nil || r.at != at || r.at == r.end {
			r.close()
			m, ok, err := r.w.read(r.ctx, p[n:], at)
			n += m
			if ok && err != nil {
				return n, err
			}
			if ok {
				r.at = at + int64(m)
				continue
			}
			if err := r.open(at); err != nil {
				return n, err
			}
		}
		m, err := io.ReadFull(r.body, p[n:min(int64(len(p)), int64(n)+r.end-r.at)])
		n += m
		r.at += int64(m)
		if m > 0 {
			fails = 0
		}
		if err != nil { // cut: the rest is asked for again
			r.close()
			if r.ctx.Err() != nil {
				return n, r.ctx.Err()
			}
			if fails++; fails == 5 {
				return n, err
			}
		}
	}
	return n, nil
}

func (r *Reader) open(at int64) error {
	size := int64(piece)
	if at == r.at && at > 0 { // it goes on
		size = alone
	}
	end := min(at+size, r.o.size)
	body, err := r.b.span(r.ctx, r.o, at, end)
	if err != nil {
		return err
	}
	r.body, r.at, r.end = body, at, end
	return nil
}

// span asks for the bytes of o from at to end.
func (b *Bucket) span(ctx context.Context, o object, at, end int64) (io.ReadCloser, error) {
	res, err := b.do(ctx, request{method: "GET", key: o.name, header: map[string]string{
		"Range": fmt.Sprintf("bytes=%d-%d", at, end-1), "If-Match": o.tag}})
	if err != nil {
		if e, ok := errors.AsType[*Error](err); ok && (e.Status == http.StatusPreconditionFailed || e.Status == http.StatusRequestedRangeNotSatisfiable) || errors.Is(missing(err), fs.ErrNotExist) {
			return nil, ErrOther
		}
		return nil, err
	}
	if res.StatusCode != http.StatusPartialContent && (at != 0 || end != o.size) {
		_ = res.Body.Close()
		return nil, errors.New("the store does not give a part of a file")
	}
	return res.Body, nil
}

func (r *Reader) close() {
	if r.body != nil {
		_ = r.body.Close()
		r.body = nil
	}
}

// Close ends the reads.
func (r *Reader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.close()
	if r.w != nil {
		r.w.leave()
		r.w = nil
	}
	return nil
}

var _ xfer.FileReader = (*Reader)(nil)
