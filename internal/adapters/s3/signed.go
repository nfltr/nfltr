// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SignedLife is how long a signed URL is good, the most that its signature
// allows.
const SignedLife = 7 * 24 * time.Hour

// CopyMax is the largest object that Copy takes: the store's limit for one
// request.
const CopyMax = 5 << 30

var (
	// ErrKeysEnd: a URL signed with these keys ends when they do.
	ErrKeysEnd = errors.New("the bucket's keys are temporary (a role's, or with a session token), and a link signed with them would end when they do, at a time that is not known here")
	// ErrNoName: the store would give the file as it likes.
	ErrNoName = errors.New("the store does not give a signed link the file's name")
	// ErrSignedRefused: the store refused a signed URL.
	ErrSignedRefused = errors.New("the store refuses the link")
)

// unsigned is what a signature in the query says of the body: there is none.
const unsigned = "UNSIGNED-PAYLOAD"

// Sign is a URL that gives whoever has it one object, name, while it has this
// tag, for SignedLife, as a download called file; and when it ends. It was
// tried once, as anybody would use it.
func (b *Bucket) Sign(ctx context.Context, name, tag, file string) (string, time.Time, error) {
	have := ""
	// A list, so that the store says which region the bucket is in: it has no
	// words for a HEAD.
	if err := b.List(ctx, name, func(o Object) error {
		if o.Key == name {
			have = o.ETag
		}
		return nil
	}); err != nil {
		return "", time.Time{}, err
	}
	switch have {
	case "":
		return "", time.Time{}, fmt.Errorf("%w in the bucket", fs.ErrNotExist)
	case tag:
	default:
		return "", time.Time{}, ErrOther
	}
	k, region, err := b.with(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if k.CanExpire || k.SessionToken != "" {
		return "", time.Time{}, ErrKeysEnd
	}
	at := b.url(request{key: name, query: url.Values{
		"response-content-disposition": {disposition(file)},
		"response-content-type":        {"application/octet-stream"},
	}}, region)
	signed, ends, err := b.sign(ctx, at, k, region, SignedLife)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, ends, b.Try(ctx, signed, tag, file)
}

// sign signs a GET of the URL at.
func (b *Bucket) sign(ctx context.Context, at string, k keys, region string, life time.Duration) (string, time.Time, error) {
	more := "?"
	if strings.Contains(at, "?") {
		more = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at+more+"X-Amz-Expires="+strconv.FormatInt(int64(life/time.Second), 10), nil)
	if err != nil {
		return "", time.Time{}, err
	}
	now := b.now().UTC().Truncate(time.Second)
	signed, _, err := b.signer.PresignHTTP(ctx, k.Credentials, req, unsigned, "s3", region, now)
	return signed, now.Add(life), err
}

// Try fetches the first byte of a signed URL as anybody would: nil, it gives
// the object with this tag under the name file; ErrSignedRefused, the store
// refuses it, for good. No error holds the URL.
func (b *Bucket) Try(ctx context.Context, signed, tag, file string) error {
	return again(func() error {
		ctx, cancel := context.WithTimeoutCause(ctx, b.quiet, errStuck)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, signed, nil)
		if err != nil {
			return errors.New("the link is no address")
		}
		req.Header.Set("Range", "bytes=0-0")
		res, err := b.client.Do(req)
		if err != nil {
			if errors.Is(context.Cause(ctx), errStuck) {
				return errStuck
			}
			if u, ok := errors.AsType[*url.Error](err); ok {
				err = u.Err // u says the URL, a secret
			}
			return err
		}
		defer res.Body.Close()                                             //nolint:errcheck
		empty := res.StatusCode == http.StatusRequestedRangeNotSatisfiable // a file with no first byte
		switch {
		case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound:
			return ErrSignedRefused
		case res.StatusCode/100 != 2 && !empty:
			e := &Error{Status: res.StatusCode}
			p, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
			e.read(p)
			if e.Code == "ExpiredToken" { // Google's 400 for a URL that is over
				return ErrSignedRefused
			}
			return e
		case empty:
			return nil
		case res.Header.Get("Etag") != tag:
			return ErrOther
		case res.Header.Get("Content-Disposition") != disposition(file):
			return ErrNoName
		}
		return nil
	})
}

// disposition is the header that saves a download under the name file and
// never shows it (RFC 6266): in ASCII for old programs, and whole.
func disposition(file string) string {
	plain := strings.Map(func(r rune) rune {
		switch {
		case r < ' ' || r > '~' || strings.ContainsRune(`"\%/`, r):
			return '_'
		}
		return r
	}, file)
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, plain, strings.ReplaceAll(escape(file), "/", "%2F"))
}

// Copy copies the object from, while its tag is tag, to the name to, inside
// the store. Google Cloud Storage takes no condition with the tag of a file that
// was stored in parts, right or wrong: there the tag is compared here, before
// and after, and a copy of something else is deleted.
func (b *Bucket) Copy(ctx context.Context, from, tag, to string) error {
	err := b.copy(ctx, from, tag, to)
	if e, ok := errors.AsType[*Error](err); !ok || e.Status != http.StatusBadRequest || e.Code != "InvalidArgument" {
		return err
	}
	if _, now, err := b.Stat(ctx, from); err != nil {
		return err
	} else if now != tag {
		return ErrOther
	}
	if err := b.copy(ctx, from, "", to); err != nil {
		return err
	}
	_, now, err := b.Stat(ctx, from)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err // not known: whoever asks again copies again
	}
	if now != tag {
		return errors.Join(ErrOther, b.Delete(ctx, to))
	}
	return nil
}

// copy is one request for it; tag "": whatever is there.
func (b *Bucket) copy(ctx context.Context, from, tag, to string) error {
	h := map[string]string{"X-Amz-Copy-Source": escape("/" + b.l.Bucket + "/" + from)}
	if tag != "" {
		h["X-Amz-Copy-Source-If-Match"] = tag
	}
	var x struct {
		XMLName xml.Name
		Code    string
	}
	_, err := b.ask(ctx, request{method: "PUT", key: to, header: h}, &x)
	if err == nil && x.XMLName.Local == "Error" { // S3 can fail in an answer of 200
		err = &Error{Status: http.StatusInternalServerError, Code: word(x.Code)}
	}
	if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusPreconditionFailed {
		return ErrOther
	}
	return missing(err)
}

// carrierNet is RFC 6598's, which NAT boxes and private networks use.
var carrierNet = netip.MustParsePrefix("100.64.0.0/10")

// Near is whether only machines in l's own network reach its store, as far as
// its address says.
func (l Location) Near(ctx context.Context) bool {
	u, err := url.Parse(l.Endpoint)
	if l.Endpoint == "" || err != nil {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	near := func(ip netip.Addr) bool {
		ip = ip.Unmap()
		return !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNet.Contains(ip)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return near(ip)
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, end := range []string{".local", ".lan", ".internal", ".home.arpa", ".localhost"} {
		if strings.HasSuffix(host, end) {
			return true
		}
	}
	ctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return false // the store itself will tell
	}
	for _, ip := range ips {
		if near(ip) {
			return true
		}
	}
	return false
}
