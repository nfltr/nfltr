// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package s3 keeps files in object storage through the S3 interface (Amazon
// S3, Cloudflare R2, Hetzner, MinIO, ...): xfer.Objects, reads by range, and
// the few requests an inbox needs besides.
//
// It is a small client of its own over net/http with the AWS SDK's request
// signer and its providers for instance and container roles: the whole SDK
// adds 7 MiB to the binary, minio-go 1.4 MiB and 2 ms to every start of nfltr,
// this 0.6 MiB.
package s3

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

// Location is where in object storage files are kept.
type Location struct {
	Bucket string
	Prefix string // "" or names joined by "/", no "/" at an end
	// Endpoint is the store's base URL; "": Amazon's.
	Endpoint string
}

// Is reports whether s names a place in object storage.
func Is(s string) bool { return strings.HasPrefix(s, "s3://") }

// bucketName is whether s can be a bucket's name.
func bucketName(s string) bool {
	return len(s) >= 3 && len(s) <= 63 && !strings.Contains(s, "..") && strings.Trim(s, ".-") == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' })
}

// New is the location of "s3://BUCKET/PREFIX" at endpoint.
func New(store, endpoint string) (Location, error) {
	rest, ok := strings.CutPrefix(store, "s3://")
	if !ok {
		return Location{}, fmt.Errorf("%q is no bucket: write s3://BUCKET/PREFIX", store)
	}
	var l Location
	l.Bucket, l.Prefix, _ = strings.Cut(rest, "/")
	l.Prefix = strings.TrimSuffix(l.Prefix, "/")
	if !bucketName(l.Bucket) {
		return Location{}, fmt.Errorf("%q is no bucket's name (3 to 63 small letters, digits, - and .): write s3://BUCKET/PREFIX", l.Bucket)
	}
	if l.Prefix != "" && (path.Clean("/"+l.Prefix) != "/"+l.Prefix || !utf8.ValidString(l.Prefix) || len(l.Prefix) > 400 ||
		strings.ContainsFunc(l.Prefix, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' || r == '?' || r == '#' })) {
		return Location{}, fmt.Errorf("%q cannot be the start of the files' names: use letters, digits, - and /", l.Prefix)
	}
	if endpoint == "" {
		return l, nil
	}
	u, err := url.Parse(endpoint)
	switch {
	case err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http":
		return Location{}, errors.New("--endpoint wants the store's address, as https://s3.example.com")
	case u.User != nil:
		return Location{}, errors.New("--endpoint takes no key: the keys go into the environment or ~/.aws/credentials")
	case strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "":
		return Location{}, errors.New("--endpoint wants the address alone, as https://s3.example.com: the bucket goes into --store s3://BUCKET/PREFIX")
	}
	l.Endpoint = u.Scheme + "://" + u.Host
	return l, nil
}

// Parse is the location that String wrote.
func Parse(s string) (Location, error) {
	store, query, _ := strings.Cut(s, "?")
	q, err := url.ParseQuery(query)
	if err != nil {
		return Location{}, fmt.Errorf("%q: %w", store, err)
	}
	return New(store, q.Get("endpoint"))
}

// String is l in one string, for a setting.
func (l Location) String() string {
	if l.Endpoint == "" {
		return l.Shown()
	}
	return l.Shown() + "?" + url.Values{"endpoint": {l.Endpoint}}.Encode()
}

// Shown is l for people.
func (l Location) Shown() string {
	if l.Prefix == "" {
		return "s3://" + l.Bucket
	}
	return "s3://" + l.Bucket + "/" + l.Prefix
}

// In is the location of the folder name in l.
func (l Location) In(name string) Location {
	l.Prefix = l.Key(name)
	return l
}

// Key is the object name in l.
func (l Location) Key(name string) string {
	if l.Prefix == "" {
		return name
	}
	return l.Prefix + "/" + name
}

// Plain reports whether what goes to l and the keys' signatures travel
// unencrypted.
func (l Location) Plain() bool { return strings.HasPrefix(l.Endpoint, "http://") }
