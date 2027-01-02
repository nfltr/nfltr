// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Error is a request that the store refused. It holds nothing that the store
// said but its error code: a message may repeat the key's name.
type Error struct {
	Status int
	Code   string // letters and digits alone; "": it said none
	Region string // the bucket's, when the store said it
}

func (e *Error) Error() string {
	return fmt.Sprintf("the store answered %d %s", e.Status, or(e.Code, http.StatusText(e.Status)))
}

// full: there is no room until the owner makes some.
func (e *Error) full() bool {
	return e.Code == "QuotaExceeded" || e.Code == "XMinioStorageFull" || e.Status == http.StatusInsufficientStorage
}

// passes reports whether the same request may succeed a moment later.
func passes(err error) bool {
	if e, ok := errors.AsType[*Error](err); ok {
		if e.full() { // whoever sends would wait for minutes, to hear the same
			return false
		}
		return e.Status >= 500 && e.Status != http.StatusNotImplemented || e.Status == http.StatusTooManyRequests ||
			e.Status == http.StatusRequestTimeout || e.Code == "RequestTimeout" || e.Code == "SlowDown" ||
			e.Code == "OperationAborted" // a conditional or concurrent write under way
	}
	if errors.Is(err, ErrNoKeys) || errors.As(err, new(*tls.CertificateVerificationError)) || plainHTTP(err) {
		return false
	}
	return true // it was cut, or did not get there
}

// plainHTTP: the store speaks HTTP and was asked for HTTPS.
func plainHTTP(err error) bool {
	return strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

// Next says what went wrong with l's bucket and what its owner does about it,
// in a sentence. It names no key.
func (l Location) Next(err error) string {
	host := "Amazon S3"
	if l.Endpoint != "" {
		host = l.Endpoint
	}
	if e, ok := errors.AsType[*Error](err); ok {
		switch {
		case e.Code == "NoSuchBucket" || e.Status == http.StatusNotFound:
			return fmt.Sprintf("%s has no bucket %q: create it there, or correct the name after --store", host, l.Bucket)
		case e.Code == "InvalidAccessKeyId" || e.Code == "InvalidToken" || e.Code == "ExpiredToken":
			return fmt.Sprintf("%s does not know the key, or it has ended: make a new one there and put it into ~/.aws/credentials (or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)", host)
		case e.Code == "SignatureDoesNotMatch":
			return "the secret key is not the one of this access key: copy both again into ~/.aws/credentials (or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)"
		case e.Code == "RequestTimeTooSkewed":
			return "this machine's clock is wrong, so the store refuses its requests: set the time (timedatectl set-ntp true)"
		case e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized:
			return fmt.Sprintf("the key may not use the bucket %q as an inbox does: allow it to read, write, delete and list objects there (s3:GetObject, s3:PutObject, s3:DeleteObject, s3:AbortMultipartUpload, s3:ListBucket, s3:ListBucketMultipartUploads)", l.Bucket)
		case e.Status == http.StatusMovedPermanently || e.Status == http.StatusTemporaryRedirect || e.Code == "AuthorizationHeaderMalformed":
			return fmt.Sprintf("the bucket %q is in another region or at another address: set AWS_REGION to its region, or --endpoint to its address", l.Bucket)
		case e.full():
			return fmt.Sprintf("the store has no room left for the bucket %q: delete files there, or raise its limit", l.Bucket)
		case passes(err):
			return fmt.Sprintf("%s is busy or has a fault (%s): try again in some minutes", host, e.Error())
		}
		return fmt.Sprintf("%s refused the request (%s): check the bucket's settings there", host, e.Error())
	}
	switch {
	case errors.Is(err, ErrNoKeys):
		more := ""
		if t := err.Error(); t != ErrNoKeys.Error() {
			more = " (" + strings.TrimPrefix(t, ErrNoKeys.Error()+": ") + ")"
		}
		return "there are no keys for the bucket" + more + ": put them into ~/.aws/credentials (run: aws configure, or write the file), or into AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
	case plainHTTP(err):
		return fmt.Sprintf("%s speaks plain HTTP: write --endpoint http://... for a store in your own network", host)
	case errors.As(err, new(*tls.CertificateVerificationError)):
		return fmt.Sprintf("the certificate of %s is not valid for it: correct the address after --endpoint, or make the certificate's authority known to this machine", host)
	case errors.As(err, new(*net.DNSError)):
		return fmt.Sprintf("the address of %s is not known: correct --endpoint, or check this machine's network", host)
	case errors.Is(err, errStuck) || errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("%s does not answer: check --endpoint and this machine's network, then try again", host)
	case errors.As(err, new(*net.OpError)) || errors.As(err, new(*url.Error)):
		return fmt.Sprintf("%s cannot be reached: check --endpoint, that the store runs, and this machine's network", host)
	}
	return fmt.Sprintf("%s: %v", host, err)
}
