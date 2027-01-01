// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// At sets the clock that b's signed URLs are made by.
func (b *Bucket) At(now func() time.Time) *Bucket { b.now = now; return b }

// SignWith signs a GET of at with these keys, for a published example.
func (b *Bucket) SignWith(ctx context.Context, at, id, secret, region string, life time.Duration) (string, time.Time, error) {
	return b.sign(ctx, at, keys{Credentials: aws.Credentials{AccessKeyID: id, SecretAccessKey: secret}}, region, life)
}

// Disposition is the header of a download called file.
var Disposition = disposition

// Through is b with its requests made by rt.
func (b *Bucket) Through(rt http.RoundTripper) { b.client.Transport = rt }

// Pieces is how many buffers readers hold.
func Pieces() int { return len(pieces) }
