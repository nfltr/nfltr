// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"net/http"
	"net/url"
	"testing"
)

// Amazon's buckets are in the host's name, unless a dot in it would break the
// certificate; another store's are in the path. A name keeps every byte.
func TestAddress(t *testing.T) {
	t.Parallel()
	q := request{key: "in box/a+b?.txt", query: url.Values{"prefix": {"x y"}}}
	for _, c := range []struct {
		l            Location
		region, want string
	}{
		{Location{Bucket: "files"}, "eu-west-1", "https://files.s3.eu-west-1.amazonaws.com/in%20box/a%2Bb%3F.txt?prefix=x%20y"},
		{Location{Bucket: "my.files"}, "us-east-1", "https://s3.us-east-1.amazonaws.com/my.files/in%20box/a%2Bb%3F.txt?prefix=x%20y"},
		{Location{Bucket: "files"}, "cn-north-1", "https://files.s3.cn-north-1.amazonaws.com.cn/in%20box/a%2Bb%3F.txt?prefix=x%20y"},
		{Location{Bucket: "files", Endpoint: "http://127.0.0.1:9000"}, "x", "http://127.0.0.1:9000/files/in%20box/a%2Bb%3F.txt?prefix=x%20y"},
	} {
		at := Open(c.l).url(q, c.region)
		req, err := http.NewRequest("GET", at, nil)
		if at != c.want || err != nil || req.URL.String() != at {
			t.Errorf("%+v in %s: %s, %v; want %s", c.l, c.region, at, err, c.want)
		}
	}
}
