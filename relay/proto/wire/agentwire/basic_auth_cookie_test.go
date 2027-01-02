// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentwire

import (
	"net/http"
	"slices"
	"testing"
)

// TestDropBasicAuthCookie: that one cookie goes, wherever it stands and
// however often; the service's own keep their bytes.
func TestDropBasicAuthCookie(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"_nfltr_auth=t"}, nil},
		{[]string{"_nfltr_auth=t; a=1"}, []string{"a=1"}},
		{[]string{"a=1; _nfltr_auth=t; b=\"x y\",z"}, []string{"a=1; b=\"x y\",z"}},
		{[]string{"a=1;_nfltr_auth=t", "_nfltr_auth=u", "c=3"}, []string{"a=1", "c=3"}},
		{[]string{"a=_nfltr_auth=t;  x_nfltr_auth=1;"}, []string{"a=_nfltr_auth=t;  x_nfltr_auth=1;"}},
	} {
		h := http.Header{}
		if c.in != nil {
			h["Cookie"] = slices.Clone(c.in)
		}
		if DropBasicAuthCookie(h); !slices.Equal(h["Cookie"], c.want) {
			t.Errorf("%q became %q, want %q", c.in, h["Cookie"], c.want)
		}
	}
}
