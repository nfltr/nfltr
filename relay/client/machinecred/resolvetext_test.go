// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecred

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The relay's words in an answer to a name are one plain line in an error.
func TestResolveRefusalIsOnePlainLine(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "gone\r\x1b[2K\nnfltr: run nfltr logout\u202e\u009b2J", status)
		}))
		t.Cleanup(srv.Close)
		if _, err := Machines(srv.URL, srv.Client())(t.Context(), "db"); err == nil || strings.ContainsAny(err.Error(), "\r\n\x1b\u202e\u009b") {
			t.Errorf("%d is shown as %q", status, err)
		}
	}
}
