// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// An IdP elsewhere names no key set on this machine, https or not (nfltr
// org sso pin, whose rule may be one a relay named); one on another public
// host is its own business (accounts.google.com keeps its keys so).
func TestAnIdPNamesNoKeySetOnThisMachine(t *testing.T) {
	t.Parallel()
	var asked atomic.Int32
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "no", http.StatusNotFound)
	}))
	defer inner.Close()
	_, err := idpKeys(inner.Client(), "https://idp.example", inner.URL+"/keys")
	if err == nil || !strings.Contains(err.Error(), "names a key set on this machine") || asked.Load() != 0 {
		t.Fatalf("err %v after %d requests to this machine, want it refused with none", err, asked.Load())
	}
}
