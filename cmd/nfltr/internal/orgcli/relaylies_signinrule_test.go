// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The relay names the IdP of the default sign-in rule (GET
// /.well-known/nfltr-sign-in), and the root's machine fetches that IdP's
// discovery and key set at nfltr login with nobody asked. What it fetches
// stays at the IdP the relay named: a discovery whose jwks_uri is a URL on
// this machine's loopback (http, another origin, a path and query of the
// relay's choosing) must be refused, not fetched.
func TestRelayCannotAimTheSignInRulesKeyFetchAtLoopback(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var got []string
	// A service on the root machine's loopback the relay cannot reach.
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, fmt.Sprintf("%s %s on %s", r.Method, r.URL.RequestURI(), r.Host))
		mu.Unlock()
		http.Error(w, "done", http.StatusOK)
	}))
	defer inner.Close()
	// The IdP the relay names (the relay's own): its discovery names the
	// loopback service as its key set.
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, issuer, inner.URL+"/admin/factory-reset?confirm=yes")
	}))
	defer idp.Close()
	_, port, err := net.SplitHostPort(idp.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	issuer = "http://localhost:" + port // the IdP by name, the inner service by address

	_, err = pinnedRule(signInAdvert{Issuer: issuer, ClientID: "nfltr"})
	mu.Lock()
	defer mu.Unlock()
	if len(got) > 0 {
		t.Fatalf("the relay named IdP %s, whose discovery named jwks_uri on another origin, and the root's machine fetched it: %s (pinnedRule's error: %v); want the key set refused unless it is on the issuer's origin",
			issuer, strings.Join(got, "; "), err)
	}
	if err == nil {
		t.Fatal("pinnedRule made a rule from a key set on another origin")
	}
}
