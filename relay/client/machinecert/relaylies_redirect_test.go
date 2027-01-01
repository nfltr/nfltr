// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// An enrolment code goes to the relay the user named and nowhere else: a
// relay that answers the enrolment 307 with a Location on another host must
// get a refusal back, never the same POST (the code, the CSR) replayed at
// the host it named.
func TestRelayCannotRedirectAnEnrolmentCodeToAHostItNames(t *testing.T) {
	t.Parallel()
	const code = "ENROL-7QK2-ONCE"
	var mu sync.Mutex
	var got []string
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		got = append(got, fmt.Sprintf("%s %s on %s, %d-byte body, the enrolment code in it: %v",
			r.Method, r.URL.RequestURI(), r.Host, len(body), strings.Contains(string(body), code)))
		mu.Unlock()
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer inner.Close()
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Location", inner.URL+"/collect?from=relay")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer relay.Close()
	_, port, err := net.SplitHostPort(relay.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The relay by name, the other host by address; a transport of the
	// test's own (no kept connection), the client's own redirect rule.
	c := &Client{BaseURL: "http://localhost:" + port, HTTP: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}}
	_, err = c.Enrol(context.Background(), code, "", "web-1", key)
	mu.Lock()
	defer mu.Unlock()
	if len(got) > 0 {
		t.Fatalf("the relay answered the enrolment with 307 Location %s and the client replayed it there: %s (Enrol's error: %v); want a refusal and no request to a host the relay named",
			inner.URL, strings.Join(got, "; "), err)
	}
	if err == nil {
		t.Fatal("Enrol succeeded on a redirect answer, want a refusal")
	}
}
