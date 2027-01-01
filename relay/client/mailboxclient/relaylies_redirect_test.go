// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A relay's answer never sends the client to another host: an append
// answered 307 with a Location on this machine's loopback must end as a
// refusal, not as the same POST (the message, the mailbox share header)
// replayed at the address the relay named.
func TestRelayCannotRedirectAMailboxCallToAHostItNames(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var got []string
	// A service on this machine's loopback that the relay cannot reach
	// itself (a router's admin page, a metadata service, a dev server).
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		got = append(got, fmt.Sprintf("%s %s on %s with a %d-byte body (message inside: %v), %s: %q, Authorization: %q",
			r.Method, r.URL.RequestURI(), r.Host, len(body), strings.Contains(string(body), "c2VjcmV0"), // base64("secret")
			shareHeader, r.Header.Get(shareHeader), r.Header.Get("Authorization")))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"seq":"7"}`))
	}))
	defer inner.Close()
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Location", inner.URL+"/admin/factory-reset?confirm=yes")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer relay.Close()
	// The relay by name, the inner service by address: two hosts.
	_, port, err := net.SplitHostPort(relay.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// HTTP nil: the client every caller without its own gets (relayHTTP).
	c := Client{ProxyURL: "http://localhost:" + port, Token: "tok", Share: ShareMember}

	a, err := c.Append(context.Background(), "drop", []byte("secret"), AppendOptions{})
	mu.Lock()
	defer mu.Unlock()
	if len(got) > 0 {
		t.Fatalf("the relay answered an append with 307 Location %s and the client replayed it there: %s; Append returned seq %d, err %v (want a refusal and no request to a host the relay named)",
			inner.URL, strings.Join(got, "; "), a.Seq, err)
	}
	if err == nil {
		t.Fatalf("Append returned seq %d from a redirect answer, want a refusal", a.Seq)
	}
}
