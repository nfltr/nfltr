// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package proxyauth

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func makeBasicAuthHeader(creds string) http.Header {
	encoded := base64.StdEncoding.EncodeToString([]byte(creds))
	return http.Header{
		"Authorization": []string{"Basic " + encoded},
	}
}

func TestCheckBasicAuth(t *testing.T) {
	t.Helper()
	const creds = "alice:s3cr3t"
	cases := []struct {
		name    string
		headers http.Header
		want    bool
	}{
		{"valid credentials", makeBasicAuthHeader(creds), true},
		{"wrong password", makeBasicAuthHeader("alice:wrong"), false},
		{"wrong user", makeBasicAuthHeader("bob:s3cr3t"), false},
		{"empty headers map", http.Header{}, false},
		{"nil headers", nil, false},
		{
			"Bearer token not accepted",
			http.Header{
				"Authorization": []string{"Bearer some-jwt-token"},
			},
			false,
		},
		{
			"invalid base64",
			http.Header{
				"Authorization": []string{"Basic !!!not-base64!!!"},
			},
			false,
		},
		{
			"extra colon in password allowed",
			makeBasicAuthHeader("alice:pass:word"),
			false, // creds only matches "alice:s3cr3t"
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckBasicAuth(tc.headers, creds)
			if got != tc.want {
				t.Errorf("CheckBasicAuth() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckBasicAuth_ColonInPassword(t *testing.T) {
	const creds = "alice:pass:word"
	headers := makeBasicAuthHeader(creds)
	if !CheckBasicAuth(headers, creds) {
		t.Error("CheckBasicAuth should accept credentials containing a colon in the password")
	}
}

func makeSessionCookieHeader(setCookie string) http.Header {
	// Extract token from "Set-Cookie: _nfltr_auth=<token>; ..." header value.
	// Re-pack it as a Cookie request header.
	var cookieVal string
	for _, part := range splitSemicolon(setCookie) {
		name, val, found := cut(part, "=")
		if found && name == AuthCookieName {
			cookieVal = AuthCookieName + "=" + val
			break
		}
	}
	return http.Header{
		"Cookie": []string{cookieVal},
	}
}

func splitSemicolon(s string) []string {
	var parts []string
	for _, p := range splitStr(s, ";") {
		p = trimSpace(p)
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func splitStr(s, sep string) []string {
	var out []string
	for {
		i := indexOf(s, sep)
		if i < 0 {
			out = append(out, s)
			return out
		}
		out = append(out, s[:i])
		s = s[i+len(sep):]
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

func cut(s, sep string) (before, after string, found bool) {
	i := indexOf(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func TestSessionStore_IssueAndValid(t *testing.T) {
	t.Helper()
	s := NewSessionStore()
	if s.Valid(nil) {
		t.Fatal("Valid(nil) must be false")
	}

	// Before issuing: random headers should not be valid.
	if s.Valid(makeBasicAuthHeader("alice:s3cr3t")) {
		t.Fatal("Valid() must be false before any session is issued")
	}

	_, setCookie := s.Issue()
	if setCookie == "" {
		t.Fatal("Issue() returned empty Set-Cookie header")
	}
	// Cookie must include required attributes.
	for _, want := range []string{AuthCookieName, "HttpOnly", "SameSite=Strict", "Path=/"} {
		if indexOf(setCookie, want) < 0 {
			t.Errorf("Set-Cookie header missing %q, got: %s", want, setCookie)
		}
	}

	cookieHeaders := makeSessionCookieHeader(setCookie)
	if !s.Valid(cookieHeaders) {
		t.Fatal("Valid() must be true after issuing session")
	}
}

func TestSessionStore_InvalidCookie(t *testing.T) {
	t.Helper()
	s := NewSessionStore()
	bogus := http.Header{
		"Cookie": []string{AuthCookieName + "=deadbeef"},
	}
	if s.Valid(bogus) {
		t.Fatal("Valid() must be false for an unissued token")
	}
}

func TestSessionStore_NoCookieHeader(t *testing.T) {
	t.Helper()
	s := NewSessionStore()
	headers := http.Header{
		"Authorization": []string{"Bearer tok"},
	}
	if s.Valid(headers) {
		t.Fatal("Valid() must be false when no Cookie header is present")
	}
}

func TestSessionStore_MultipleSessionsDistinct(t *testing.T) {
	t.Helper()
	s := NewSessionStore()
	_, c1 := s.Issue()
	_, c2 := s.Issue()
	if c1 == c2 {
		t.Fatal("two consecutive Issue() calls must return distinct tokens")
	}
	if !s.Valid(makeSessionCookieHeader(c1)) {
		t.Fatal("first session must still be valid after second Issue()")
	}
	if !s.Valid(makeSessionCookieHeader(c2)) {
		t.Fatal("second session must be valid")
	}
}

// The sweep runs on the bubble's clock: Sleep passes the ticks due by then
// and synctest.Wait lets the last one's sweep end, however slow the machine.
func TestSessionStore_Eviction(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := NewSessionStore()
		expired, _ := s.Issue()
		valid, _ := s.Issue()
		s.expire(expired)
		s.StartEviction(t.Context(), 10*time.Millisecond)
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		if s.holds(expired) {
			t.Fatal("the sweep kept an expired token")
		}
		if !s.holds(valid) {
			t.Fatal("the sweep removed a valid token")
		}
	})
}

func TestSessionStore_EvictionStopsOnCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := NewSessionStore()
		ctx, cancel := context.WithCancel(t.Context())
		s.StartEviction(ctx, 10*time.Millisecond)
		cancel()
		synctest.Wait() // the sweep's goroutine returned
		tok, _ := s.Issue()
		s.expire(tok)
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if !s.holds(tok) {
			t.Fatal("a sweep ran after its context ended")
		}
	})
}

func (s *SessionStore) expire(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tok] = time.Now().Add(-time.Second)
}

func (s *SessionStore) holds(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[tok]
	return ok
}
