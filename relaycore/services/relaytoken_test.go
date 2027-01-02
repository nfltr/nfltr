// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package services

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// roundTrip hands the signed request to a service's handler as its server
// would (after change, when set, has altered it on the way).
type roundTrip struct {
	h      http.Handler
	change func(*http.Request)
}

func (rt roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	var body io.Reader = http.NoBody
	if r.Body != nil {
		body = r.Body
	}
	in := httptest.NewRequest(r.Method, r.URL.RequestURI(), body)
	in.ContentLength = r.ContentLength
	in.Header = r.Header.Clone()
	if rt.change != nil {
		rt.change(in)
	}
	w := httptest.NewRecorder()
	rt.h.ServeHTTP(w, in)
	return w.Result(), nil
}

func relayKey(t *testing.T) (ed25519.PublicKey, func() ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, func() ed25519.PrivateKey { return priv }
}

// TestRelayOnly: a service's handler runs only for the request the relay
// signed: its service, method, target, X- headers and body; every other
// request is answered 403 before the handler, whatever headers it carries.
func TestRelayOnly(t *testing.T) {
	t.Parallel()
	pub, key := relayKey(t)
	_, otherKey := relayKey(t)
	var got string // what the handler saw
	h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "accounts", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Header.Get(CallerHeader) + " " + string(b) + " " + r.Header.Get(RelayTokenHeader)
	}))
	for _, tc := range []struct {
		name    string
		service string
		key     func() ed25519.PrivateKey
		change  func(*http.Request)
		want    int
	}{
		{name: "the relay's own request", want: 200},
		{name: "no token", change: func(r *http.Request) { r.Header.Del(RelayTokenHeader) }, want: 403},
		{name: "a relay without a key", key: func() ed25519.PrivateKey { return nil }, want: 403},
		{name: "another key", key: otherKey, want: 403},
		{name: "a token for another service", service: "mailbox", want: 403},
		{name: "another method", change: func(r *http.Request) { r.Method = http.MethodPut }, want: 403},
		{name: "another path", change: func(r *http.Request) { r.URL.Path = "/internal/v1/owner-data" }, want: 403},
		{name: "another query", change: func(r *http.Request) { r.URL.RawQuery = "owner=bob" }, want: 403},
		{name: "another caller", change: func(r *http.Request) { r.Header.Set(CallerHeader, "bob@example.com") }, want: 403},
		{name: "a header added", change: func(r *http.Request) { r.Header.Set("X-Nfltr-Fleet-Machine", "m1") }, want: 403},
		{name: "a header removed", change: func(r *http.Request) { r.Header.Del(CallerHeader) }, want: 403},
		{name: "a second caller value", change: func(r *http.Request) { r.Header.Add(CallerHeader, "bob@example.com") }, want: 403},
		{name: "another body", change: func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{"b":2}`)) }, want: 403},
		{name: "two tokens", change: func(r *http.Request) { r.Header.Add(RelayTokenHeader, r.Header.Get(RelayTokenHeader)) }, want: 403},
		{name: "a changed signature", change: func(r *http.Request) {
			tok := r.Header.Get(RelayTokenHeader)
			i := strings.LastIndex(tok, ".") + 1
			r.Header.Set(RelayTokenHeader, tok[:i]+string(tok[i]^1)+tok[i+1:])
		}, want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got = "not called"
			service, k := "accounts", key
			if tc.service != "" {
				service = tc.service
			}
			if tc.key != nil {
				k = tc.key
			}
			c := &http.Client{Transport: SignRelayRequests(k, service, nil, roundTrip{h: h, change: tc.change})}
			req, _ := http.NewRequest(http.MethodPost, "http://accounts.service/internal/v1/facts?a=1", strings.NewReader(`{"a":1}`))
			req.Header.Set(CallerHeader, "alice@example.com")
			req.Header.Set(RelayTokenHeader, "a client's own") // never passed on
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.want)
			}
			if want := "alice@example.com {\"a\":1} "; tc.want == 200 && got != want {
				t.Fatalf("the handler saw %q, want %q (the caller, the whole body, no token)", got, want)
			}
			if tc.want == 403 {
				if got != "not called" {
					t.Fatalf("the handler ran for a refused request: %q", got)
				}
				if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), "NFLTR_RELAY_PIN") {
					t.Fatalf("the refusal %q does not name the fix", b)
				}
			}
		})
	}
}

// TestRelayTokenHeaderForms: the relay's headers are signed as the service
// reads them, so a name set in another case or a value with spaces around
// it is served, not refused.
func TestRelayTokenHeaderForms(t *testing.T) {
	t.Parallel()
	pub, key := relayKey(t)
	var got string
	h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "accounts", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Request-Id") }))
	c := &http.Client{Transport: SignRelayRequests(key, "accounts", nil, roundTrip{h: h, change: func(r *http.Request) {
		r.Header = http.Header{RelayTokenHeader: r.Header[RelayTokenHeader], "X-Request-Id": {"abc"}} // as a server parses "x-request-id:  abc "
	}})}
	req, _ := http.NewRequest(http.MethodGet, "http://accounts.service/", nil)
	req.Header["x-request-id"] = []string{" abc "}
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 200 || got != "abc" {
		t.Fatalf("status %v, %v, the handler saw %q; want 200 and abc", resp, err, got)
	}
}

// TestRelayTokenExpires: a token is good for RelayTokenLife, and for a
// service whose clock is at most that far behind the relay's.
func TestRelayTokenExpires(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		wait time.Duration // the service's clock, after the relay signed
		want int
	}{
		{"at once", 0, 200},
		{"at the end of its life", RelayTokenLife - time.Second, 200},
		{"past its life", RelayTokenLife + time.Second, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				pub, key := relayKey(t)
				h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "mailbox", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				c := &http.Client{Transport: SignRelayRequests(key, "mailbox", nil, roundTrip{h: h, change: func(*http.Request) { time.Sleep(tc.wait) }})}
				resp, err := c.Get("http://mailbox.service/internal/v1/usage/held")
				if err != nil || resp.StatusCode != tc.want {
					t.Fatalf("status %v, %v; want %d", resp, err, tc.want)
				}
			})
		})
	}
}

// TestRelayTokenBodies: a caller's body up to the route's bound is bound
// by its hash and reaches the handler whole; a larger one, or one of
// unknown length, is not sent. The relay's own body, in memory already, may
// be MaxSignedBody long. The service refuses a body it was sent without
// its hash.
func TestRelayTokenBodies(t *testing.T) {
	t.Parallel()
	pub, key := relayKey(t)
	var got int
	h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "mailbox", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = len(b)
	}))
	bodyOf := func(b []byte, length int64) func(*http.Request) {
		return func(r *http.Request) { r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), length }
	}
	changed := make([]byte, CallerBody)
	changed[len(changed)-1] = 1
	for _, tc := range []struct {
		name   string
		n      int
		own    bool // the relay's own request
		length int64
		change func(*http.Request)
		want   int
		err    error
	}{
		{name: "none", want: 200},
		{name: "at the bound", n: CallerBody, length: CallerBody, want: 200},
		{name: "at the bound, its last byte changed", n: CallerBody, length: CallerBody, change: bodyOf(changed, CallerBody), want: 403},
		{name: "over the bound", n: CallerBody + 1, length: CallerBody + 1, err: ErrBodyTooLarge},
		{name: "of unknown length", n: 3, length: -1, err: ErrBodyNoLength},
		{name: "of a length not said", n: 3, length: 0, err: ErrBodyNoLength},
		{name: "the relay's own, over a caller's bound", n: CallerBody + 1, own: true, want: 200},
		{name: "the relay's own, at the largest", n: MaxSignedBody, own: true, want: 200},
		{name: "the relay's own, over the largest", n: MaxSignedBody + 1, own: true, err: ErrBodyTooLarge},
		{name: "a body added to a request without one", change: bodyOf([]byte("abc"), 3), want: 403},
		{name: "a body made longer than any", n: 3, length: 3, change: bodyOf(make([]byte, MaxSignedBody+1), MaxSignedBody+1), want: 403},
		{name: "a body whose length was taken off", n: 3, length: 3, change: bodyOf(make([]byte, 3), -1), want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got = -1
			c := &http.Client{Transport: SignRelayRequests(key, "mailbox", nil, roundTrip{h: h, change: tc.change})}
			var body io.Reader
			if tc.n > 0 {
				body = bytes.NewReader(make([]byte, tc.n))
			}
			if !tc.own && body != nil {
				body = io.MultiReader(body) // as a caller's: read from its connection
			}
			req, _ := http.NewRequest(http.MethodPost, "http://mailbox.service/api/v1/mailboxes/m/messages", body)
			if !tc.own {
				req.ContentLength = tc.length
			}
			resp, err := c.Do(req)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || got != -1 {
					t.Fatalf("%v, the handler read %d; want %v and nothing sent", err, got, tc.err)
				}
				return
			}
			if err != nil || resp.StatusCode != tc.want {
				t.Fatalf("status %v, %v; want %d", resp, err, tc.want)
			}
			if tc.want == 200 && got != tc.n || tc.want != 200 && got != -1 {
				t.Fatalf("the handler read %d bytes of %d, status %d", got, tc.n, resp.StatusCode)
			}
		})
	}
}

// sent is a signed request as the service receives it.
func sent(t *testing.T, key func() ed25519.PrivateKey, body string) func() *http.Request {
	t.Helper()
	var hdr http.Header
	rt := SignRelayRequests(key, "mailbox", nil, roundTrip{h: http.NotFoundHandler(), change: func(r *http.Request) { hdr = r.Header.Clone() }})
	req, _ := http.NewRequest(http.MethodPost, "http://mailbox.service/x", strings.NewReader(body))
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	return func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
		r.Header = hdr.Clone()
		return r
	}
}

// TestRelayTokenUsedOnce: a service accepts a token once, however many
// send it at the same time; two requests alike in all, signed in the same
// second, are both served; a request refused for its body spends nothing.
func TestRelayTokenUsedOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pub, key := relayKey(t)
		var served atomic.Int32
		h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "mailbox", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served.Add(1) }))
		serve := func(r *http.Request) int {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		a, b := sent(t, key, "same"), sent(t, key, "same")
		altered := a()
		altered.Body = io.NopCloser(strings.NewReader("else"))
		if code := serve(altered); code != 403 {
			t.Fatalf("an altered body: %d, want 403", code)
		}
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { serve(a()) })
		}
		wg.Wait()
		if n := served.Load(); n != 1 {
			t.Fatalf("one token sent 20 times was served %d times, want 1", n)
		}
		if code := serve(b()); code != 200 {
			t.Fatalf("a second request like the first: %d, want 200", code)
		}
		time.Sleep(RelayTokenLife - time.Second)
		if code := serve(a()); code != 403 {
			t.Fatalf("a used token at the end of its life: %d, want 403", code)
		}
	})
}

// slowBody ends only after wait.
type slowBody struct {
	io.Reader
	wait time.Duration
}

func (b *slowBody) Read(p []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), b.wait)
	defer cancel()
	<-ctx.Done()
	b.wait = 0
	return b.Reader.Read(p)
}

// TestRelayTokenUsedOnceAcrossItsExpiry: a used token whose second copy
// arrives while it is good and whose body ends after it expired is refused,
// though its first use may be forgotten by then.
func TestRelayTokenUsedOnceAcrossItsExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pub, key := relayKey(t)
		h := RelayOnly(TrustRelay([]ed25519.PublicKey{pub}), "mailbox", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		serve := func(r *http.Request) int {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		a := sent(t, key, "x")
		if code := serve(a()); code != 200 {
			t.Fatalf("its first use: %d", code)
		}
		slow := a()
		slow.Body = io.NopCloser(&slowBody{strings.NewReader("x"), 2 * RelayTokenLife})
		time.AfterFunc(RelayTokenLife+2*time.Second, func() { serve(sent(t, key, "y")()) }) // forgets the expired
		if code := serve(slow); code != 403 {
			t.Fatalf("a second use that ends after the token expired: %d, want 403", code)
		}
	})
}

// TestRelayTokensRememberedAreBounded: a service remembers at most MaxUsed
// tokens; full of good ones it answers 503 and forgets none (a used token
// stays refused); once they expire it serves again.
func TestRelayTokensRememberedAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pub, key := relayKey(t)
		trust := TrustRelay([]ed25519.PublicKey{pub})
		trust.MaxUsed = 2
		h := RelayOnly(trust, "mailbox", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		serve := func(r *http.Request) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		a, b, c := sent(t, key, "a"), sent(t, key, "b"), sent(t, key, "c")
		for i, r := range []*http.Request{a(), b()} {
			if w := serve(r); w.Code != 200 {
				t.Fatalf("request %d: %d", i, w.Code)
			}
		}
		time.Sleep(2 * time.Second) // past the wait between two sweeps
		if w := serve(c()); w.Code != 503 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("over the bound: %d, want 503 with Retry-After", w.Code)
		}
		if w := serve(a()); w.Code != 403 {
			t.Fatalf("a used token when full: %d, want 403", w.Code)
		}
		time.Sleep(RelayTokenLife + 2*time.Second)
		if w := serve(sent(t, key, "d")()); w.Code != 200 {
			t.Fatalf("once the others expired: %d, want 200", w.Code)
		}
	})
}

// TestRelayTrustCheck: a trust without a key, the body check or the memory
// of used tokens is refused naming each; TrustRelay's has all.
func TestRelayTrustCheck(t *testing.T) {
	t.Parallel()
	pub, _ := relayKey(t)
	full := TrustRelay([]ed25519.PublicKey{pub})
	if err := full.Check(); err != nil {
		t.Fatal(err)
	}
	if err := TrustRelay(nil).Check(); !errors.Is(err, ErrNoRelayPin) {
		t.Fatalf("no key: %v", err)
	}
	for _, tc := range []struct{ body, used bool }{{true, false}, {false, true}, {false, false}} {
		trust := full
		if !tc.body {
			trust.MaxBody = 0
		}
		if !tc.used {
			trust.MaxUsed = 0
		}
		err := trust.Check()
		if err == nil || strings.Contains(err.Error(), "MaxBody") == tc.body || strings.Contains(err.Error(), "MaxUsed") == tc.used {
			t.Errorf("body check %v, memory %v: %v; want a refusal naming what is missing", tc.body, tc.used, err)
		}
	}
}

// TestParseRelayPins: a pin is what nfltr-relay identity prints; a wrong
// or missing one is refused naming the command.
func TestParseRelayPins(t *testing.T) {
	t.Parallel()
	pub, _ := relayKey(t)
	pub2, _ := relayKey(t)
	pin := func(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }
	keys, err := ParseRelayPins(pin(pub) + ", " + pin(pub2))
	if err != nil || len(keys) != 2 || !keys[0].Equal(pub) || !keys[1].Equal(pub2) {
		t.Fatalf("two pins: %v, %v", keys, err)
	}
	for _, bad := range []string{"", " ", "not-a-pin", pin(pub)[:20], pin(pub) + ",x"} {
		if _, err := ParseRelayPins(bad); err == nil || !strings.Contains(err.Error(), "nfltr-relay identity --key FILE") {
			t.Fatalf("pin %q: %v, want a refusal naming the command", bad, err)
		}
	}
}
