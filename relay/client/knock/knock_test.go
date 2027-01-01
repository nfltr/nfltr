// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// relay is a stand-in for a relay's knock store speaking this package's
// wire (the store itself is the relay's; its own tests run this client
// against it): one parked share, answers by op.
type relay struct {
	mu      sync.Mutex
	got     map[string]map[string]any // op -> the last request's fields
	waits   int                       // wait requests held (202) before the answer
	refuse  map[string][2]string      // op -> {code, error}
	status  map[string]int            // op -> HTTP status of the refusal
	pending []string
}

func (f *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op, _ := strings.CutPrefix(r.URL.Path, Path)
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got[op] = m
	w.Header().Set("Content-Type", "application/json")
	if c, ok := f.refuse[op]; ok {
		w.WriteHeader(f.status[op])
		_ = json.NewEncoder(w).Encode(map[string]string{"code": c[0], "error": c[1]})
		return
	}
	switch op {
	case "knock":
		_ = json.NewEncoder(w).Encode(map[string]int64{"until": time.Now().Add(time.Minute).Unix()})
	case "wait":
		if f.waits > 0 {
			f.waits--
			w.WriteHeader(http.StatusAccepted)
		}
		_, _ = w.Write([]byte("{}"))
	case "pending":
		_ = json.NewEncoder(w).Encode(map[string][]string{"contacts": f.pending})
	default:
		_, _ = w.Write([]byte("{}"))
	}
}

func serve(t *testing.T) (*relay, *Client) {
	t.Helper()
	f := &relay{got: map[string]map[string]any{}, refuse: map[string][2]string{}, status: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Client{Base: srv.URL + "/", HTTP: srv.Client()}
}

var rid = RID{0xab, 1}

// TestWire: each call posts its op with the fields the relay reads (rid
// and contact as 32 lowercase hex digits, proof and pass as base64 raw
// URL), a free park sends no pass, a held wait (202) is asked again, and
// pending's contacts come back decoded.
func TestWire(t *testing.T) {
	t.Parallel()
	f, c := serve(t)
	proof := []byte{0xfb, 0xff}
	if err := c.Park(t.Context(), rid, proof, Token{Type: "apns", Value: []byte{0xfb, 0xff, 0}}, []byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	got := f.got["park"]
	tok, _ := got["token"].(map[string]any)
	if got["rid"] != "ab010000000000000000000000000000" || got["proof"] != "-_8" || got["tokens"] != "gAEAAgEC" || tok["type"] != "apns" || tok["value"] != "-_8A" {
		t.Fatalf("park sent %v", got)
	}
	if err := c.Park(t.Context(), rid, proof, Token{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.got["park"]["tokens"]; ok {
		t.Fatalf("a free park sent a pass: %v", f.got["park"])
	}
	if _, ok := f.got["park"]["token"]; ok {
		t.Fatalf("a park with no push token sent one: %v", f.got["park"])
	}
	ct, until, err := c.Knock(t.Context(), rid)
	if err != nil || ct == (Contact{}) || time.Until(until) <= 0 {
		t.Fatalf("knock: %x %v %v", ct, until, err)
	}
	if f.got["knock"]["contact"] != hexOf(ct) {
		t.Fatalf("knock sent contact %q, returned %x", f.got["knock"]["contact"], ct)
	}
	f.waits = 3
	if err := c.Wait(t.Context(), rid, ct); err != nil || f.waits != 0 {
		t.Fatalf("wait: %v, %d held waits left", err, f.waits)
	}
	f.pending = []string{hexOf(ct), "not-hex"}
	cs, err := c.Pending(t.Context(), rid, proof)
	if err != nil || len(cs) != 1 || cs[0] != ct {
		t.Fatalf("pending: %x %v", cs, err)
	}
	if err := c.Answer(t.Context(), rid, proof, ct); err != nil || f.got["answer"]["contact"] != hexOf(ct) {
		t.Fatalf("answer: %v %v", err, f.got["answer"])
	}
	if err := c.Revoke(t.Context(), rid, proof); err != nil || f.got["revoke"]["proof"] != "-_8" {
		t.Fatalf("revoke: %v %v", err, f.got["revoke"])
	}
}

// TestRefusals: a refusal comes back as its error by the relay's code
// (two share 429), with the relay's sentence (its next step) as the text;
// an answer from something that is no knock store says so.
func TestRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code   string
		status int
		want   error
	}{
		{"proof", 403, ErrProof}, {"no-share", 404, ErrNoShare}, {"gone", 410, ErrGone},
		{"busy", 429, ErrBusy}, {"slow", 429, ErrSlow}, {"source-full", 429, ErrSourceFull},
		{"full", 503, ErrFull}, {"token", 413, ErrToken}, {"pass", 402, ErrPass}, {"update", 400, ErrUpdate},
	} {
		f, c := serve(t)
		f.refuse["park"], f.status["park"] = [2]string{tc.code, "knock: the relay's sentence; do this next"}, tc.status
		err := c.Park(t.Context(), rid, nil, Token{}, nil)
		if !errors.Is(err, tc.want) || err.Error() != "knock: the relay's sentence; do this next" {
			t.Errorf("code %s: %v, want %v with the relay's text", tc.code, err, tc.want)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c := &Client{Base: srv.URL}
	if err := c.Park(t.Context(), rid, nil, Token{}, nil); err == nil || !strings.Contains(err.Error(), "no knock store") {
		t.Fatalf("no store: %v", err)
	}
}
