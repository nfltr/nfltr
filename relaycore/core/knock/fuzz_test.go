// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// FuzzDecode16 feeds the rid and contact strings a client puts in its JSON
// body to decode16: no panic, and the one form it accepts is the canonical
// one (32 lowercase hex digits: hex.EncodeToString of what it returns).
func FuzzDecode16(f *testing.F) {
	rid, _ := mintTB(f)
	f.Add(hex.EncodeToString(rid[:]))
	f.Add(strings.ToUpper(hex.EncodeToString(rid[:])))
	f.Add(hex.EncodeToString(rid[:15]))
	f.Add(hex.EncodeToString(rid[:]) + "00")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		b, ok := decode16(s)
		if !ok {
			if b != ([16]byte{}) {
				t.Fatalf("refused %q but returned %x", s, b)
			}
			return
		}
		if hex.EncodeToString(b[:]) != s {
			t.Fatalf("accepted non-canonical %q (canonical %x)", s, b)
		}
	})
}

// FuzzServeHTTP feeds an arbitrary op and JSON body from any client to the
// store's handler (an in-memory store with one parked share and one pending
// request, a recorder, a cancelled request so a wait never holds): no panic,
// the answer is always a JSON reply with a status the handler documents, a
// refusal always names its error (and its code, when it has one, is the
// status's), an owner op succeeds only for the parked rid, and pending's
// contacts are canonical. Each answer also goes back through Client: the
// client gets the same refusal (errors.Is) the store made.
func FuzzServeHTTP(f *testing.F) {
	rid, proof := mintTB(f)
	c0 := contact(7)
	own := func(op string, edit func(*msg)) {
		m := owner(rid, proof)
		if edit != nil {
			edit(&m)
		}
		b, err := json.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(op, b)
	}
	own("park", nil)
	own("park", func(m *msg) {
		m.Token = &tokenMsg{Type: "fcm", Value: base64.RawURLEncoding.EncodeToString([]byte("tok"))}
	})
	own("park", func(m *msg) { m.Token = &tokenMsg{Type: "apns", Value: "!"} })
	own("park", func(m *msg) {
		m.Tokens = base64.RawURLEncoding.EncodeToString([]byte{0x80, 0x01, 0, 4, 'p', 'a', 's', 's'})
	})
	own("pending", nil)
	own("answer", func(m *msg) { m.Contact = hex.EncodeToString(c0[:]) })
	own("revoke", nil)
	own("revoke", func(m *msg) { m.Proof = "" })
	for _, op := range []string{"knock", "wait"} {
		b, _ := json.Marshal(msg{RID: hex.EncodeToString(rid[:]), Contact: hex.EncodeToString(c0[:])})
		f.Add(op, b)
	}
	f.Add("knock", []byte(`{"rid":"`+strings.ToUpper(hex.EncodeToString(rid[:]))+`"}`))
	f.Add("park", []byte(`{"rid":1}`))
	f.Add("park", []byte(`{`))
	f.Add("nope", []byte(`{}`))
	f.Fuzz(func(t *testing.T, op string, body []byte) {
		st := New(DefaultSettings, []string{host}, nil)
		if err := st.Park(context.Background(), src0, rid, proof, Token{}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Knock(context.Background(), src0, rid, c0); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://"+host+Path+"x", bytes.NewReader(body))
		req.URL.Path = Path + op
		req.RemoteAddr = "192.0.2.9:1234"
		w := httptest.NewRecorder()
		st.ServeHTTP(w, req)
		res := w.Result()
		raw := w.Body.Bytes()
		if res.StatusCode == http.StatusNotFound {
			return // http.NotFound: an op the store does not serve
		}
		if ct := res.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("Content-Type %q", ct)
		}
		var rep reply
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("reply %q: %v", raw, err)
		}
		switch res.StatusCode {
		case http.StatusOK, http.StatusAccepted:
			if rep.Error != "" || rep.Code != "" {
				t.Fatalf("HTTP %d with a refusal %+v", res.StatusCode, rep)
			}
		default:
			if rep.Error == "" {
				t.Fatalf("HTTP %d without an error", res.StatusCode)
			}
		}
		if rep.Code != "" {
			found := false
			for _, s := range statuses {
				if s.name == rep.Code {
					found = true
					if s.code != res.StatusCode {
						t.Fatalf("code %q on HTTP %d, want %d", rep.Code, res.StatusCode, s.code)
					}
				}
			}
			if !found {
				t.Fatalf("unknown code %q", rep.Code)
			}
		}
		var m msg
		_ = json.Unmarshal(body, &m)
		if res.StatusCode == http.StatusOK && op != "knock" && op != "wait" {
			if got, _ := decode16(m.RID); got != rid {
				t.Fatalf("%s succeeded for rid %q", op, m.RID)
			}
		}
		for _, s := range rep.Contacts {
			if _, ok := decode16(s); !ok {
				t.Fatalf("pending contact %q is not canonical", s)
			}
		}

		// The client's reading of this answer: the store's refusal, by code.
		c := &Client{Base: "http://" + host, HTTP: &http.Client{Transport: replay(res.StatusCode, raw)}}
		_, crep, err := c.call(context.Background(), op, msg{})
		if (err == nil) != (res.StatusCode == http.StatusOK || res.StatusCode == http.StatusAccepted) {
			t.Fatalf("HTTP %d: client error %v", res.StatusCode, err)
		}
		for _, s := range statuses {
			if rep.Code == s.name && !errors.Is(err, s.err) {
				t.Fatalf("code %q: client error %v, want %v", rep.Code, err, s.err)
			}
		}
		if crep.Until != rep.Until || len(crep.Contacts) != len(rep.Contacts) {
			t.Fatalf("client read %+v, store wrote %+v", crep, rep)
		}
	})
}

// FuzzClientReply feeds an arbitrary HTTP status and body from the relay
// (or anything answering at its address) to the Client's reply decoding:
// no panic; a 200 or 202 whose body holds a JSON reply is success and
// nothing else is; a refusal carrying a known code is that code's error
// (errors.Is); Pending returns only contacts the reply listed in canonical
// form, in order.
func FuzzClientReply(f *testing.F) {
	rec := func(code int, rep reply) {
		w := httptest.NewRecorder()
		write(w, code, rep)
		f.Add(uint16(code), w.Body.Bytes())
	}
	ct := contact(3)
	rec(http.StatusOK, reply{})
	rec(http.StatusOK, reply{Until: 1_800_000_000})
	rec(http.StatusOK, reply{Contacts: []string{hex.EncodeToString(ct[:]), "zz", strings.ToUpper(hex.EncodeToString(ct[:]))}})
	rec(http.StatusAccepted, reply{})
	for _, s := range statuses {
		rec(s.code, reply{Error: s.err.Error(), Code: s.name})
		rec(s.code, reply{Error: s.err.Error() + ": why", Code: s.name})
	}
	rec(http.StatusBadRequest, reply{Error: "knock: rid: want 32 lowercase hex digits"})
	f.Add(uint16(200), []byte(""))
	f.Add(uint16(200), []byte("<html>"))
	f.Add(uint16(404), []byte("404 page not found\n"))
	f.Add(uint16(200), []byte(`{"contacts":"x"}`))
	f.Fuzz(func(t *testing.T, status uint16, body []byte) {
		code := 100 + int(status)%500
		c := &Client{Base: "http://" + host, HTTP: &http.Client{Transport: replay(code, body)}}
		var rep reply
		derr := json.NewDecoder(bytes.NewReader(body)).Decode(&rep)
		cs, err := c.Pending(context.Background(), RID{}, nil)
		ok := derr == nil && (code == http.StatusOK || code == http.StatusAccepted)
		if (err == nil) != ok {
			t.Fatalf("HTTP %d, body %q: error %v", code, body, err)
		}
		if derr == nil && !ok {
			for _, s := range statuses {
				if rep.Code == s.name && !errors.Is(err, s.err) {
					t.Fatalf("code %q: error %v, want %v", rep.Code, err, s.err)
				}
			}
		}
		var want []Contact
		for _, s := range rep.Contacts {
			if b, ok := decode16(s); ok {
				want = append(want, b)
			}
		}
		if len(cs) != len(want) {
			t.Fatalf("pending %x, want %x", cs, want)
		}
		for i := range cs {
			if cs[i] != want[i] {
				t.Fatalf("pending %x, want %x", cs, want)
			}
		}
	})
}

// replay is a transport answering every request with code and body.
func replay(code int, body []byte) http.RoundTripper {
	return rt(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	})
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// mintTB is a fixed address's rid and registration proof at host: the
// same in every fuzz worker, so the seeds' rid is the one the target parks.
func mintTB(tb testing.TB) (RID, []byte) {
	tb.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		tb.Fatal(err)
	}
	a := capaddr.Address{Relay: host}
	a.Secret[0] = 1
	a.RID = capaddr.RIDOf(capaddr.Nonce(a.Secret), spki)
	a.Pin = capaddr.Pin(a.Secret, spki)
	proof, err := capaddr.RegistrationProof(key, a)
	if err != nil {
		tb.Fatal(err)
	}
	return a.RID, proof
}

// TestServeRefusesProofWithJunk guards what FuzzServeHTTP found: the proof's
// base64 decode error was dropped, so the owner's valid proof with junk
// after it ("<proof>!!") decoded to the proof and the owner op succeeded.
func TestServeRefusesProofWithJunk(t *testing.T) {
	t.Parallel()
	rid, proof := mintTB(t)
	st := New(DefaultSettings, []string{host}, nil)
	if err := st.Park(context.Background(), src0, rid, proof, Token{}, nil); err != nil {
		t.Fatal(err)
	}
	m := owner(rid, proof)
	m.Proof += "!!"
	b, _ := json.Marshal(m)
	req := httptest.NewRequest(http.MethodPost, "http://"+host+Path+"revoke", bytes.NewReader(b))
	req.RemoteAddr = "192.0.2.9:1234"
	w := httptest.NewRecorder()
	st.ServeHTTP(w, req)
	if w.Code == http.StatusOK || w.Code == http.StatusAccepted {
		t.Fatalf("revoke with a junk-suffixed proof: HTTP %d %s", w.Code, w.Body)
	}
}

// TestServeRefusesTrailingBytes guards what FuzzServeHTTP found: the
// handler decoded the body's first JSON value and ignored what followed,
// so `{"rid":...}x` was served as the object alone.
func TestServeRefusesTrailingBytes(t *testing.T) {
	t.Parallel()
	rid, proof := mintTB(t)
	b, _ := json.Marshal(owner(rid, proof))
	for _, tail := range []string{"x", "{}", `"`} {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+Path+"park", bytes.NewReader(append(b, tail...)))
		req.RemoteAddr = "192.0.2.9:1234"
		w := httptest.NewRecorder()
		New(DefaultSettings, []string{host}, nil).ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("park body with %q after it: HTTP %d %s, want 400", tail, w.Code, w.Body)
		}
	}
}
