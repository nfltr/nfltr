// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// FuzzClientReply feeds an arbitrary HTTP status and body from the relay
// (or whatever answers at its address) to the Client's reply decoding: no
// panic; a 200 or 202 whose body holds a JSON reply is success and nothing
// else is; a refusal with a known code is that code's error (errors.Is)
// carrying the relay's sentence; Pending returns only the contacts the
// reply listed as 16 hex bytes, in order; Knock's expiry is the reply's.
func FuzzClientReply(f *testing.F) {
	add := func(code int, rep reply) {
		b, err := json.Marshal(rep)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint16(code), append(b, '\n'))
	}
	ct := Contact{3}
	add(http.StatusOK, reply{})
	add(http.StatusOK, reply{Until: 1_800_000_000})
	add(http.StatusOK, reply{Contacts: []string{hexOf(ct), "zz", strings.ToUpper(hexOf(ct))}})
	add(http.StatusAccepted, reply{})
	for name, e := range codes {
		add(http.StatusTooManyRequests, reply{Error: "relay: " + e.Error(), Code: name})
		add(http.StatusForbidden, reply{Code: name})
	}
	add(http.StatusBadRequest, reply{Error: "knock: rid: want 32 lowercase hex digits"})
	f.Add(uint16(200), []byte(""))
	f.Add(uint16(200), []byte("<html>"))
	f.Add(uint16(404), []byte("404 page not found\n"))
	f.Add(uint16(200), []byte(`{"contacts":"x"}`))
	f.Fuzz(func(t *testing.T, status uint16, body []byte) {
		code := 100 + int(status)%500
		c := &Client{Base: "http://relay.test", HTTP: &http.Client{Transport: replay(code, body)}}
		var rep reply
		derr := json.NewDecoder(bytes.NewReader(body)).Decode(&rep)
		ok := derr == nil && (code == http.StatusOK || code == http.StatusAccepted)

		cs, err := c.Pending(context.Background(), RID{}, nil)
		if (err == nil) != ok {
			t.Fatalf("HTTP %d, body %q: error %v", code, body, err)
		}
		if e, known := codes[rep.Code]; known && derr == nil && !ok {
			if !errors.Is(err, e) {
				t.Fatalf("code %q: error %v, want %v", rep.Code, err, e)
			}
			if rep.Error != "" && err.Error() != rep.Error {
				t.Fatalf("code %q: error %q, want the relay's %q", rep.Code, err, rep.Error)
			}
		}
		var want []Contact
		for _, s := range rep.Contacts {
			if d, derr := hex.DecodeString(s); derr == nil && len(d) == 16 {
				want = append(want, Contact(d))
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

		_, until, err := c.Knock(context.Background(), RID{})
		if (err == nil) != ok {
			t.Fatalf("knock: HTTP %d, body %q: error %v", code, body, err)
		}
		if until.Unix() != rep.Until {
			t.Fatalf("knock until %d, reply %d", until.Unix(), rep.Until)
		}
	})
}

// replay is a transport answering every request with code and body.
func replay(code int, body []byte) http.RoundTripper {
	return roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
