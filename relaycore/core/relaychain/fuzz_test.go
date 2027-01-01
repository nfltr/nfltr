// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// FuzzLegHeader feeds a leg's open bytes, as another relay sends them
// (Chain.open's json.Marshal of header), to the decode accept and route
// make: no panic, and an accepted open is canonical: re-encoded, it
// decodes to the same header and encodes to the same bytes again.
func FuzzLegHeader(f *testing.F) {
	for _, h := range []header{
		{Op: "claim", Home: 2, Channel: 41, At: anonshare.At{Relay: 2, Digits: 1}, W: anonshare.ThisWire, ID: make([]byte, 16)},
		{Op: "claim", Home: 2, Channel: 41, At: anonshare.At{Relay: 2, Digits: 1}, W: anonshare.ThisWire}, // a relay from before ids
		{Op: "carrier", Home: 12, Token: "tok"},
		{Op: "claim", Home: 1, Channel: 1},
	} {
		b, err := json.Marshal(h)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"op":"claim","home":2,"w":[1]}`))
	f.Add([]byte(`{"op":"claim","home":2,"w":{"Lo":1}}`))
	f.Add([]byte(`{"home":1e99}`))
	f.Add([]byte(`{"op":"claim","home":2,"id":""}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var h header
		if json.Unmarshal(raw, &h) != nil {
			return
		}
		if len(h.ID) == 0 {
			h.ID = nil // an empty id is none (anonshare.Claim.Whole)
		}
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatalf("accepted %q, re-encode: %v", raw, err)
		}
		var h2 header
		if err := json.Unmarshal(b, &h2); err != nil || !reflect.DeepEqual(h, h2) {
			t.Fatalf("accepted %q as %+v; its encoding %s decodes to %+v, %v", raw, h, b, h2, err)
		}
		if b2, _ := json.Marshal(h2); !bytes.Equal(b, b2) {
			t.Fatalf("encoding %s re-encodes as %s", b, b2)
		}
	})
}

// fuzzChain is relay 1 of a list holding only itself, its legs never
// served: a claim for another relay ends at open ("not in the relay
// list") without the network.
func fuzzChain(f *testing.F) (*Chain, *anonshare.Rendezvous) {
	f.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = pc.Close() })
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 1, Relays: []relaylist.Relay{
		{ID: 1, URL: "https://relay.test", Region: "r", Weight: 1, Pin: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))},
	}}
	rv := anonshare.NewRendezvous(anonshare.DefaultLimits, nil)
	c, err := New(Config{Self: 1, Key: key, List: func() relaylist.List { return l }, RV: rv, PacketConn: pc,
		Addr: func(relaylist.Relay) string { return pc.LocalAddr().String() }})
	if err != nil {
		f.Fatal(err)
	}
	return c, rv
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// claimBody is the claim anonshare.Client.ClaimVia sends for channel at a
// code of relay home (anonshare.ClaimHeader, decoded).
func claimBody(t testing.TB, home, channel int) []byte {
	t.Helper()
	var body []byte
	cl := &anonshare.Client{Base: "https://relay.test", At: anonshare.At{Relay: home, Digits: 1}, HTTP: &http.Client{Transport: rt(func(r *http.Request) (*http.Response, error) {
		body, _ = base64.RawURLEncoding.DecodeString(r.Header.Get(anonshare.ClaimHeader))
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":"x"}`)), Request: r}, nil
	})}}
	_, _, _ = cl.ClaimVia(context.Background(), channel)
	if len(body) == 0 {
		t.Fatal("ClaimVia sent nothing")
	}
	return body
}

// claimRequest is a party's GET chain with the claim body.
func claimRequest(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://relay.test/s/v1/chain", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", anonshare.CarrierProto)
	r.Header.Set(anonshare.ClaimHeader, base64.RawURLEncoding.EncodeToString(body))
	return r
}

// FuzzServeClaim feeds a party's GET chain claim (anonshare.Client.ClaimVia
// writes it) to Chain.ServeClaim: no panic, every answer is a JSON object
// with Content-Type application/json, and the code is claimed only by a claim
// that names this relay, its channel, the record version, a wire and an id
// (the recorder cannot switch: a claim that went through is refused then).
func FuzzServeClaim(f *testing.F) {
	c, rv := fuzzChain(f)
	o, err := rv.OpenPass(anonshare.KindShare, ipS, 1, nil, [16]byte{}, anonshare.At{Relay: 1, Digits: 1})
	if err != nil {
		f.Fatal(err)
	}
	ch := o.Channel
	f.Add(claimBody(f, 1, ch))
	f.Add(claimBody(f, 2, ch))
	f.Add(claimBody(f, 1, 999999))
	f.Add([]byte(`{"v":1,"w":[1,3],"id":"AAAAAAAAAAAAAAAAAAAAAA==","channel":5,"relay":1,"digits":1,"relay":2}`))
	f.Add([]byte(`{"v":1,"w":null,"id":"AAAAAAAAAAAAAAAAAAAAAA==","channel":5,"relay":1}`))
	f.Add([]byte(`{"v":1,"w":[3,1],"id":"","channel":5,"relay":1,"digits":9}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		w := httptest.NewRecorder()
		claims := 0
		c.ServeClaim(w, claimRequest(body), ipR, func() { claims++ })
		if ct := w.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("claim %q: HTTP %d, Content-Type %q", body, w.Code, ct)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out == nil {
			t.Fatalf("claim %q: HTTP %d answer %q is no JSON object: %v", body, w.Code, w.Body, err)
		}
		if w.Code < 400 {
			t.Fatalf("claim %q: HTTP %d %s from a relay that cannot switch", body, w.Code, w.Body)
		}
		if claims == 0 {
			return
		}
		var in anonshare.Claim
		if json.Unmarshal(body, &in) != nil || !in.Whole() || in.Relay != 1 {
			t.Fatalf("claim %q claimed a code", body)
		}
	})
}

// FuzzServeCarrier feeds a party's carrier Authorization and Upgrade
// headers to Chain.ServeCarrier: the token split ("<home>.<token>" or this
// relay's own). No panic, and every refusal is a JSON answer (no end
// matches a fuzzed token, and the list names no other relay to splice to).
func FuzzServeCarrier(f *testing.F) {
	c, _ := fuzzChain(f)
	f.Add("Bearer 2.tok", anonshare.CarrierProto)
	f.Add("Bearer 1.tok", anonshare.CarrierProto)
	f.Add("Bearer tok", anonshare.CarrierProto)
	f.Add("Bearer -3.", "")
	f.Add("Bearer 99999999999999999999.x", "websocket")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, auth, upgrade string) {
		r := httptest.NewRequest(http.MethodGet, "https://relay.test/s/v1/carrier", nil)
		r.Header.Set("Authorization", auth)
		r.Header.Set("Upgrade", upgrade)
		r.Header.Set("Connection", "Upgrade")
		w := httptest.NewRecorder()
		c.ServeCarrier(w, r)
		if w.Code < 400 {
			t.Fatalf("auth %q upgrade %q: HTTP %d %s", auth, upgrade, w.Code, w.Body)
		}
		if !json.Valid(w.Body.Bytes()) {
			t.Fatalf("auth %q upgrade %q: HTTP %d answer %q is no JSON", auth, upgrade, w.Code, w.Body)
		}
	})
}
