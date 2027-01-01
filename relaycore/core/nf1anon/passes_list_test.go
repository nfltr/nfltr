// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/spf13/viper"
)

// handlers is a RoundTripper that answers from handlers in memory, by host.
type handlers map[string]http.Handler

func (h handlers) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	in := httptest.NewRequest(r.Method, r.URL.String(), r.Body)
	in.Header, in.ContentLength = r.Header.Clone(), r.ContentLength
	h[r.URL.Host].ServeHTTP(w, in)
	return w.Result(), nil
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// pass is one pass of k.
func pass(t *testing.T, k pluspass.SignKey) []byte {
	t.Helper()
	led, err := pluspass.OpenLedger(filepath.Join(t.TempDir(), "l"))
	if err != nil {
		t.Fatal(err)
	}
	is := pluspass.NewIssuer(map[string]pluspass.Store{"play": paid{}}, map[string]map[string]string{"play": {"p": "plus"}}, led, map[string]int{"plus": 1}, k)
	blinded, pend, err := pluspass.Request(k.Key, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := is.Issue(t.Context(), "play", "p", "tok", k.ID(), blinded)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := pend[0].Finalize(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type paid struct{}

func (paid) Purchase(_ context.Context, product, _ string) (pluspass.Purchase, error) {
	return pluspass.Purchase{ID: "o", Product: product, Active: true, Ends: time.Now().Add(720 * time.Hour)}, nil
}

// TestPassesFollowTheSignedList: a relay whose plus_keys is the signed
// list's URL takes a new month's key within a minute and no restart, keeps
// its keys while the list is away or signed by another, says "not here"
// (the pass is kept) of a key it has not read yet.
func TestPassesFollowTheSignedList(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rootPub, root := keypair(t)
		_, other := keypair(t)
		fleetPub, fleet := keypair(t)
		idPub, _ := keypair(t)
		var keys []pluspass.SignKey
		for e := range 3 {
			k, err := pluspass.NewSignKey("plus", e+1, time.Now().Add(1000*time.Hour), 50_000_000_000)
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		list := func(root ed25519.PrivateKey, seq int64, ks ...pluspass.SignKey) []byte {
			l := relaylist.List{Epoch: 1, Seq: seq, CodeRelayDigits: 1, Expires: time.Now().Add(100 * time.Hour),
				Relays: []relaylist.Relay{{ID: 1, URL: "https://relay.example", Weight: 1, Region: "eu", Pin: relaylist.PinOf(idPub)}}}
			for _, k := range ks {
				l.PlusKeys = append(l.PlusKeys, k.Key)
			}
			b, _ := json.Marshal(l)
			d, err := relaylist.SignDelegation(root, relaylist.Delegation{Epoch: 1, FleetKey: fleetPub, Expires: time.Now().Add(100 * time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			f, err := relaylist.SignList(fleet, d, b)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
		var mu sync.Mutex
		var served []byte
		serve := func(b []byte) { mu.Lock(); served = b; mu.Unlock() }
		iss := pluspass.NewIssuer(nil, nil, nil, nil, keys...)
		sp, err := pluspass.OpenSpent(filepath.Join(t.TempDir(), "spent"))
		if err != nil {
			t.Fatal(err)
		}
		if err := iss.UseSpent(sp); err != nil {
			t.Fatal(err)
		}
		rt := handlers{
			"list.example": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if served == nil {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write(served)
			}),
			"pass.example": http.HandlerFunc(iss.ServeSpend),
		}
		cfg := viper.New()
		cfg.Set("nf1.anon.plus_keys", "https://list.example/relays.v2.json")
		cfg.Set("nf1.anon.plus_issuer", "https://pass.example/plus/v1/spend")
		if _, err := passes(t.Context(), cfg, rt, rt); err == nil || !strings.Contains(err.Error(), "nf1.anon.plus_keys_root") {
			t.Fatalf("a list with no root key: %v", err)
		}
		cfg.Set("nf1.anon.plus_keys_root", base64.StdEncoding.EncodeToString(rootPub))
		v, err := passes(t.Context(), cfg, rt, rt) // the list is away: the relay starts
		if err != nil {
			t.Fatal(err)
		}
		tok := [][]byte{pass(t, keys[0]), pass(t, keys[1]), pass(t, keys[2])}
		want := func(what string, i int, want error) {
			t.Helper()
			if _, err := v.Check(tok[i]); !errors.Is(err, want) {
				t.Fatalf("%s: %v, want %v", what, err, want)
			}
		}
		next := func() { time.Sleep(keysEvery + time.Second); synctest.Wait() }
		synctest.Wait()
		want("before the list came", 0, pluspass.ErrNotHere)
		serve(list(root, 1, keys[0]))
		next()
		want("the list's key", 0, nil)
		want("the next month's, not listed yet", 1, pluspass.ErrNotHere)
		serve(list(root, 2, keys[0], keys[1]))
		next()
		want("the next month's, listed", 1, nil)
		serve(list(other, 3, keys[2]))
		next()
		want("another root's list", 2, pluspass.ErrNotHere)
		serve(nil)
		next()
		want("the list away", 0, nil)
		bad := append([]byte(nil), tok[0]...)
		bad[len(bad)-1] ^= 1
		if _, err := v.Check(bad); !errors.Is(err, pluspass.ErrForged) {
			t.Fatalf("a bad signature under a listed key: %v", err)
		}

		if _, _, err := v.Spend(t.Context(), tok[0], [16]byte{1}); err != nil {
			t.Fatal(err)
		}
	})
}
