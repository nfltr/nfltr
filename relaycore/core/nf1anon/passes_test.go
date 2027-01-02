// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/pluspass"
	"github.com/spf13/viper"
)

// TestPassesSettings: no keys file, no passes; each misconfiguration fails
// the start naming the setting to fix; a good one checks passes.
func TestPassesSettings(t *testing.T) {
	t.Parallel()
	v := viper.New()
	dir := t.TempDir()
	const iss = "https://pass.example/spend"
	set := func(keys, iss string) {
		v.Set("nf1.anon.plus_keys", keys)
		v.Set("nf1.anon.plus_issuer", iss)
	}
	set("", "")
	if v, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); v != nil || err != nil {
		t.Fatalf("no keys file: %v %v", v, err)
	}
	k, err := pluspass.NewSignKey("plus", 1, time.Now().Add(time.Hour), 50_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) string {
		b, _ := json.Marshal(v)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("keys.json", map[string]any{"plus_keys": []pluspass.Key{k.Key}, "relays": []string{"unknown fields are ignored"}})
	for _, c := range []struct{ keys, iss, want string }{
		{filepath.Join(dir, "missing"), iss, "nf1.anon.plus_keys"},
		{write("bad.json", "not an object"), iss, `want {"plus_keys"`},
		{write("empty.json", map[string]any{}), iss, "unset nf1.anon.plus_keys"},
		{good, "", "set it to the Plus pass issuer's spend URL"},
		{good, "http://pass.example/spend", "not an https URL"},
		{good, "pass.example", "not an https URL"},
	} {
		set(c.keys, c.iss)
		if _, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s/%q: %v, want %q", c.keys, c.iss, err, c.want)
		}
	}
	for _, ok := range []string{iss, "http://127.0.0.1:8080/spend", "http://localhost/spend"} {
		set(good, ok)
		if v, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); v == nil || err != nil {
			t.Fatalf("issuer %s: %v", ok, err)
		}
	}
	set(good, iss)
	// nf1.anon.plus_tiers: the tiers taken, each one a key has.
	v.Set("nf1.anon.plus_tiers", []string{"plus"})
	if v, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); v == nil || err != nil {
		t.Fatalf("plus_tiers naming a published tier: %v", err)
	}
	v.Set("nf1.anon.plus_tiers", []string{"gold"})
	if _, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); err == nil || !strings.Contains(err.Error(), `nf1.anon.plus_tiers names "gold"`) || !strings.Contains(err.Error(), "they have: plus") {
		t.Fatalf("plus_tiers naming no key's tier: %v", err)
	}
	set("", "")
	if _, err := passes(t.Context(), v, http.DefaultTransport, http.DefaultTransport); err == nil || !strings.Contains(err.Error(), "unset nf1.anon.plus_tiers or set nf1.anon.plus_keys") {
		t.Fatalf("plus_tiers without plus_keys: %v", err)
	}
}
