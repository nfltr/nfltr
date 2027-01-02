// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anonshare

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestWebGCM (make test-anon-ws, js/wasm under Node): a record opened by
// WebCrypto (webMin and up) is what Go's AES-GCM opens, into dst as Open
// appends; a changed byte of the record, the tag or the data fails both.
func TestWebGCM(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, err := gcm(key)
	if err != nil {
		t.Fatal(err)
	}
	w := a.(*webGCM)
	if !w.imported() {
		t.Fatal("no WebCrypto: the test runs where crypto.subtle exists (Node 20)")
	}
	for _, n := range []int{0, webMin - 17, webMin, 64 << 10} {
		pt, ad := make([]byte, n), []byte("sid")
		_, _ = rand.Read(pt)
		ct := w.Seal(nil, seqNonce(uint64(n)), pt, ad)
		before := webOpens.Load()
		got, err := w.Open([]byte("dst:"), seqNonce(uint64(n)), ct, ad)
		if web := webOpens.Load() > before; web != (len(ct) >= webMin) {
			t.Errorf("%d bytes: opened by WebCrypto %v, want %v", n, web, len(ct) >= webMin)
		}
		if err != nil || !bytes.Equal(got, append([]byte("dst:"), pt...)) {
			t.Fatalf("%d bytes: Open = %d bytes, %v", n, len(got), err)
		}
		for _, bad := range []struct {
			name   string
			ct, ad []byte
		}{
			{"record", flip(ct, 0), ad}, {"tag", flip(ct, len(ct)-1), ad}, {"data", ct, flip(ad, 0)},
		} {
			if _, err := w.Open(nil, seqNonce(uint64(n)), bad.ct, bad.ad); err == nil {
				t.Errorf("%d bytes: a changed %s opened", n, bad.name)
			}
			if _, err := w.AEAD.Open(nil, seqNonce(uint64(n)), bad.ct, bad.ad); err == nil {
				t.Errorf("%d bytes: Go opened a changed %s", n, bad.name)
			}
		}
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	if len(c) > 0 {
		c[i] ^= 1
	}
	return c
}
