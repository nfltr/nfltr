// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anonshare

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"sync"
	"sync/atomic"
	"syscall/js"
)

// webMin is the smallest record webGCM opens with WebCrypto: below it a
// promise's round trip costs more than Go's own AES.
const webMin = 4 << 10

// platformGCM: in a browser Go's AES-GCM is software (wasm has no AES or
// carry-less multiply instruction): 5 MB/s in Firefox, about 60 in Chromium
// and WebKit, and a relayed share opens each byte twice (its session
// record, then its stripe record). webGCM opens a record of webMin bytes or
// more with the browser's WebCrypto AES-GCM instead (the same algorithm,
// key, nonce and data, NIST SP 800-38D; hundreds of MB/s), blocking only
// its goroutine on the promise. Seal, smaller records and a page without
// crypto.subtle (not a secure context) stay on Go's.
func platformGCM(key []byte, g cipher.AEAD) cipher.AEAD {
	return &webGCM{AEAD: g, key: bytes.Clone(key)}
}

type webGCM struct {
	cipher.AEAD
	key  []byte
	once sync.Once
	ck   js.Value // the imported CryptoKey; undefined: none
}

var errOpen = errors.New("cipher: message authentication failed")

// webOpens counts the records WebCrypto opened (a test reads it).
var webOpens atomic.Int64

func (w *webGCM) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	if len(ct) < webMin || len(nonce) != w.NonceSize() || !w.imported() {
		return w.AEAD.Open(dst, nonce, ct, ad)
	}
	alg := js.ValueOf(map[string]any{"name": "AES-GCM", "iv": u8(nonce), "additionalData": u8(ad)})
	v, err := await(subtle().Call("decrypt", alg, w.ck, u8(ct)))
	if err != nil {
		return nil, errOpen
	}
	webOpens.Add(1)
	pt := js.Global().Get("Uint8Array").New(v)
	n := pt.Get("length").Int()
	out := append(dst, make([]byte, n)...)
	js.CopyBytesToGo(out[len(dst):], pt)
	return out, nil
}

// imported imports the key once; false: no WebCrypto here.
func (w *webGCM) imported() bool {
	w.once.Do(func() {
		s := subtle()
		if s.IsUndefined() {
			return
		}
		ck, err := await(s.Call("importKey", "raw", u8(w.key), "AES-GCM", false, js.ValueOf([]any{"decrypt"})))
		if err == nil {
			w.ck = ck
		}
	})
	return !w.ck.IsUndefined()
}

func subtle() js.Value {
	c := js.Global().Get("crypto")
	if c.IsUndefined() {
		return c
	}
	return c.Get("subtle")
}

func u8(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

// await blocks the calling goroutine (never a js.FuncOf callback's: the
// engine's readers run in their own) until the promise settles.
func await(p js.Value) (js.Value, error) {
	type res struct {
		v  js.Value
		ok bool
	}
	ch := make(chan res, 1)
	ok := js.FuncOf(func(_ js.Value, a []js.Value) any { ch <- res{a[0], true}; return nil })
	fail := js.FuncOf(func(_ js.Value, a []js.Value) any { ch <- res{a[0], false}; return nil })
	defer ok.Release()
	defer fail.Release()
	p.Call("then", ok, fail)
	r := <-ch
	if !r.ok {
		return js.Value{}, errors.New(r.v.Call("toString").String())
	}
	return r.v, nil
}
