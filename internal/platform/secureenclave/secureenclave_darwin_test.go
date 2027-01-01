// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin && !nfltr_fakeenclave

package secureenclave

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"testing"
)

// TestHardware runs on a Mac with a Secure Enclave (skips on a machine
// without one). Its key needs no user presence (create(false)), so
// nothing prompts; the presence flag is checked by hand.
func TestHardware(t *testing.T) {
	if err := available(); err != nil {
		t.Skipf("needs a Mac's Secure Enclave: %v", err)
	}
	ref, pub, err := create(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ref) <= 32 || len(pub) != 65 {
		t.Fatalf("ref %d bytes, public key %d bytes: want a wrapped key, not a scalar, and an X9.63 point", len(ref), len(pub))
	}
	again, err := publicKey(ref)
	if err != nil || string(again) != string(pub) {
		t.Fatalf("publicKey(ref) = %x, %v; want %x", again, err, pub)
	}
	k, err := ecdsa.ParseUncompressedPublicKey(ecdsaP256(), pub)
	if err != nil {
		t.Fatal(err)
	}
	a, err := approve("test a signature")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"one", "two"} { // one approval, two signatures
		sum := sha256.Sum256([]byte(m))
		sig, err := a.Sign(ref, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(k, sum[:], sig) {
			t.Fatalf("signature of %q does not verify", m)
		}
	}
	a.Close()
	if _, err := a.Sign(ref, make([]byte, 32)); err == nil {
		t.Fatal("a closed approval signed")
	}
	// A reference this Enclave did not make (another Mac's, or this one's
	// before a reinstall) gives no signature of the key.
	bad := append([]byte(nil), ref...)
	bad[len(bad)/2] ^= 0xff
	if p, err := publicKey(bad); err == nil && string(p) == string(pub) {
		b, err := approve("test a damaged reference")
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		sum := sha256.Sum256([]byte("three"))
		sig, err := b.Sign(bad, sum[:])
		if err == nil && ecdsa.VerifyASN1(k, sum[:], sig) {
			t.Fatal("a damaged reference signed as the key")
		}
		t.Logf("damaged reference: public key kept, signature refused: %v", err)
	} else {
		t.Logf("damaged reference: %v", err)
	}
}

func ecdsaP256() elliptic.Curve { return elliptic.P256() }
