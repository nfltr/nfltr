// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package releasesig

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testMLDSAKey(t *testing.T, b byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{b}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mldsaSign(t *testing.T, k *mldsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sig, err := k.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Once any ML-DSA-65 key is trusted, a manifest verifies only when the
// Ed25519 AND the ML-DSA-65 signature both verify; a missing ML-DSA
// signature is a refusal, never a fallback to Ed25519 alone.
func TestVerifyManifestRequiresBothOnceMLDSAIsPinned(t *testing.T) {
	seed, pub := testKey(1)
	pq, pqOther := testMLDSAKey(t, 1), testMLDSAKey(t, 2)
	body := []byte(testManifest)
	raw, _, err := Sign(seed, body)
	if err != nil {
		t.Fatal(err)
	}
	pqSig := mldsaSign(t, pq, body)
	keys := []Key{{Pub: pub}, {MLDSA: pq.PublicKey()}}
	if _, err := VerifyManifest(keys, testNow, body, raw, pqSig); err != nil {
		t.Fatalf("both signatures: %v", err)
	}
	// Rotation: either trusted ML-DSA key verifies.
	if _, err := VerifyManifest([]Key{{Pub: pub}, {MLDSA: pqOther.PublicKey()}, {MLDSA: pq.PublicKey()}}, testNow, body, raw, pqSig); err != nil {
		t.Fatalf("second of two ML-DSA keys: %v", err)
	}
	other := []byte(strings.Replace(testManifest, "v2.1.85", "v2.1.84", 1))
	lastDay := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		keys  []Key
		now   time.Time
		raw   []byte
		pqSig []byte
		want  string
	}{
		{"no ML-DSA signature (downgrade)", keys, testNow, raw, nil, "no ML-DSA-65 signature"},
		{"ML-DSA signature by an untrusted key", keys, testNow, raw, mldsaSign(t, pqOther, body), "ML-DSA-65 signature does not match"},
		{"ML-DSA signature of another manifest", keys, testNow, raw, mldsaSign(t, pq, other), "ML-DSA-65 signature does not match"},
		{"ML-DSA signature truncated", keys, testNow, raw, pqSig[:100], "ML-DSA-65 signature is 100 bytes"},
		{"Ed25519 signature bad, ML-DSA good", keys, testNow, make([]byte, 64), pqSig, "signature does not match any trusted release key"},
		{"ML-DSA key past its not_after", []Key{{Pub: pub}, {MLDSA: pq.PublicKey(), NotAfter: lastDay}}, lastDay.AddDate(0, 0, 1), raw, pqSig, "expired after 2026-11-28"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyManifest(tc.keys, tc.now, body, tc.raw, tc.pqSig)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// Rotation across an expiry: the next key, pinned before lastDay, still
	// verifies after it; the old one does not.
	next := []Key{{Pub: pub}, {MLDSA: pqOther.PublicKey(), NotAfter: lastDay}, {MLDSA: pq.PublicKey(), NotAfter: lastDay.AddDate(2, 0, 0)}}
	if _, err := VerifyManifest(next, lastDay.AddDate(0, 0, 1), body, raw, pqSig); err != nil {
		t.Fatalf("next ML-DSA key after the old one expired: %v", err)
	}
	if _, err := VerifyManifest(next, lastDay.AddDate(0, 0, 1), body, raw, mldsaSign(t, pqOther, body)); err == nil || !strings.Contains(err.Error(), "expired after") {
		t.Fatalf("old ML-DSA key after its not_after: err = %v", err)
	}
	// No ML-DSA key trusted (today's trusted_keys.txt): Ed25519 alone, as before.
	if _, err := VerifyManifest([]Key{{Pub: pub}}, testNow, body, raw, nil); err != nil {
		t.Fatalf("Ed25519-only trust: %v", err)
	}
	// An ML-DSA key alone is not a release trust set: Ed25519 is still required.
	if _, err := VerifyManifest([]Key{{MLDSA: pq.PublicKey()}}, testNow, body, raw, pqSig); err == nil {
		t.Fatal("verified with no Ed25519 key trusted")
	}
}

func TestParseKeysMLDSA(t *testing.T) {
	_, pub := testKey(1)
	pq := testMLDSAKey(t, 1).PublicKey()
	text := KeyLine(pub) + "\n" + MLDSAKeyLine(pq) + " not_after=2027-06-30\n"
	keys, err := ParseKeys(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !keys[0].Pub.Equal(pub) || keys[0].MLDSA != nil || keys[1].Pub != nil || !keys[1].MLDSA.Equal(pq) ||
		keys[1].NotAfter != time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("keys = %+v", keys)
	}
	if !strings.HasPrefix(MLDSAFingerprint(pq), "SHA256:") {
		t.Fatalf("fingerprint %q", MLDSAFingerprint(pq))
	}
	k44, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{1}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	spki44, err := x509.MarshalPKIXPublicKey(k44.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	edSPKI := strings.Fields(KeyLine(pub))[2]
	for _, bad := range []string{
		"ml-dsa-65 " + base64.StdEncoding.EncodeToString(spki44), // ML-DSA-44, not 65
		"ml-dsa-65 " + edSPKI, // an Ed25519 key
		"ml-dsa-65 !!!",
		"ml-dsa-65",
		MLDSAKeyLine(pq), // no not_after: an ML-DSA-65 release key always expires
		MLDSAKeyLine(pq) + " extra",
		MLDSAKeyLine(pq) + " not_after=tomorrow",
	} {
		if _, err := ParseKeys(KeyLine(pub) + "\n" + bad); err == nil {
			t.Errorf("ParseKeys accepted %.60q", bad)
		}
	}
}

// MLDSARunway is how long before the last pinned ML-DSA-65 key expires
// TestTrustedMLDSAKeyRunway turns make ci red. A binary whose every pinned
// ML-DSA-65 key has expired refuses every release (it can only be
// reinstalled), so the next key must ship in a release, signed by the
// current one, long before that day.
const MLDSARunway = 180 * 24 * time.Hour

// The rotation path: once trusted_keys.txt pins ML-DSA-65 keys, the latest
// not_after is at least MLDSARunway away, so updaters have half a year to
// fetch a release that pins the next key.
func TestTrustedMLDSAKeyRunway(t *testing.T) {
	if err := mldsaRunway(TrustedKeys(), time.Now()); err != nil {
		t.Fatal(err)
	}
	// The check bites: a key 179 days from its not_after.
	pq := testMLDSAKey(t, 1).PublicKey()
	soon := []Key{{MLDSA: pq, NotAfter: testNow.Add(MLDSARunway - 24*time.Hour)}}
	if err := mldsaRunway(soon, testNow); err == nil {
		t.Fatal("mldsaRunway accepted a key inside the runway")
	}
	if err := mldsaRunway(append(soon, Key{MLDSA: pq, NotAfter: testNow.AddDate(2, 0, 0)}), testNow); err != nil {
		t.Fatalf("next key pinned: %v", err)
	}
}

// mldsaRunway fails when keys pin ML-DSA-65 keys and the last of them
// expires within MLDSARunway of now.
func mldsaRunway(keys []Key, now time.Time) error {
	var last time.Time
	for _, k := range keys {
		if k.MLDSA != nil && k.NotAfter.After(last) {
			last = k.NotAfter
		}
	}
	if last.IsZero() || last.Sub(now) >= MLDSARunway {
		return nil
	}
	return fmt.Errorf("the last ML-DSA-65 release key expires after %s: pin the next key (the operator's scripts/release-key-mldsa.sh new) in trusted_keys.txt here, in the operator's copy and in install.sh, and release it while the current key still signs", last.Format(time.DateOnly))
}
