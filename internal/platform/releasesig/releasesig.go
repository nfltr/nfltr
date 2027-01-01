// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package releasesig signs release files with Ed25519 and verifies a
// release's signed manifest.
//
// A signed file ships with two signatures by the same key:
//
//   - <file>.sig: the raw 64-byte Ed25519 signature, checked by
//     `nfltr update` and by `openssl pkeyutl -verify -rawin` (OpenSSL 3);
//   - <file>.sshsig: an OpenSSH SSHSIG signature (namespace
//     "nfltr-release"), checked by `ssh-keygen -Y verify`, which macOS and
//     most Linux hosts have.
//
// `nfltr update` reads <base>/<component>/manifest.json (a copy of the
// latest version's <base>/<component>/<version>/manifest.json): its
// signature binds the component, the version and each file's name,
// platform and SHA-256, so an older signed release cannot pose as the
// latest unnoticed and a file cannot move to another platform's name.
//
// The trusted public keys are trusted_keys.txt, one per line as
// "ssh-ed25519 <ssh key> <SubjectPublicKeyInfo base64> [not_after=YYYY-MM-DD]"
// or "ml-dsa-65 <SubjectPublicKeyInfo base64> not_after=YYYY-MM-DD",
// so install.sh can carry the same lines verbatim. A key with not_after is
// trusted through that UTC day only; an ML-DSA-65 key always has one, and
// the next ML-DSA-65 key is pinned in a release well before it
// (TestTrustedMLDSAKeyRunway). During a key rotation the file holds
// both keys; a signature by any trusted key verifies.
//
// Once the file lists an ML-DSA-65 (FIPS 204) key, a manifest also needs
// <file>.mldsa.sig, the raw ML-DSA-65 signature (empty context) of the same
// bytes, and is accepted only when both signatures verify: a forger must
// break Ed25519 and ML-DSA. A missing ML-DSA signature is refused, not
// treated as an older release.
package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Namespace is the SSHSIG namespace of release signatures.
const Namespace = "nfltr-release"

// Manifest file names, in <base>/<component>/ (the latest) and in
// <base>/<component>/<version>/.
const (
	ManifestFile       = "manifest.json"
	ManifestSigFile    = ManifestFile + ".sig"
	ManifestSSHSigFile = ManifestFile + ".sshsig"
	// ManifestMLDSASigFile is the raw ML-DSA-65 signature of ManifestFile.
	ManifestMLDSASigFile = ManifestFile + ".mldsa.sig"
)

// Key is a trusted release key: an Ed25519 key (Pub) or an ML-DSA-65 key
// (MLDSA). A zero NotAfter never expires; otherwise the key is trusted
// through the UTC day NotAfter (midnight UTC) names.
type Key struct {
	Pub      ed25519.PublicKey
	MLDSA    *mldsa.PublicKey
	NotAfter time.Time
}

// trustedAt reports whether k may sign at now.
func (k Key) trustedAt(now time.Time) bool {
	return k.NotAfter.IsZero() || now.Before(k.NotAfter.AddDate(0, 0, 1))
}

// Manifest is a release's manifest.json. Unknown fields are refused, so a
// format change is explicit.
type Manifest struct {
	Component string    `json:"component"`
	Version   string    `json:"version"`
	Date      time.Time `json:"date"`
	Files     []File    `json:"files"`
}

// MaxManifestAge is how long after its date (the time it was signed) an
// updater accepts a manifest; ManifestClockSkew is the allowance on top for
// a client clock that runs ahead. The release machine re-signs the latest
// manifest weekly when no release ships, so a manifest older than this is
// a mirror or network freezing its users on an old release (TUF's freeze
// attack).
const (
	MaxManifestAge    = 30 * 24 * time.Hour
	ManifestClockSkew = 24 * time.Hour
)

// Stale reports whether m was signed more than MaxManifestAge plus
// ManifestClockSkew before now. A date in the future is not stale.
func (m Manifest) Stale(now time.Time) bool {
	return now.Sub(m.Date) > MaxManifestAge+ManifestClockSkew
}

// File is one released file. OS and Arch are "" for a file that is not a
// <component>-<os>-<arch>[.exe] binary.
type File struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	SHA256 string `json:"sha256"`
}

//go:embed trusted_keys.txt
var trustedKeysFile string

// spkiPrefix is the DER SubjectPublicKeyInfo header of an Ed25519 key. It
// is 12 bytes, so base64(prefix||key) is base64(prefix) followed by
// base64(key).
var spkiPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// TrustedKeys returns the release keys this build trusts.
func TrustedKeys() []Key {
	keys, err := ParseKeys(trustedKeysFile)
	if err != nil {
		panic("releasesig: trusted_keys.txt: " + err.Error())
	}
	return keys
}

// ParseKeys parses key lines ("#" comments and blank lines skipped). Each
// line's SSH and SPKI forms must name the same key; an optional fourth
// field not_after=YYYY-MM-DD ends its trust after that UTC day.
func ParseKeys(text string) ([]Key, error) {
	var keys []Key
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		var notAfter time.Time
		if n := len(f); n > 1 && strings.HasPrefix(f[n-1], "not_after=") {
			t, err := time.Parse(time.DateOnly, strings.TrimPrefix(f[n-1], "not_after="))
			if err != nil {
				return nil, fmt.Errorf("want not_after=YYYY-MM-DD, got %q in %q", f[n-1], line)
			}
			notAfter, f = t, f[:n-1]
		}
		if len(f) == 2 && f[0] == MLDSAKeyType {
			if notAfter.IsZero() {
				return nil, fmt.Errorf("an ML-DSA-65 key needs not_after=YYYY-MM-DD (the next key is pinned before it): %.80q", line)
			}
			pub, err := parseMLDSA(f[1])
			if err != nil {
				return nil, fmt.Errorf("%w in %.80q", err, line)
			}
			keys = append(keys, Key{MLDSA: pub, NotAfter: notAfter})
			continue
		}
		if len(f) != 3 || f[0] != "ssh-ed25519" {
			return nil, fmt.Errorf("want \"ssh-ed25519 <ssh key> <spki> [not_after=YYYY-MM-DD]\" or \"ml-dsa-65 <spki> not_after=YYYY-MM-DD\", got %.80q", line)
		}
		der, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil || len(der) != len(spkiPrefix)+ed25519.PublicKeySize || !bytes.HasPrefix(der, spkiPrefix) {
			return nil, fmt.Errorf("bad Ed25519 SubjectPublicKeyInfo in %q", line)
		}
		pub := ed25519.PublicKey(der[len(spkiPrefix):])
		if KeyLine(pub) != strings.Join(f, " ") {
			return nil, fmt.Errorf("SSH and SPKI forms name different keys in %q", line)
		}
		keys = append(keys, Key{Pub: pub, NotAfter: notAfter})
	}
	if len(keys) == 0 {
		return nil, errors.New("no keys")
	}
	return keys, nil
}

// KeyLine formats pub as a trusted_keys.txt / install.sh line.
func KeyLine(pub ed25519.PublicKey) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(sshPublicKey(pub)) + " " +
		base64.StdEncoding.EncodeToString(append(append([]byte{}, spkiPrefix...), pub...))
}

// MLDSAKeyType is the first field of an ML-DSA-65 key line.
const MLDSAKeyType = "ml-dsa-65"

// parseMLDSA decodes a base64 SubjectPublicKeyInfo that must hold an
// ML-DSA-65 key.
func parseMLDSA(b64 string) (*mldsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("bad ML-DSA-65 SubjectPublicKeyInfo base64")
	}
	k, err := x509.ParsePKIXPublicKey(der)
	pub, ok := k.(*mldsa.PublicKey)
	if err != nil || !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("not an ML-DSA-65 SubjectPublicKeyInfo")
	}
	return pub, nil
}

// MLDSAKeyLine formats pub as a trusted_keys.txt / install.sh line.
func MLDSAKeyLine(pub *mldsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic("releasesig: " + err.Error())
	}
	return MLDSAKeyType + " " + base64.StdEncoding.EncodeToString(der)
}

// MLDSAFingerprint is "SHA256:" and the unpadded base64 SHA-256 of pub's
// SubjectPublicKeyInfo.
func MLDSAFingerprint(pub *mldsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic("releasesig: " + err.Error())
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Fingerprint is the OpenSSH SHA256 fingerprint of pub (as `ssh-keygen -l` prints it).
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(sshPublicKey(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Sign returns the raw and the SSHSIG signature of msg by the key whose
// 32-byte seed is seed.
func Sign(seed, msg []byte) (raw, sshsig []byte, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("signing key: want a %d-byte Ed25519 seed, got %d bytes", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	raw = ed25519.Sign(priv, msg)

	blob := []byte(sshsigMagic)
	blob = binary.BigEndian.AppendUint32(blob, 1) // SIG_VERSION
	blob = appendString(blob, sshPublicKey(pub))
	blob = appendString(blob, []byte(Namespace))
	blob = appendString(blob, nil) // reserved
	blob = appendString(blob, []byte("sha512"))
	blob = appendString(blob, appendString(appendString(nil, []byte("ssh-ed25519")), ed25519.Sign(priv, sshsigSignedData(msg))))
	return raw, armor(blob), nil
}

// RequiresMLDSA reports whether keys pin an ML-DSA-65 key, so a manifest
// needs its ML-DSA-65 signature too.
func RequiresMLDSA(keys []Key) bool {
	for _, k := range keys {
		if k.MLDSA != nil {
			return true
		}
	}
	return false
}

// VerifyManifest checks the raw Ed25519 signature sig of manifest body
// against the keys trusted at now and, when keys pin an ML-DSA-65 key
// (RequiresMLDSA), the raw ML-DSA-65 signature mldsaSig too, and parses
// it. Both must verify; a signature by a key past its not_after is
// refused with an error naming the expiry.
func VerifyManifest(keys []Key, now time.Time, body, sig, mldsaSig []byte) (Manifest, error) {
	if len(sig) != ed25519.SignatureSize {
		return Manifest{}, fmt.Errorf("signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	signer := -1
	for i, k := range keys {
		if k.Pub != nil && ed25519.Verify(k.Pub, body, sig) {
			signer = i
			break
		}
	}
	if signer < 0 {
		return Manifest{}, errors.New("signature does not match any trusted release key")
	}
	if k := keys[signer]; !k.trustedAt(now) {
		return Manifest{}, fmt.Errorf("signed by release key %s, which expired after %s (UTC)", Fingerprint(k.Pub), k.NotAfter.Format(time.DateOnly))
	}
	if err := verifyMLDSA(keys, now, body, mldsaSig); err != nil {
		return Manifest{}, err
	}
	return parseManifest(body)
}

// verifyMLDSA checks the ML-DSA-65 signature of body when keys pin an
// ML-DSA-65 key; with none pinned it is not consulted.
func verifyMLDSA(keys []Key, now time.Time, body, sig []byte) error {
	if !RequiresMLDSA(keys) {
		return nil
	}
	if len(sig) == 0 {
		return errors.New("no ML-DSA-65 signature (" + ManifestMLDSASigFile + "); this build requires it")
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("ML-DSA-65 signature is %d bytes, want %d", len(sig), mldsa.MLDSA65SignatureSize)
	}
	for _, k := range keys {
		if k.MLDSA == nil || mldsa.Verify(k.MLDSA, body, sig, nil) != nil {
			continue
		}
		if !k.trustedAt(now) {
			return fmt.Errorf("signed by ML-DSA-65 release key %s, which expired after %s (UTC)", MLDSAFingerprint(k.MLDSA), k.NotAfter.Format(time.DateOnly))
		}
		return nil
	}
	return errors.New("ML-DSA-65 signature does not match any trusted release key")
}

// parseManifest decodes exactly one manifest object with known fields only.
func parseManifest(body []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if dec.More() {
		return Manifest{}, errors.New("manifest: data after the object")
	}
	if m.Component == "" || m.Version == "" {
		return Manifest{}, errors.New("manifest: no component or version")
	}
	for _, f := range m.Files {
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size || f.SHA256 != strings.ToLower(f.SHA256) {
			return Manifest{}, fmt.Errorf("manifest: %s: sha256 %q is not 64 lowercase hex digits", f.Name, f.SHA256)
		}
	}
	return m, nil
}

// sshPublicKey is pub in SSH wire form (key lines, fingerprints, SSHSIG).
// allow:wrapper
func sshPublicKey(pub ed25519.PublicKey) []byte {
	return appendString(appendString(nil, []byte("ssh-ed25519")), pub)
}

// sshsigMagic starts an SSHSIG blob and its signed data.
const sshsigMagic = "SSHSIG"

// sshsigSignedData is what an SSHSIG signature signs (PROTOCOL.sshsig).
func sshsigSignedData(msg []byte) []byte {
	h := sha512.Sum512(msg)
	d := []byte(sshsigMagic)
	d = appendString(d, []byte(Namespace))
	d = appendString(d, nil)
	d = appendString(d, []byte("sha512"))
	return appendString(d, h[:])
}

// appendString appends s as an SSH wire "string" (uint32 length, bytes).
// allow:wrapper
func appendString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

func armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var out bytes.Buffer
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return out.Bytes()
}
