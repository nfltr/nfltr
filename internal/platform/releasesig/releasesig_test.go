// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(b byte) ([]byte, ed25519.PublicKey) {
	seed := bytes.Repeat([]byte{b}, ed25519.SeedSize)
	return seed, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

const testManifest = `{"component":"nfltr","version":"v2.1.85","date":"2026-11-28T10:00:00Z","files":[` +
	`{"name":"nfltr-darwin-arm64","os":"darwin","arch":"arm64","sha256":"` + hex64 + `"},` +
	`{"name":"install.sh","os":"","arch":"","sha256":"` + hex64 + `"}]}`

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var testNow = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func TestVerifyManifest(t *testing.T) {
	seed, pub := testKey(1)
	_, other := testKey(2)
	body := []byte(testManifest)
	raw, _, err := Sign(seed, body)
	if err != nil {
		t.Fatal(err)
	}
	m, err := VerifyManifest([]Key{{Pub: pub}}, testNow, body, raw, nil)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if m.Component != "nfltr" || m.Version != "v2.1.85" || len(m.Files) != 2 || m.Files[0] != (File{Name: "nfltr-darwin-arm64", OS: "darwin", Arch: "arm64", SHA256: hex64}) {
		t.Fatalf("manifest = %+v", m)
	}
	// Rotation: either trusted key verifies.
	if _, err := VerifyManifest([]Key{{Pub: other}, {Pub: pub}}, testNow, body, raw, nil); err != nil {
		t.Fatalf("second of two trusted keys: %v", err)
	}
	// A key is trusted through its not_after day (UTC), not after it.
	lastDay := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	if _, err := VerifyManifest([]Key{{Pub: pub, NotAfter: lastDay}}, testNow, body, raw, nil); err != nil {
		t.Fatalf("key on its last day: %v", err)
	}
	_, err = VerifyManifest([]Key{{Pub: pub, NotAfter: lastDay}}, lastDay.AddDate(0, 0, 1), body, raw, nil)
	if err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "2026-11-28") {
		t.Fatalf("expired key: err = %v, want one naming the expiry", err)
	}

	signed := func(s string) ([]byte, []byte) {
		raw, _, err := Sign(seed, []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return []byte(s), raw
	}
	tampered := bytes.Replace(body, []byte("v2.1.85"), []byte("v2.1.86"), 1)
	for name, tc := range map[string]struct {
		keys      []Key
		body, sig []byte
	}{
		"tampered":      {[]Key{{Pub: pub}}, tampered, raw},
		"wrong key":     {[]Key{{Pub: other}}, body, raw},
		"missing sig":   {[]Key{{Pub: pub}}, body, nil},
		"truncated sig": {[]Key{{Pub: pub}}, body, raw[:10]},
		"no keys":       {nil, body, raw},
	} {
		if _, err := VerifyManifest(tc.keys, testNow, tc.body, tc.sig, nil); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// Signed but malformed manifests are refused too.
	for name, s := range map[string]string{
		"unknown field":   strings.Replace(testManifest, `"date"`, `"channel":"beta","date"`, 1),
		"no component":    strings.Replace(testManifest, `"component":"nfltr"`, `"component":""`, 1),
		"no version":      strings.Replace(testManifest, `"version":"v2.1.85"`, `"version":""`, 1),
		"upper-case hash": strings.Replace(testManifest, hex64, strings.ToUpper(hex64), 1),
		"short hash":      strings.Replace(testManifest, hex64, hex64[:10], 1),
		"trailing data":   testManifest + "{}",
		"not json":        "v2.1.85\n",
	} {
		b, sig := signed(s)
		if _, err := VerifyManifest([]Key{{Pub: pub}}, testNow, b, sig, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := Sign(seed[:5], body); err == nil {
		t.Fatal("short seed accepted")
	}
}

func TestTrustedKeysParse(t *testing.T) {
	keys := TrustedKeys()
	if len(keys) == 0 {
		t.Fatal("no trusted release keys")
	}
	_, pub := testKey(3)
	_, other := testKey(4)
	if keys, err := ParseKeys(KeyLine(pub) + "\n"); err != nil || !keys[0].NotAfter.IsZero() || !keys[0].Pub.Equal(pub) {
		t.Fatalf("3-field line: %+v, %v", keys, err)
	}
	keys, err := ParseKeys(KeyLine(pub) + " not_after=2027-03-31\n")
	if err != nil || !keys[0].NotAfter.Equal(time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("not_after line: %+v, %v", keys, err)
	}
	for _, bad := range []string{" not_after=2027-3-31", " not_after=", " expires=2027-03-31", " not_after=2027-03-31 x"} {
		if _, err := ParseKeys(KeyLine(pub) + bad); err == nil {
			t.Errorf("%q accepted", KeyLine(pub)+bad)
		}
	}
	mixed := strings.Fields(KeyLine(pub))[0] + " " + strings.Fields(KeyLine(pub))[1] + " " + strings.Fields(KeyLine(other))[2]
	if _, err := ParseKeys(mixed); err == nil {
		t.Fatal("line whose SSH and SPKI forms differ accepted")
	}
}

// The SSHSIG and the key line verify with the real ssh-keygen and OpenSSL
// tools install.sh uses.
func TestSignaturesVerifyWithSystemTools(t *testing.T) {
	seed, pub := testKey(5)
	_, other := testKey(6)
	sums := []byte("0123  nfltr-darwin-arm64\n")
	raw, sshsig, err := Sign(seed, sums)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sumsPath, sigPath, sshsigPath := write("SHA256SUMS", sums), write("SHA256SUMS.sig", raw), write("SHA256SUMS.sshsig", sshsig)
	line := strings.Fields(KeyLine(pub))
	otherLine := strings.Fields(KeyLine(other))

	t.Run("ssh-keygen", func(t *testing.T) {
		if _, err := exec.LookPath("ssh-keygen"); err != nil {
			t.Skip("ssh-keygen not on PATH")
		}
		verify := func(keyLine []string, msg []byte) error {
			allowed := write("allowed", []byte(Namespace+` namespaces="`+Namespace+`" `+keyLine[0]+" "+keyLine[1]+"\n"))
			cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", Namespace, "-n", Namespace, "-s", sshsigPath)
			cmd.Stdin = bytes.NewReader(msg)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return &exec.ExitError{Stderr: out}
			}
			return nil
		}
		if err := verify(line, sums); err != nil {
			t.Fatalf("ssh-keygen -Y verify rejected the signature: %v", err)
		}
		if verify(otherLine, sums) == nil || verify(line, []byte("tampered")) == nil {
			t.Fatal("ssh-keygen accepted a wrong key or tampered sums")
		}
	})
	t.Run("openssl", func(t *testing.T) {
		pem := write("pub.pem", []byte("-----BEGIN PUBLIC KEY-----\n"+line[2]+"\n-----END PUBLIC KEY-----\n"))
		if exec.Command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-rawin", "-in", sumsPath, "-sigfile", sigPath).Run() != nil {
			t.Skip("openssl on PATH cannot verify Ed25519 (needs OpenSSL 3)")
		}
		tampered := write("tampered", []byte("tampered"))
		if exec.Command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-rawin", "-in", tampered, "-sigfile", sigPath).Run() == nil {
			t.Fatal("openssl accepted tampered sums")
		}
	})
}

// The threat model publishes every release key line this build trusts, and
// each Ed25519 key's SSH fingerprint: a second place to read them besides
// install.sh. A newly pinned key (ML-DSA-65 included) fails this until the
// page lists it.
func TestThreatModelPublishesReleaseKeys(t *testing.T) {
	page, err := os.ReadFile("../../../web/docs/guides/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(trustedKeysFile, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.Contains(string(page), "\n"+line+"\n") {
			t.Errorf("threat-model.md does not list the release key line %q", line)
		}
		if f := strings.Fields(line); f[0] == "ssh-ed25519" {
			blob, err := base64.StdEncoding.DecodeString(f[1])
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(blob)
			if fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); !strings.Contains(string(page), "`"+fp+"`") {
				t.Errorf("threat-model.md does not give the fingerprint %s", fp)
			}
		}
	}
}
