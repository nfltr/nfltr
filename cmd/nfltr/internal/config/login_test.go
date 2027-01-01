// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// callbackFrom plays the relay: it reads the callback and state the CLI put
// in the sign-up URL and redirects the "browser" there with chain/state.
func callbackFrom(t *testing.T, signup string, state func(string) string, chain string) func(string) error {
	return func(target string) error {
		u, err := url.Parse(target)
		if err != nil {
			t.Errorf("sign-up URL: %v", err)
			return nil
		}
		cb, err := url.Parse(u.Query().Get("callback"))
		if err != nil || cb.Hostname() != "127.0.0.1" {
			t.Errorf("callback %q must be on 127.0.0.1", u.Query().Get("callback"))
			return nil
		}
		if !strings.HasPrefix(target, signup+"?") {
			t.Errorf("sign-up URL %q does not start with %q", target, signup)
		}
		q := cb.Query()
		q.Set("state", state(u.Query().Get("state")))
		q.Set("chain", chain)
		if n := u.Query().Get("name"); n != "" {
			q.Set("machine_id", "m-"+n)
		} else {
			q.Set("machine_id", "acct-1")
		}
		cb.RawQuery = q.Encode()
		go func() {
			resp, err := http.Get(cb.String())
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
}

func TestBrowserLoginRejectsAMismatchedState(t *testing.T) {
	open := callbackFrom(t, "https://relay.test/cli-signup", func(string) string { return "forged" }, "stolen-chain")
	res, err := browserLogin("https://relay.test/cli-signup", "", nil, 10*time.Second, open, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("err = %v, want a state mismatch", err)
	}
	if res.chain != "" {
		t.Fatalf("chain %q returned despite a forged state", res.chain)
	}
}

// --machine names the machine to enrol (sent as ?name); a name the relay
// would refuse is refused here, before the browser.
func TestConfigLoginNamesTheMachine(t *testing.T) {
	configTestSetup(t)
	var name string
	orig := loginOpenBrowser
	loginOpenBrowser = func(target string) error {
		u, _ := url.Parse(target)
		name = u.Query().Get("name")
		return nil // no callback: the login times out
	}
	t.Cleanup(func() { loginOpenBrowser = orig })
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--machine", "Build_01"}); rc != 2 || !strings.Contains(stderr, "machine name") {
		t.Fatalf("a bad name: rc %d %s", rc, stderr)
	}
	if name != "" {
		t.Fatal("a refused name reached the browser")
	}
	_, _, _ = captureConfigCmd(t, []string{"login", "--machine", "build-01", "--timeout", "1s"})
	if name != "build-01" {
		t.Fatalf("sign-up URL name = %q, want build-01", name)
	}
}

// The terminal names the key the browser's confirmation page shows
// (nfltr-relay's /cli-signup/confirm): SHA256: and
// the unpadded base64 of the SHA-256 of the CSR's SubjectPublicKeyInfo.
func TestBrowserLoginPrintsTheKeyFingerprint(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(spki)
	var out strings.Builder
	_, _ = browserLogin("https://relay.test/cli-signup", "", csr, 10*time.Millisecond, nil, &out)
	if want := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); !strings.Contains(out.String(), want) {
		t.Fatalf("login printed %q, want the fingerprint %s", out.String(), want)
	}
}

// login takes no code on the command line, which other users of
// the machine can read: --code is gone, --code-file stays.
func TestLoginTakesNoCodeOnTheCommandLine(t *testing.T) {
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--code", "enr_x"}); rc == 0 || !strings.Contains(stderr, "flag provided but not defined: -code") {
		t.Fatalf("login --code: exit %d %s", rc, stderr)
	}
}

// login --token (a group enrolment token) is gone: one line names the
// single-use code that replaces it, exit 2. --machine names a machine
// that signs in in the browser only: a code or an OIDC token carries
// its name.
func TestLoginTakesNoGroupToken(t *testing.T) {
	for _, args := range [][]string{{"login", "--token", "-", "--machine", "x"}, {"login", "--token=f"}} {
		_, stderr, rc := captureConfigCmd(t, args)
		if s := strings.TrimSpace(stderr); rc != 2 || strings.Count(s, "\n") != 0 || !strings.Contains(s, "nfltr machines add") || !strings.Contains(s, "nfltr login --code-file") {
			t.Fatalf("%v: exit %d %q", args, rc, stderr)
		}
	}
	for _, args := range [][]string{{"login", "--code-file", "-", "--machine", "x"}, {"login", "--oidc-token", "f", "--machine", "x"}} {
		if _, stderr, rc := captureConfigCmd(t, args); rc != 2 || !strings.Contains(stderr, "--machine") {
			t.Fatalf("%v: exit %d %q", args, rc, stderr)
		}
	}
}
