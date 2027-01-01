// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"

	"github.com/nfltr/nfltr/relay/client/relaytrust"

	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
)

// TestTCPConnectCertificateMatrix dials a loopback relay per certificate
// kind with tcp-connect's relay TLS config (the data connection's).
// Unpinned bad certificates are refused (connectcli's errorEvent names the
// --cert-sha256 that trusts them); --cert-sha256 accepts exactly its certificate. tcp-connect has no CA
// option: "CA trusted" sets the test CA as the system roots would.
func TestTCPConnectCertificateMatrix(t *testing.T) {
	set := relaytrusttest.New(t)
	for _, k := range set.Kinds {
		srv := relaytrusttest.Serve(t, k.Cert)
		addr := relaytrusttest.Addr(srv)
		fp := relaytrust.Fingerprint(k.Cert.Leaf.Raw)
		modes := []struct {
			name   string
			pin    string
			roots  bool
			accept bool
			hint   string
		}{
			{"untrusted", "", false, false, ""},
			{"CA trusted", "", true, !k.Bad, ""},
			{"--cert-sha256", fp, false, true, ""},
			{"--cert-sha256 SHA256: form", "SHA256:" + strings.ToUpper(colonHex(fp)), false, true, ""},
			{"other --cert-sha256", "SHA256:" + strings.Repeat("AB:", 31) + "AB", true, false, "--cert-sha256 is"},
		}
		for _, m := range modes {
			cfg := relayTLSConfig(addr, m.pin)
			if m.roots {
				cfg.RootCAs = set.CA
			}
			// The data connection's TLS (dialData).
			raw, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(raw, cfg)
			err = tc.Handshake()
			_ = tc.Close()
			check(t, k.Name, m.name, err, m.accept, m.hint)

		}
	}
}

// TestPinIsCheckedOnAResumedSession: a session that TLS resumes runs no
// VerifyPeerCertificate; the pin is checked all the same.
func TestPinIsCheckedOnAResumedSession(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	addr, cache := srv.Listener.Addr().String(), tls.NewLRUClientSessionCache(1)
	dial := func(pin string) (resumed bool, err error) {
		cfg := relayTLSConfig(addr, pin)
		cfg.ClientSessionCache = cache
		c, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			return false, err
		}
		defer c.Close() //nolint:errcheck
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			return false, err
		}
		_, err = io.ReadAll(c) // the session ticket comes with the answer
		return c.ConnectionState().DidResume, err
	}
	pin := relaytrust.Fingerprint(srv.Certificate().Raw)
	if _, err := dial(pin); err != nil {
		t.Fatal(err)
	}
	if resumed, err := dial(pin); err != nil || !resumed {
		t.Fatalf("resumed %v, %v: want the session resumed", resumed, err)
	}
	if _, err := dial(strings.Repeat("ab", 32)); err == nil || !strings.Contains(err.Error(), "--cert-sha256 is") {
		t.Errorf("another pin on a resumed session: %v, want it refused", err)
	}
}

func check(t *testing.T, kind, mode string, err error, accept bool, hint string) {
	t.Helper()
	if (err == nil) != accept {
		t.Errorf("%s / %s: err=%v, want accepted=%v", kind, mode, err, accept)
		return
	}
	if err != nil && hint != "" && !strings.Contains(err.Error(), hint) {
		t.Errorf("%s / %s: refusal %q does not say %q", kind, mode, err, hint)
	}
	t.Logf("%-18s %-24s accepted=%v %v", kind, mode, err == nil, err)
}

// colonHex is hex as "ab:cd:...".
func colonHex(h string) string {
	parts := make([]string, 0, len(h)/2)
	for i := 0; i+1 < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// TestTCPConnectUsesSavedRelayPin: without --cert-sha256, tcp-connect trusts
// the relay pin saved by nfltr login --relay --cert-sha256 (exported in
// relaytrust.PinEnv by nfltr's main), in the form nfltr relay serve prints
// it.
func TestTCPConnectUsesSavedRelayPin(t *testing.T) {
	set := relaytrusttest.New(t)
	cert := set.Kinds[2].Cert // self-signed
	srv := relaytrusttest.Serve(t, cert)
	addr := relaytrusttest.Addr(srv)
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(cert.Leaf.Raw))

	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, relayTLSConfig(addr, ""))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("the saved pin refused: %v", err)
	}
	_ = tc.Close()

	t.Setenv(relaytrust.PinEnv, strings.Repeat("ab", 32))
	raw, err = net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc = tls.Client(raw, relayTLSConfig(addr, ""))
	if err := tc.Handshake(); err == nil {
		t.Fatal("another saved pin accepted the relay's self-signed certificate")
	}
	_ = tc.Close()
}

// TestTCPConnectRefusesMalformedPin: --cert-sha256 goes through the one pin
// parser and a malformed value fails before anything is dialed.
func TestTCPConnectRefusesMalformedPin(t *testing.T) {
	machinetest.Enrolled(t, "127.0.0.1")
	if _, err := ParseTCPConnectArgs([]string{"agent/ssh", "--cert-sha256", "SHA256:AB:CD"}, io.Discard); err == nil {
		t.Fatal("a malformed --cert-sha256 was accepted")
	}
}
