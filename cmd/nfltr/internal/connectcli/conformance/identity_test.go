// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/internal/platform/sockdir"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// TestRelayIdentityProviders (make smoke-test-relay-oidc): a private relay
// with no database and the mTLS and OIDC identity providers on, a CA and an
// IdP in this process. An agent and a client authenticate with an IdP's
// token (`nfltr up` and `nfltr pipe`, --token-file), another pair with
// client certificates (`nfltr serve` and `nfltr forward`,
// --tls-cert); bytes flow within each pair, neither reaches the other's
// agent nor a machine of the relay theirs, a revoked certificate is
// refused, an expired token is refused.
func TestRelayIdentityProviders(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	dir := sockdir.Make(t)
	ca := newTestCA(t)
	caFile := writeFile(t, dir, "ca.pem", string(ca.PEM()))
	revFile := writeFile(t, dir, "revoked", "")
	idp := idptest.New("alice@example.com")
	t.Cleanup(idp.Close)
	r := startRelay(t, "SECURITY_MTLS_CA_FILE="+caFile, "SECURITY_MTLS_REVOKED_FILE="+revFile,
		"SECURITY_OIDC_ISSUER="+idp.URL, "SECURITY_OIDC_AUDIENCE=smoke")
	r.extra = append(r.extra, noCert(t)) // the identity providers' credentials only, no machine certificate
	ns := oidcProviderName(idp.URL)
	upper := serve(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write([]byte(strings.ToUpper(string(b))))
	})
	dialWith := func(env []string, in string, args ...string) (string, int) {
		var stdout bytes.Buffer
		_, code := finished(t, 60*time.Second, func() *proc { // past its open bound
			cmd := r.dial(args...)
			cmd.Env = append(cmd.Env, env...)
			cmd.Stdin = strings.NewReader(in)
			stdout.Reset()
			cmd.Stdout = &stdout
			return startProc(t, "dial", cmd)
		})
		return stdout.String(), code
	}

	// OIDC: nfltr up's agent and nfltr pipe, each with a token file.
	token := func(claims map[string]any) string {
		claims["aud"], claims["iss"], claims["iat"] = "smoke", idp.URL, time.Now().Unix()
		if _, ok := claims["exp"]; !ok {
			claims["exp"] = time.Now().Add(time.Hour).Unix()
		}
		tok := idp.Token(claims)
		return writeFile(t, dir, "token-"+strconv.FormatInt(time.Now().UnixNano(), 36), tok)
	}
	alice := token(map[string]any{"sub": "alice"})
	cfg := writeFile(t, t.TempDir(), "agent.yaml", "agent: laptop\nservices:\n  upper: { tcp: "+strconv.Itoa(upper.port())+" }\n")
	up := r.nfltr("up", "-c", cfg, "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr(), "--token-file", alice)
	startProc(t, "oidc agent", up).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "laptop/") })
	// A provider's machine has no name: <where> is its machine id, the
	// one the provider derives from the subject it verified (relay-core
	// identity).
	oidcAgent := string(identity.MachineIDOf(identity.Key(ns, "alice")))
	if out, code := dialWith(nil, "hello", "--token-file", alice, oidcAgent+"/upper"); code != 0 || out != "HELLO" {
		t.Fatalf("OIDC client to its agent by its machine id %s: exit %d, %q", oidcAgent, code, out)
	}
	bob := token(map[string]any{"sub": "bob"})
	if _, code := dialWith(nil, "x", "--token-file", bob, oidcAgent+"/upper"); code != connectcli.ExitCodes["not_found"] {
		t.Fatalf("another IdP user reaching alice's agent: exit %d, want not_found", code)
	}
	if _, code := dialWith(r.rig, "x", oidcAgent+"/upper"); code != connectcli.ExitCodes["not_found"] {
		t.Fatalf("a machine of the relay reaching the IdP user's agent: exit %d, want not_found", code)
	}
	expired := token(map[string]any{"sub": "alice", "exp": time.Now().Add(-5 * time.Minute).Unix()})
	if _, code := dialWith(nil, "x", "--token-file", expired, oidcAgent+"/upper"); code != connectcli.ExitCodes["auth"] {
		t.Fatalf("an expired token: exit %d, want auth", code)
	}

	// mTLS: nfltr serve's agent and nfltr forward, each with a
	// client certificate of the same machine (CN build-01).
	cert := func(name string, serial int64) (string, string) {
		return ca.issue(t, dir, name, "build-01", serial)
	}
	agentCrt, agentKey := cert("agent", 100)
	clientCrt, clientKey := cert("client", 101)
	relayCert := filepath.Join(r.dir, "relay", "tls", "cert.pem")
	tcpAgent := r.nfltr("serve", "upper", "--agent", "build", "--forward", "localhost:"+strconv.Itoa(upper.port()),
		"--server", "127.0.0.1:"+strconv.Itoa(r.port), "--tls-cert", agentCrt, "--tls-key", agentKey)
	tcpAgent.Env = append(tcpAgent.Env, "NFLTR_TLS_CA_FILE="+relayCert)
	startProc(t, "mtls agent", tcpAgent).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "build/") })
	mtlsAgent := string(identity.MachineIDOf(identity.Key("mtls", "build-01")))
	client := startProc(t, "mtls client", r.nfltr("forward", mtlsAgent+"/upper", "--server", r.httpAddr(), "--listen", "127.0.0.1:0",
		"--tls-cert", clientCrt, "--tls-key", clientKey, "--log-format", "json"))
	client.waitFor(t, 30*time.Second, func(string) bool { return len(client.events("listening")) == 1 })
	local := client.boundPort(t, "forward")
	roundTrip := func() (string, error) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(local), 5*time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close() //nolint:errcheck
		_ = stalltest.SetDeadline(c, 15*time.Second)
		_, _ = c.Write([]byte("over mtls"))
		_ = c.(*net.TCPConn).CloseWrite()
		b, err := io.ReadAll(c)
		return string(b), err
	}
	if out, err := roundTrip(); out != "OVER MTLS" {
		t.Fatalf("mTLS client to its agent: %q, %v", out, err)
	}
	if _, code := dialWith(r.rig, "x", mtlsAgent+"/upper"); code != connectcli.ExitCodes["not_found"] {
		t.Fatalf("a machine of the relay reaching the certificate's agent: exit %d, want not_found", code)
	}
	if _, code := dialWith(nil, "x", "--token-file", alice, mtlsAgent+"/upper"); code != connectcli.ExitCodes["not_found"] {
		t.Fatalf("the IdP user reaching the certificate's agent: exit %d, want not_found", code)
	}

	// The client's certificate is revoked: its next session is refused.
	if err := os.WriteFile(revFile, []byte(strconv.FormatInt(101, 16)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, func() bool { out, _ := roundTrip(); return out == "" })
	t.Logf("namespaces: oidc machine %s, mtls machine %s", oidcAgent, mtlsAgent)
}

// oidcProviderName is the machine-id namespace the relay's OIDC provider
// gives an issuer's subjects (nfltr-relay's provider/oidc ProviderName: the
// relay's wire-visible derivation, restated here as the client meets it).
func oidcProviderName(issuer string) string {
	h := sha256.Sum256([]byte(issuer))
	return "oidc:" + hex.EncodeToString(h[:6])
}

// testCA is the private CA a relay's mTLS provider trusts
// (SECURITY_MTLS_CA_FILE).
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smoke CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// issue writes a client certificate for cn with serial, and its key, into
// dir as name.crt and name.key.
func (ca *testCA) issue(t *testing.T, dir, name, cn string, serial int64) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = writeFile(t, dir, name+".crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	keyFile = writeFile(t, dir, name+".key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	return certFile, keyFile
}
