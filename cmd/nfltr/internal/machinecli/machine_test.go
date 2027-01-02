// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
)

// testRelay is the accounts service's machine routes: it issues a
// certificate (one URI SAN) for the CSR's key, for life; reissue answers
// refuse when refuse is set.
type testRelay struct {
	t      *testing.T
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	life   time.Duration
	mu     sync.Mutex
	bodies []string
	refuse int
}

func newTestRelay(t *testing.T, life time.Duration) (*testRelay, *httptest.Server) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 48), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	r := &testRelay{t: t, ca: ca, caKey: caKey, life: life}
	return r, httptest.NewServer(r)
}

func (r *testRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.bodies = append(r.bodies, string(b))
	refuse := r.refuse
	r.mu.Unlock()
	var body struct {
		Code, Token, Name string
		CSR               []byte
	}
	_ = json.Unmarshal(b, &body)
	switch {
	case req.URL.Path == machinecert.ReissuePath && refuse != 0:
		http.Error(w, "machine_revoked: this machine was revoked; enrol it again", refuse)
		return
	case req.URL.Path == machinecert.EnrolPath && body.Code != "enr_good" && body.Token != "tok_good" && body.Token != testJWT:
		http.Error(w, "enrol_refused: the enrolment code or token is unknown, used up or expired; make a new one in the dashboard", http.StatusForbidden)
		return
	}
	csr, err := x509.ParseCertificateRequest(body.CSR)
	if err != nil {
		http.Error(w, "bad_csr", http.StatusBadRequest)
		return
	}
	u, _ := url.Parse("spiffe://nfltr.xyz/m/m-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Second), NotAfter: now.Add(r.life), URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, r.ca, csr.PublicKey, r.caKey)
	if err != nil {
		r.t.Error(err)
		return
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.ca.Raw}))
	name := body.Name
	if name == "" {
		name = "box1"
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"machine_id": "m-aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": name, "group": "ci", "chain": chain, "not_after": leaf.NotAfter})
}

func setup(t *testing.T, srv *httptest.Server) func(string) string {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	t.Cleanup(Forget)
	env := map[string]string{"NFLTR_PROXY_URL": srv.URL, "NFLTR_SERVER": "relay.example:443"}
	return func(k string) string { return env[k] }
}

// The key is made here, saved 0600, and appears in no output, no request,
// no argument and no environment variable: the relay gets a CSR only.
func TestMachineEnrolNeverPrintsKey(t *testing.T) {
	r, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	envBefore := os.Environ()

	var out bytes.Buffer
	if code := run([]string{"enrol", "--code", "enr_good"}, getenv, strings.NewReader(""), &out, &out); code != 0 {
		t.Fatalf("enrol: %d %s", code, out.String())
	}
	st, err := os.Stat(KeyPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v, want 0600", st, err)
	}
	if st, err := os.Stat(CertPath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("certificate file: %v %v, want 0600", st, err)
	}
	keyPEM, _ := os.ReadFile(KeyPath())
	key, err := machinecert.LoadKey(KeyPath())
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	secrets := []string{string(keyPEM), base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(key.D.Bytes()), key.D.Text(16), "PRIVATE KEY"}

	if code := run([]string{"status"}, getenv, nil, &out, &out); code != 0 || !strings.Contains(out.String(), "m-aaaaaaaaaaaaaaaaaaaaaaaaaa") || !strings.Contains(out.String(), "ci") {
		t.Fatalf("status: %d %s", code, out.String())
	}
	if code := run([]string{"status", "--json"}, getenv, nil, &out, &out); code != 0 {
		t.Fatalf("status --json: %d", code)
	}
	certJSON, _ := os.ReadFile(CertPath())
	seen := append([]string{out.String(), string(certJSON)}, r.bodies...)
	seen = append(seen, os.Environ()...)
	seen = append(seen, os.Args...)
	for _, s := range seen {
		for _, k := range secrets {
			if strings.Contains(s, k) {
				t.Fatalf("the key leaked (%q) into %q", k[:min(len(k), 16)], s[:min(len(s), 80)])
			}
		}
	}
	if !slices.Equal(envBefore, os.Environ()) {
		t.Fatal("enrol changed the environment")
	}
	if !strings.Contains(r.bodies[0], `"csr":"`) {
		t.Fatalf("enrol sent no CSR: %s", r.bodies[0])
	}
}

// A refused code changes nothing on the machine; bad usage is exit 2.
func TestMachineEnrolRefusals(t *testing.T) {
	_, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	var out bytes.Buffer
	if code := run([]string{"enrol", "--code", "enr_spent"}, getenv, nil, &out, &out); code != 1 || !strings.Contains(out.String(), "the relay refused the enrolment: the enrolment code") || strings.Contains(out.String(), "machinecert:") {
		t.Fatalf("a spent code: %d %s", code, out.String())
	}
	if _, err := os.Stat(KeyPath()); !os.IsNotExist(err) {
		t.Fatalf("a refused enrolment saved a key: %v", err)
	}
	for _, args := range [][]string{{"enrol"}, {"enrol", "--token", "-"}, {"enrol", "--code", "c", "--machine", "n"}, {"nope"}} {
		if code := run(args, getenv, strings.NewReader(""), &out, &out); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
}

// testJWT stands for a workload's OIDC token (the relay verifies it).
const testJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmFjbWUifQ.c2lnbmF0dXJl"

// A workload's OIDC token is read from a file or stdin (never argv), sent
// as the enrolment's token with no name (the rule's claim names the
// machine), and never printed; it is the only credential given.
func TestMachineEnrolOIDCToken(t *testing.T) {
	r, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	var out bytes.Buffer
	for _, args := range [][]string{{"enrol", "--oidc-token", "-", "--machine", "x"}, {"enrol", "--oidc-token", "-", "--code", "c"}} {
		if code := run(args, getenv, strings.NewReader(testJWT), &out, &out); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
	if code := run([]string{"enrol", "--oidc-token", "-"}, getenv, strings.NewReader("etok_notajwt"), &out, &out); code != 1 || !strings.Contains(out.String(), "want one JWT") {
		t.Fatalf("not a JWT: %d %s", code, out.String())
	}
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte(testJWT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"enrol", "--oidc-token", f}, getenv, nil, &out, &out); code != 0 || !strings.Contains(out.String(), "enrolled machine") {
		t.Fatalf("enrol: %d %s", code, out.String())
	}
	if strings.Contains(out.String(), testJWT) || strings.Contains(out.String(), "eyJ") {
		t.Fatalf("the token was printed: %s", out.String())
	}
	var body struct{ Token, Name string }
	if err := json.Unmarshal([]byte(r.bodies[len(r.bodies)-1]), &body); err != nil || body.Token != testJWT || body.Name != "" {
		t.Fatalf("sent %+v %v", body, err)
	}
}

// The credential is this relay's only; it presents the newest certificate
// after a renewal. Once the relay refuses it for good it is still the only
// credential (never the API key) and the command's error is ErrRefused.
func TestCredentialRenewsThenRefusedEndsTheCommand(t *testing.T) {
	r, srv := newTestRelay(t, 3*time.Second)
	defer srv.Close()
	getenv := setup(t, srv)
	var out bytes.Buffer
	if code := run([]string{"enrol", "--code", "enr_good"}, getenv, nil, &out, &out); code != 0 {
		t.Fatalf("enrol: %d %s", code, out.String())
	}
	if ForRelay("other.example:443") != nil {
		t.Fatal("a certificate for another relay is presented")
	}
	c := ForRelay("relay.example:443")
	if c == nil || c.MachineID() != "m-aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("credential: %+v", c)
	}
	cfg := c.TLSConfig(&tls.Config{MinVersion: tls.VersionTLS12})
	first, _ := cfg.GetClientCertificate(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.Run(ctx, slog.New(slog.DiscardHandler))
	c.Run(ctx, slog.New(slog.DiscardHandler)) // once per process
	deadline := stalltest.NewDeadline(10 * time.Second)
	for {
		now, _ := cfg.GetClientCertificate(nil)
		if now.Leaf != nil && !now.Leaf.NotAfter.Equal(first.Leaf.NotAfter) {
			break
		}
		if deadline.Passed() {
			t.Fatal("no renewal presented")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s, err := load(); err != nil || s.NotAfter.Equal(first.Leaf.NotAfter) {
		t.Fatalf("the renewal was not saved: %v", err)
	}
	r.mu.Lock()
	r.refuse = http.StatusUnauthorized
	r.mu.Unlock()
	netErr := errors.New("connection reset")
	deadline = stalltest.NewDeadline(20 * time.Second)
	for !errors.Is(c.Refusal(netErr), ErrRefused) {
		if deadline.Passed() {
			t.Fatal("a final renewal refusal is not the command's ErrRefused")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if still, _ := cfg.GetClientCertificate(nil); len(still.Certificate) == 0 {
		t.Fatal("a refused certificate was dropped (the API key would be next)")
	}
}

// Refusal: the relay's typed refusal is ErrRefused (enrol again); a
// network error is not.
func TestRefusalIsTyped(t *testing.T) {
	c := &Credential{}
	noCredential, _ := grpcstatus.New(codes.PermissionDenied, "no credential").WithDetails(&errdetails.ErrorInfo{Reason: relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String()})
	for _, err := range []error{grpcstatus.Error(codes.Unauthenticated, "revoked"), fmt.Errorf("dial: %w", noCredential.Err()), &dataplane.NoUpgradeError{Status: http.StatusUnauthorized}} {
		if got := c.Refusal(err); !errors.Is(got, ErrRefused) || got.Error() != ErrRefused.Error() { // one plain line; For's credentials add the sign-in (TestRefusalNamesTheRelaysSignInOnce)
			t.Errorf("Refusal(%v) = %v, want ErrRefused", err, got)
		}
	}
	// ... and a network error or the relay's policy (an agent name this
	// credential may not use) is not.
	for _, err := range []error{grpcstatus.Error(codes.Unavailable, "down"), errors.New("tls: handshake failure"), &dataplane.NoUpgradeError{Status: http.StatusBadGateway},
		grpcstatus.Error(codes.PermissionDenied, "agent name not allowed for this credential")} {
		if got := c.Refusal(err); errors.Is(got, ErrRefused) {
			t.Errorf("%v made ErrRefused", err)
		}
	}
}

// A login's chain must be for the login's own key: another key's
// certificate is refused and nothing is saved.
func TestLoginRefusesAChainForAnotherKey(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	Forget()
	t.Cleanup(Forget)
	l, err := NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &other.PublicKey, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Save(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "m-x", "box", "default"); err == nil {
		t.Fatal("a chain for another key was saved")
	}
	if _, err := os.Stat(KeyPath()); err == nil {
		t.Fatal("the login's key was saved though its chain was refused")
	}
}

// --code-file keeps the code off argv: read from stdin (-) or a file.
func TestMachineEnrolCodeFile(t *testing.T) {
	_, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	var out bytes.Buffer
	if code := run([]string{"enrol", "--code-file", "-"}, getenv, strings.NewReader("enr_good\n"), &out, &out); code != 0 {
		t.Fatalf("enrol --code-file -: %d %s", code, out.String())
	}
	if !HoldsCertificate() {
		t.Fatal("no certificate saved")
	}
	if code := run([]string{"enrol", "--code-file", "-", "--code", "enr_good"}, getenv, strings.NewReader("enr_good"), &out, &out); code != 2 {
		t.Fatalf("--code with --code-file: %d, want 2", code)
	}
}

// A refused combination says why, not only the usage text (pubcheck
// 2026-11-18: --code-file - --machine X exited 2 with the usage alone).
func TestMachineEnrolSaysWhy(t *testing.T) {
	for _, c := range []struct {
		args []string
		why  string
	}{
		{[]string{"enrol", "--code", "a", "--code-file", "-"}, "one of --code"},
		{[]string{"enrol"}, "one of --code"},
		{[]string{"enrol", "--code", "a", "extra"}, `"extra"`},
	} {
		var out bytes.Buffer
		if code := run(c.args, func(string) string { return "" }, strings.NewReader(""), &out, &out); code != 2 || !strings.Contains(out.String(), c.why) {
			t.Errorf("%q: exit %d, want 2 saying %q\n%s", c.args, code, c.why, out.String())
		}
	}
}

// A join the relay did not answer says that the same code is tried again;
// a refused one never does.
func TestJoinWithTheRelayOffNamesTheSameCode(t *testing.T) {
	//serial: setup sets the environment
	_, srv := newTestRelay(t, time.Hour)
	getenv := setup(t, srv)
	srv.Close()
	var out, errs bytes.Buffer
	if code := EnrolCode("join", "enr_x", "", getenv, &out, &errs); code == 0 || !strings.Contains(errs.String(), "is not running") || !strings.Contains(errs.String(), "Then run nfltr join again with the same code") {
		t.Fatalf("join with the relay off: exit %d %q", code, errs.String())
	}
}

// A spent, unknown or expired code given to nfltr join (a code from nfltr
// machines add) was answered with the relay operator's command (mint
// another with nfltr-relay machines code). nfltr join now names the
// user's: a new code from nfltr machines add, then nfltr join again; a
// login keeps the relay's own words.
func TestJoinSpentCodeNamesMachinesAdd(t *testing.T) {
	_, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	var out, errs bytes.Buffer
	if code := EnrolCode("join", "enr_spent", "", getenv, &out, &errs); code == 0 {
		t.Fatal("a spent code enrolled")
	}
	if got := errs.String(); !strings.Contains(got, "nfltr machines add <name>") || !strings.Contains(got, "nfltr join --code-file -") || strings.Contains(got, "dashboard") || !strings.Contains(got, "nothing was changed") {
		t.Fatalf("join with a spent code: %q, want the new code's command", got)
	}
	errs.Reset()
	if code := EnrolCode("login", "enr_spent", "", getenv, &out, &errs); code == 0 || !strings.Contains(errs.String(), "make a new one in the dashboard") {
		t.Fatalf("login with a spent code: %q, want the relay's words", errs.String())
	}
}

// TestEnrolCodeAsksForName: a relay's code enrols under the name the
// machine asks for; a relay that answers another name (an older
// nfltr-relay) is named on stderr; the relay's refusal of a name names
// the command again with --machine, the code not used.
func TestEnrolCodeAsksForName(t *testing.T) {
	r, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	var out, errs bytes.Buffer
	if code := EnrolCode("join", "enr_good", "laptop", getenv, &out, &errs); code != 0 || !strings.Contains(out.String(), "(laptop)") || errs.Len() != 0 {
		t.Fatalf("enrol as laptop: %d %q %q", code, out.String(), errs.String())
	}
	if last := r.bodies[len(r.bodies)-1]; !strings.Contains(last, `"name":"laptop"`) {
		t.Fatalf("the relay got %s, want the name", last)
	}
	Forget()
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(bytes.Replace(b, []byte(`"name":"laptop"`), []byte(`"name":""`), 1)))
		r.ServeHTTP(w, req) // a relay that ignores the name: the code's (box1)
	}))
	defer old.Close()
	errs.Reset()
	if code := EnrolCode("join", "enr_good", "laptop", setup(t, old), &out, &errs); code != 0 || !strings.Contains(errs.String(), "named this machine box1, not laptop") {
		t.Fatalf("an older relay: %d %q", code, errs.String())
	}
	Forget()
	for _, refusal := range []string{"bad_name: a machine name is 1 to 63 of a-z, 0-9 and '-'; the code is not used", "name_taken: a machine of this account is named \"laptop\"; the code is not used"} {
		refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, refusal, http.StatusConflict) }))
		errs.Reset()
		code := EnrolCode("login --relay", "enr_good", "laptop", setup(t, refuse), &out, &errs)
		refuse.Close()
		if got := errs.String(); code == 0 || !strings.Contains(got, "run nfltr login --relay again with --machine NAME") || !strings.Contains(got, "the code is not used") || HoldsCertificate() {
			t.Fatalf("refusal %q: %d %q", refusal, code, got)
		}
	}
}

// A machine that asks for its host name, which nobody typed, and finds it
// given before enrols under the next number with the same code; any other
// refusal ends it at once, and so does the last number's.
func TestEnrolCodeNumbered(t *testing.T) {
	//serial: its setup names the config directory with t.Setenv
	r, own := newTestRelay(t, 24*time.Hour)
	own.Close()
	var asked []string
	taken := func(string) bool { return false }
	refusal := "name_taken: a machine of this account's organisation had that name; the code is not used"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var q struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(b, &q)
		asked = append(asked, q.Name)
		if taken(q.Name) {
			http.Error(w, refusal, http.StatusConflict)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(b))
		r.ServeHTTP(w, req)
	}))
	defer srv.Close()
	getenv := setup(t, srv)
	var out, errs bytes.Buffer
	taken = func(n string) bool { return n == "ana-laptop" || n == "ana-laptop-2" }
	if code := EnrolCodeNumbered("join", "enr_good", "ana-laptop", getenv, &out, &errs); code != 0 || !strings.Contains(out.String(), "(ana-laptop-3)") ||
		!strings.Contains(errs.String(), "The name ana-laptop was given to a machine before; asking for ana-laptop-2.") {
		t.Fatalf("exit %d, asked %q: %q %q", code, asked, out.String(), errs.String())
	}
	Forget()
	asked, taken = nil, func(string) bool { return true }
	errs.Reset()
	if code := EnrolCodeNumbered("join", "enr_good", strings.Repeat("a", 63), getenv, &out, &errs); code == 0 || len(asked) != nameTries ||
		asked[1] != strings.Repeat("a", 61)+"-2" || !strings.Contains(errs.String(), "run nfltr join again with --machine NAME") {
		t.Fatalf("every name taken: exit %d, asked %q: %q", code, asked, errs.String())
	}
	asked, refusal = nil, "enrol_refused: the enrolment code is unknown, used up or expired"
	if code := EnrolCodeNumbered("join", "enr_good", "ana-laptop", getenv, &out, &errs); code == 0 || len(asked) != 1 {
		t.Fatalf("a refused code: exit %d, asked %q", code, asked)
	}
}
