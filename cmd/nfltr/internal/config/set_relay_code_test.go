// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// set-relay --code-file saves the relay and enrols this machine there
// with a certificate (the self-hosted relay's machine CA): the
// relay's self-signed certificate is trusted by the pin given in the same
// command, the code is read from the file, no API key is saved.
func TestConfigSetRelayEnrolsWithACode(t *testing.T) {
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	srv, gotCode := enrolServer(t)
	defer srv.Close()
	t.Setenv(relaytrust.PinEnv, "") // set-relay exports its pin
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte("enr_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host := srv.Listener.Addr().String()
	_, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", codeFile})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%q", rc, stderr)
	}
	if *gotCode != "enr_test" {
		t.Fatalf("relay got code %q", *gotCode)
	}
	cfg := cliconfig.LoadConfig()
	if cfg.Server != host {
		t.Fatalf("saved %+v", cfg)
	}
	if !machinecli.HoldsCertificate() {
		t.Fatal("no machine certificate saved")
	}
	// The code on stdin (--code-file -), as the help shows.
	*gotCode = ""
	in, err := os.Open(codeFile)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close() //nolint:errcheck
	stdin := os.Stdin
	os.Stdin = in
	_, stderr, rc = captureConfigCmd(t, []string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", "-", "--replace"})
	os.Stdin = stdin
	if rc != 0 || *gotCode != "enr_test" {
		t.Fatalf("--code-file -: rc=%d code %q stderr=%q", rc, *gotCode, stderr)
	}
	if _, _, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--proxy-url", srv.URL, "--code-file", codeFile, "-"}); rc == 0 {
		t.Fatal("a stray - (once a key on stdin) was accepted")
	}
}

// enrolServer is a relay's enrol endpoint over a self-signed certificate;
// *code is the code it was last sent.
// enrolServerName is the name the last enrolment at an enrolServer asked
// for ("": none; the relay answers the code's, laptop).
var enrolServerName string

// enrolServerRevoked is the machine id the last revoke at an enrolServer
// named (DELETE of the Fleet API's machine).
var enrolServerRevoked string

// enrolServerRevokeRefused makes an enrolServer refuse a revoke (403, a
// machine that is no admin of the account).
var enrolServerRevokeRefused bool

func enrolServer(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "machine CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	id := identity.NewMachineID()
	gotCode := new(string)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/api/v1/dashboard/machines/"); ok && r.Method == http.MethodDelete {
			if enrolServerRevokeRefused {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			enrolServerRevoked = id
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path != "/api/v1/machines/enrol" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Code string `json:"code"`
			Name string `json:"name"`
			CSR  []byte `json:"csr"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		*gotCode = req.Code
		enrolServerName = req.Name
		if req.Name == "" {
			req.Name = "laptop" // the code's
		}
		csr, err := x509.ParseCertificateRequest(req.CSR)
		if err != nil {
			http.Error(w, "bad_csr", http.StatusBadRequest)
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
			URIs: []*url.URL{{Scheme: "spiffe", Host: "nfltr.xyz", Path: "/m/" + string(id)}}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
		chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		_ = json.NewEncoder(w).Encode(map[string]any{"machine_id": id, "name": req.Name, "group": "", "chain": chain, "not_after": tmpl.NotAfter})
	}))
	return srv, gotCode
}

// A run with the right pin enrols even after an earlier run saved a wrong
// one, which main exported before this command (
// the error asked to pin the fingerprint the user had just pinned).
func TestConfigSetRelayUsesTheGivenPinOverASavedOne(t *testing.T) {
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv(relaytrust.PinEnv, "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	srv, gotCode := enrolServer(t)
	defer srv.Close()
	t.Setenv(relaytrust.PinEnv, strings.Repeat("0", 64)) // what main exports for a saved wrong pin
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte("enr_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host := srv.Listener.Addr().String()
	_, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", codeFile})
	if rc != 0 || *gotCode != "enr_test" {
		t.Fatalf("rc=%d code %q stderr=%q", rc, *gotCode, stderr)
	}
}

// A set-relay --code-file that does not enrol (an empty code file, a
// refused code) saves nothing: the config keeps the relay it named before
// ("Relay ... saved", then
// "the file is empty", left a relay with no certificate for it).
func TestConfigSetRelayThatDoesNotEnrolSavesNothing(t *testing.T) {
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	t.Setenv(relaytrust.PinEnv, "") // set-relay exports its pin
	empty := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refusing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "enrol_refused: the enrolment code is unknown, used up or expired; mint another with nfltr-relay machines code", http.StatusForbidden)
	}))
	defer refusing.Close()
	spent := filepath.Join(t.TempDir(), "spent")
	if err := os.WriteFile(spent, []byte("enr_spent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file string
		srv        *httptest.Server
	}{{"empty code file", empty, refusing}, {"refused code", spent, refusing}} {
		host := tc.srv.Listener.Addr().String()
		out, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--proxy-url", tc.srv.URL, "--cert-sha256", relaytrust.Fingerprint(tc.srv.Certificate().Raw), "--code-file", tc.file})
		if rc == 0 {
			t.Fatalf("%s: rc=0", tc.name)
		}
		if cfg := cliconfig.LoadConfig(); cfg.Server != "" || cfg.ProxyURL != "" || cfg.RelayCertSHA256 != "" {
			t.Errorf("%s: saved %q %q %q (stdout %q stderr %q)", tc.name, cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256, out, stderr)
		}
		if strings.Contains(out, "saved") {
			t.Errorf("%s: said %q", tc.name, out)
		}
		// The relay's sentence, without the client library's prefix and the
		// error code (walk-through 2026-11-20: "machinecert: refused (403):
		// enrol_refused: ..."). The prefix is the command the user
		// ran.
		if tc.file == spent && stderr != "nfltr login --relay: the relay refused the enrolment: the enrolment code is unknown, used up or expired; mint another with nfltr-relay machines code\n" {
			t.Errorf("%s: stderr %q", tc.name, stderr)
		}
	}
}

// The first login at a relay of your own (--relay with --code-file) makes
// the organisation of one at a terminal, as nfltr login does at nfltr.xyz
// (its --help says so): it asks the relay just enrolled at, never the
// default one, whether the account holds one. --no-org makes none and says
// how to make it later (the journey typed nfltr org init by hand).
func TestLoginRelayCodeMakesAnOrganisationOfOne(t *testing.T) {
	srv, _ := enrolServer(t)
	defer srv.Close()
	host := srv.Listener.Addr().String()
	origInter, origInit, origAcct := loginInteractive, loginOrgInit, loginAccountOrg
	t.Cleanup(func() {
		loginInteractive, loginOrgInit, loginAccountOrg = origInter, origInit, origAcct
		machinecli.Forget()
	})
	loginInteractive = func() bool { return true }
	for _, c := range []struct {
		noOrg    bool
		wantInit bool
	}{{wantInit: true}, {noOrg: true}} {
		configTestSetup(t)
		t.Setenv("NFLTR_SERVER", "")
		t.Setenv("NFLTR_PROXY_URL", "")
		t.Setenv(relaytrust.PinEnv, "")
		machinecli.Forget()
		asked := ""
		loginAccountOrg = func() (string, error) { asked = os.Getenv("NFLTR_SERVER"); return "", nil }
		inits := 0
		loginOrgInit = func() int { inits++; return 0 }
		codeFile := filepath.Join(t.TempDir(), "code")
		if err := os.WriteFile(codeFile, []byte("enr_test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", codeFile}
		if c.noOrg {
			args = append(args, "--no-org")
		}
		_, stderr, rc := captureConfigCmd(t, args)
		if rc != 0 || (inits == 1) != c.wantInit || c.wantInit == strings.Contains(stderr, "Make one later with nfltr org init") {
			t.Fatalf("%q: rc %d, %d inits\n%s", args, rc, inits, stderr)
		}
		if c.wantInit && asked != host {
			t.Fatalf("asked relay %q whether the account holds an organisation, want %q", asked, host)
		}
	}
}

// A login on a machine enrolled already links its new enrolment before it
// ends (orgcli.LinkEnrolled), asking the relay it just enrolled at; one the
// relay refused links nothing, and --relay without a code enrols nothing.
func TestLoginAgainLinksTheNewEnrolment(t *testing.T) {
	//serial: the link and the join steps are package variables
	srv, _ := enrolServer(t)
	defer srv.Close()
	host := srv.Listener.Addr().String()
	orig := linkEnrolled
	t.Cleanup(func() { linkEnrolled = orig; machinecli.Forget() })
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv(relaytrust.PinEnv, "")
	machinecli.Forget()
	var asked []string
	var ended error
	linkEnrolled = func(io.Writer, io.Writer) error { asked = append(asked, os.Getenv("NFLTR_SERVER")); return ended }
	codeFile := filepath.Join(t.TempDir(), "code")
	login := func(code string, more ...string) int {
		t.Helper()
		if err := os.WriteFile(codeFile, []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, rc := captureConfigCmd(t, append([]string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", codeFile}, more...))
		return rc
	}
	if rc := login("enr_test\n", "--no-org"); rc != 0 || len(asked) != 0 {
		t.Fatalf("the first login: rc %d, linked at %q (it is in no organisation)", rc, asked)
	}
	if rc := login("\n", "--replace"); rc == 0 || len(asked) != 0 {
		t.Fatalf("a login with an empty code: rc %d, linked at %q", rc, asked)
	}
	if rc := login("enr_test\n", "--replace"); rc != 0 || len(asked) != 1 || asked[0] != host {
		t.Fatalf("the second login: rc %d, linked at %q, want once at %s", rc, asked, host)
	}
	// The relay ended the new enrolment (the certificate here is a removed
	// person's): the login made nothing and says so by its exit.
	ended = errors.New("this machine is enrolled at no relay now (above)")
	if rc := login("enr_test\n", "--replace"); rc != 1 || len(asked) != 2 {
		t.Fatalf("a login whose enrolment ended: rc %d, linked %d times", rc, len(asked))
	}
}

// A relay code says the relay's URL and pin, so --code-file with one needs
// neither flag: the command left out the pin and every request was refused
// as an unknown authority's. A bare code still needs the URL.
func TestLoginRelayTakesURLAndPinFromTheRelayCode(t *testing.T) {
	//serial: t.Setenv of the config, the relay and the pin
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	srv, gotCode := enrolServer(t)
	defer srv.Close()
	t.Setenv(relaytrust.PinEnv, "")
	host, codeFile := srv.Listener.Addr().String(), filepath.Join(t.TempDir(), "code")
	write := func(text string) {
		if err := os.WriteFile(codeFile, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("enr_test")
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--code-file", codeFile}); rc == 0 || !strings.Contains(stderr, "--proxy-url") {
		t.Fatalf("a bare code with no URL: rc=%d stderr=%q", rc, stderr)
	}
	pin := relaytrust.Fingerprint(srv.Certificate().Raw)
	write(orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_test", Relay: host, Proxy: srv.URL, Pin: pin}))
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", host, "--code-file", codeFile}); rc != 0 || *gotCode != "enr_test" {
		t.Fatalf("a relay code: rc=%d code %q stderr=%q", rc, *gotCode, stderr)
	}
	if cfg := cliconfig.LoadConfig(); cfg.Server != host || cfg.ProxyURL != srv.URL || cfg.RelayCertSHA256 != pin {
		t.Fatalf("saved %+v", cfg)
	}
}
