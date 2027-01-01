// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// revokeRelay is an accounts service holding box1 (id) that takes its
// DELETE; it returns machinesRun's output and exit status for args.
func revokeRelay(t *testing.T, id string) func(args ...string) (string, int) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"machines":[{"id":"` + id + `","group":"default","name":"box1"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	machinetest.Enrolled(t, "nfltr.xyz")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	getenv := func(k string) string { return map[string]string{"NFLTR_PROXY_URL": srv.URL}[k] }
	return func(args ...string) (string, int) {
		var out bytes.Buffer
		code := machinesRun(args, getenv, &out, &out)
		return out.String(), code
	}
}

// enrolName enrols name in the issuer of dir, its certificates carrying
// relay machine id machineID ("" for none: a joined device).
func enrolName(t *testing.T, dir, name, machineID string) {
	t.Helper()
	s, err := orgissuer.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.MakeToken(name, []string{"ops"}, machineID, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	req, err := orgpki.NewEnrolRequest(tok, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Enrol(req, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// One act (People.tla RevokeOne, RevokedNoLive; mutant revoke-relay-only):
// on the issuer's machine, machines revoke ends the relay credential and
// the machine's organisation name, by its relay machine id or, for a
// joined device, by its name, and prints both and what is out of reach.
func TestMachinesRevokeEndsTheOrganisationCertificate(t *testing.T) {
	for name, machineID := range map[string]string{"by its relay id": "m-bbbbbbbbbbbbbbbbbbbbbbbbbb", "a joined device": ""} {
		t.Run(name, func(t *testing.T) {
			run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
			dir := filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org")
			orgclitest.WriteOrg(t, dir, "ops")
			enrolName(t, dir, "box1", machineID)
			out, code := run("revoke", "box1")
			// The bounds of the revocation, no overclaim (organisations.md#revoke).
			bounds := fmt.Sprintf("within seconds when the relay delivers the CRL, within 10 minutes if it withholds the push, and within 1 hour if it replays an older status (clients before v2.1.104: %d hours)", int(orgpki.CRLLife.Hours()))
			for _, want := range []string{"relay credential: revoked", "organisation certificate box1: revoked", bounds, "grants of box1: revoked", "Out of reach"} {
				if code != 0 || !strings.Contains(out, want) {
					t.Fatalf("exit %d, want %q in:\n%s", code, want, out)
				}
			}
			s, _ := orgissuer.Lock(dir)
			defer s.Unlock()
			crl, err := s.ReadCRL()
			if err != nil || crl == nil {
				t.Fatalf("no CRL written: %v", err)
			}
			if l, _ := x509.ParseRevocationList(crl); len(l.RevokedCertificateEntries) != 1 {
				t.Fatalf("the CRL lists %d certificates, want box1's", len(l.RevokedCertificateEntries))
			}
		})
	}
}

// On a machine in no organisation, the list says the organisation
// certificate is not revoked here, and where it is.
func TestMachinesRevokeAwayFromTheIssuer(t *testing.T) {
	out, code := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")("revoke", "box1")
	if code != 0 || !strings.Contains(out, "relay credential: revoked") || !strings.Contains(out, "on an admin's machine in its organisation") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A name the relay has no machine of (an organisation member enrolled by
// token with no relay machine, or one the relay already removed): on the
// issuer's machine machines revoke still revokes its organisation
// certificate; elsewhere, or for a name the issuer has not, it is the
// relay's "no machine" and exit 1.
func TestMachinesRevokeANameTheRelayHasNot(t *testing.T) {
	for name, machineID := range map[string]string{"enrolled by token": "", "gone from the relay": "m-cccccccccccccccccccccccccc"} {
		t.Run(name, func(t *testing.T) {
			run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
			puts := stubPublish(t, nil) // the status on the relay before it returns (TestJourneyRevokeRefusesAtOnce)
			dir := filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org")
			orgclitest.WriteOrg(t, dir, "ops")
			enrolName(t, dir, "pc-2", machineID)
			out, code := run("revoke", "pc-2")
			for _, want := range []string{"relay credential: no machine \"pc-2\" in this account", "organisation certificate pc-2: revoked", "grants of pc-2: revoked"} {
				if code != 0 || !strings.Contains(out, want) || *puts != 1 {
					t.Fatalf("exit %d, %d status puts, want %q in:\n%s", code, *puts, want, out)
				}
			}
			s, _ := orgissuer.Lock(dir)
			defer s.Unlock()
			crl, err := s.ReadCRL()
			if err != nil || crl == nil {
				t.Fatalf("no CRL written: %v", err)
			}
			if l, _ := x509.ParseRevocationList(crl); len(l.RevokedCertificateEntries) != 1 {
				t.Fatalf("the CRL lists %d certificates, want pc-2's", len(l.RevokedCertificateEntries))
			}
		})
	}
	t.Run("not the issuer's machine", func(t *testing.T) {
		out, code := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")("revoke", "pc-2")
		if code != 1 || !strings.Contains(out, `no machine "pc-2" in this account (nfltr machines lists them)`) {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
	t.Run("a name the issuer has not", func(t *testing.T) {
		run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
		orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org"), "ops")
		out, code := run("revoke", "pc-2")
		if code != 1 || !strings.Contains(out, `no machine "pc-2"`) || !strings.Contains(out, "pc-2 is not a machine of the organisation: nfltr org status lists them") {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	})
}

// Your own relay keeps no machines API (its machines are its key file's:
// nfltr relay machines revoke --data-dir there). On the issuer's machine
// machines revoke still revokes the organisation certificate and names
// the relay's half; elsewhere it is the relay's refusal, exit 1.
func TestMachinesRevokeOnYourOwnRelay(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	machinetest.EnrolledGuard(t)
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{Server: os.Getenv("NFLTR_SERVER")}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	relay := map[string]string{"NFLTR_SERVER": os.Getenv("NFLTR_SERVER"), "NFLTR_PROXY_URL": srv.URL} // the saved relay, as SavedRelayEnv exports it
	getenv := func(k string) string { return relay[k] }
	run := func() (string, int) {
		var out bytes.Buffer
		code := machinesRun([]string{"revoke", "pc-2"}, getenv, &out, &out)
		return out.String(), code
	}
	if out, code := run(); code != 1 || !strings.Contains(out, "no machines API") || !strings.Contains(out, "the organisation's machines: nfltr org status on its issuer's machine") {
		t.Fatalf("away from the issuer: exit %d:\n%s", code, out)
	}
	dir := filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org")
	orgclitest.WriteOrg(t, dir, "ops")
	enrolName(t, dir, "pc-2", "m-cccccccccccccccccccccccccc")
	// The status put fails: the organisation took the revoke, the relay
	// may not have; it says so and names the re-run (exit 1).
	puts := stubPublish(t, errors.New("connection refused"))
	out, code := run()
	if strings.Contains(out, "no machines API") || !strings.Contains(out, "relay credential: ends with the organisation's new status (your own relay keeps no machine list)") {
		t.Fatalf("the relay's half reads as failed:\n%s", out)
	}
	for _, want := range []string{"organisation certificate pc-2: revoked", "its new status did not reach the relay (connection refused), so the relay may still accept pc-2's certificate: run nfltr machines revoke pc-2 again"} {
		if code != 1 || !strings.Contains(out, want) || *puts != 1 {
			t.Fatalf("put refused: exit %d, %d puts, want %q in:\n%s", code, *puts, want, out)
		}
	}
	// A refusal of the organisation's is that alone.
	defer func(f func(string, time.Time) (bool, error)) { revokeName = f }(revokeName)
	real := revokeName
	revokeName = func(string, time.Time) (bool, error) {
		return true, errors.New("this machine holds no power to revoke pc-3")
	}
	if out, code := run(); code != 1 || out != "nfltr machines revoke: this machine holds no power to revoke pc-3\n" {
		t.Fatalf("refused by the organisation: exit %d:\n%s", code, out)
	}
	revokeName = real
	// The re-run puts it again (the revoke itself is nothing to do), exit 0.
	puts = stubPublish(t, nil)
	if out, code := run(); code != 0 || !strings.Contains(out, "nothing to do") || *puts != 1 {
		t.Fatalf("re-run: exit %d, %d puts:\n%s", code, *puts, out)
	}
	// A second organisation in an account that holds another's status
	// (moat row 21): the relay never keeps this one's, so "run again"
	// would never pass. It says the relay does not refuse pc-2 by this
	// organisation's status, that the members refuse it by the CRL, and
	// how the relay would: the organisation's own relay account. Exit 0.
	puts = stubPublish(t, orgcli.OtherOrgOnRelay{Err: errors.New("this account has organisation o-cust: one organisation per account; use another account for a second")})
	out, code = run()
	for _, want := range []string{
		"relay: keeps no status of this organisation (this account has organisation o-cust: one organisation per account; use another account for a second), so it does not refuse pc-2's certificate itself; members refuse it by the CRL within seconds; for the relay to refuse it too, make a new organisation in its own relay account: nfltr org init signed in with that account (docs/guides/org-enrolment.md \"The vendor in its own relay account\")",
	} {
		if code != 0 || !strings.Contains(out, want) || *puts != 1 || strings.Contains(out, "again") {
			t.Fatalf("other organisation on the account: exit %d, %d puts, want %q in:\n%s", code, *puts, want, out)
		}
	}
}

// stubPublish makes publishStatus answer err, counting its calls.
func stubPublish(t *testing.T, err error) *int {
	t.Helper()
	n := new(int)
	t.Cleanup(func() { publishStatus = orgcli.PublishStatus })
	publishStatus = func(time.Time) (bool, error) { *n++; return true, err }
	return n
}

// A machine gone from the account and revoked in the organisation before:
// it says so plainly, exit 0.
func TestMachinesRevokeAlreadyRevokedSaysSo(t *testing.T) {
	run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
	t.Cleanup(func() { revokeName = orgcli.RevokeName })
	revokeName = func(name string, _ time.Time) (bool, error) {
		return true, orgcli.AlreadyRevoked{Name: name, CRL: 7}
	}
	stubAwait(t, nil)
	out, code := run("revoke", "herdr-demo")
	if code != 0 || out != "herdr-demo is already revoked in the organisation (CRL #7); nothing to do\n  relay: holds the issuer's status listing herdr-demo revoked: it refuses herdr-demo's certificate\n" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// The issuer unreachable after the relay took the machine: it says the
// relay credential is revoked and the command that finishes the rest.
func TestMachinesRevokeIssuerUnreachableSaysHowToFinish(t *testing.T) {
	run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
	t.Cleanup(func() { revokeMachine = orgcli.RevokeMachine })
	revokeMachine = func(string, string, time.Time) (string, bool, error) {
		return "", true, errors.New("the organisation's issuer is unreachable")
	}
	out, code := run("revoke", "box1")
	for _, want := range []string{"relay credential: revoked", "the relay credential is revoked, the organisation certificate is not: the organisation's issuer is unreachable; finish with `nfltr machines revoke box1` on this machine"} {
		if code != 1 || !strings.Contains(out, want) {
			t.Fatalf("exit %d, want %q in:\n%s", code, want, out)
		}
	}
}

// stubAwait makes awaitRevoked answer err, counting its calls.
func stubAwait(t *testing.T, err error) *int {
	t.Helper()
	n := new(int)
	t.Cleanup(func() { awaitRevoked = orgcli.AwaitRevoked })
	awaitRevoked = func(string, time.Duration) error { *n++; return err }
	return n
}

// On a member machine whose issuer runs elsewhere:
// the issuer's service puts the status the relay revokes by, so the
// revoke waits until the relay holds it listing the name, and when the
// wait ends first says the relay may still accept the certificate and
// names the re-run, exit 1; never exit 0 before.
func TestMachinesRevokeWaitsForTheIssuerElsewhere(t *testing.T) {
	run := revokeRelay(t, "m-bbbbbbbbbbbbbbbbbbbbbbbbbb")
	t.Cleanup(func() { revokeName = orgcli.RevokeName; publishStatus = orgcli.PublishStatus })
	revokeName = func(string, time.Time) (bool, error) { return true, nil }
	publishStatus = func(time.Time) (bool, error) { return false, nil } // no issuer here
	waits := stubAwait(t, errors.New("the relay's status of the organisation, signed 2026-12-06T13:00:00Z, does not list pc-2 revoked yet"))
	out, code := run("revoke", "pc-2")
	want := "pc-2 is revoked in the organisation, but the relay does not hold the issuer's status listing it yet (the relay's status of the organisation, signed 2026-12-06T13:00:00Z, does not list pc-2 revoked yet), so the relay may still accept pc-2's certificate: run nfltr machines revoke pc-2 again"
	if code != 1 || !strings.Contains(out, want) || *waits != 1 {
		t.Fatalf("wait ended first: exit %d, %d waits, want %q in:\n%s", code, *waits, want, out)
	}
	// A member of a second organisation in an account that holds
	// another's: the relay never keeps this one's status, so
	// no "again"; it says what holds, as the issuer's machine does, exit 0.
	waits = stubAwait(t, orgcli.OtherOrgOnRelay{Err: errors.New("this relay account has organisation o-cust: one organisation per account")})
	out, code = run("revoke", "pc-2")
	want = "relay: keeps no status of this organisation (this relay account has organisation o-cust: one organisation per account), so it does not refuse pc-2's certificate itself; members refuse it by the CRL within seconds; for the relay to refuse it too, make a new organisation in its own relay account: nfltr org init signed in with that account"
	if code != 0 || !strings.Contains(out, want) || *waits != 1 || strings.Contains(out, "again") {
		t.Fatalf("other organisation on the account: exit %d, %d waits, want %q in:\n%s", code, *waits, want, out)
	}
	waits = stubAwait(t, nil)
	if out, code := run("revoke", "pc-2"); code != 0 || *waits != 1 || !strings.Contains(out, "relay: holds the issuer's status listing pc-2 revoked: it refuses pc-2's certificate") {
		t.Fatalf("the relay took it: exit %d, %d waits:\n%s", code, *waits, out)
	}
}

// A machine the relay takes no admin task from (403) still revokes what
// its organisation's member log lets it (relay spec/codescope Remove: its
// person's machines, with the power manage-own), and waits for the
// issuer's status; what the log refuses says both refusals, exit 1.
func TestMachinesRevokeWithoutTheRelaysAdmin(t *testing.T) {
	//serial: the orgcli calls are package variables
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the relay was asked to %s %s: it takes no admin task from this machine", r.Method, r.URL.Path)
		}
		http.Error(w, "admin_required: no", http.StatusForbidden)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	machinetest.EnrolledGuard(t)
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	env := map[string]string{"NFLTR_SERVER": os.Getenv("NFLTR_SERVER"), "NFLTR_PROXY_URL": srv.URL}
	t.Cleanup(func() { revokeName, awaitRevoked = orgcli.RevokeName, orgcli.AwaitRevoked })
	run := func() (string, int) {
		var out bytes.Buffer
		code := machinesRun([]string{"revoke", "pc-2"}, func(k string) string { return env[k] }, &out, &out)
		return out.String(), code
	}
	var asked []string
	var refusal error
	revokeName = func(name string, _ time.Time) (bool, error) { asked = append(asked, name); return true, refusal }
	awaited := 0
	awaitRevoked = func(string, time.Duration) error { awaited++; return nil }
	out, code := run()
	if code != 0 || len(asked) != 1 || asked[0] != "pc-2" || awaited != 1 {
		t.Fatalf("exit %d, asked the log %q, waited %d times:\n%s", code, asked, awaited, out)
	}
	for _, want := range []string{"revoked pc-2:", "relay credential: ends with the organisation's new status", "organisation certificate pc-2: revoked", "listing pc-2 revoked"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in:\n%s", want, out)
		}
	}
	refusal = errors.New("this machine revokes no other machine")
	if out, code := run(); code != 1 || !strings.Contains(out, "may not do admin tasks") || !strings.Contains(out, "this machine revokes no other machine") || awaited != 1 {
		t.Fatalf("refused by the log: exit %d:\n%s", code, out)
	}
	revokeName = func(string, time.Time) (bool, error) { return false, nil } // in no organisation
	if out, code := run(); code != 1 || !strings.Contains(out, "may not do admin tasks") {
		t.Fatalf("in no organisation: exit %d:\n%s", code, out)
	}
}
