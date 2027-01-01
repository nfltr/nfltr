// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// issuerHere is a computer that runs its organisation, the account's only
// admin machine; relay says what the relay answers.
type issuerHere struct {
	cfg     string
	getenv  func(string) string
	log     []string // what happened, in order
	refuse  int      // the relay's status for the DELETE (0: it takes it)
	list    int      // for the list (0: this machine alone)
	asked   string
	answer  bool
	noTTY   error
	started int
}

func newIssuerHere(t *testing.T) *issuerHere {
	t.Helper()
	h := &issuerHere{answer: true}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			if !signedOut(h.cfg) {
				h.log = append(h.log, "revoke before the move")
			}
			h.log = append(h.log, "revoke")
			if h.refuse != 0 {
				http.Error(w, "no", h.refuse)
			}
		case strings.HasSuffix(r.URL.Path, "/org"):
			_, _ = io.WriteString(w, `{"account":"ann@example.com","org_id":"o"}`)
		case h.list != 0:
			http.Error(w, "no", h.list)
		default:
			_, _ = io.WriteString(w, `{"machines":[{"id":"`+machinetest.MachineID+`","name":"box1","admin":true}]}`)
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	machinetest.Enrolled(t, "nfltr.xyz")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	h.cfg = filepath.Dir(machinecli.CertPath())
	orgclitest.WriteOrg(t, orgissuer.Dir(h.cfg), "ops")
	h.getenv = func(k string) string { return map[string]string{"NFLTR_PROXY_URL": srv.URL}[k] }
	pause, wait, stop, ask := logoutPause, logoutWait, logoutStopService, confirmAt
	t.Cleanup(func() { logoutPause, logoutWait, logoutStopService, confirmAt = pause, wait, stop, ask })
	logoutPause = func() (string, func(), error) {
		h.log = append(h.log, "pause")
		return "/x/up.yaml", func() { h.started++ }, nil
	}
	logoutWait = time.Millisecond
	logoutStopService = func(io.Writer) error { return nil }
	confirmAt = func(q string) (bool, error) { h.asked = q; return h.answer, h.noTTY }
	return h
}

func signedOut(cfg string) bool { k, _ := signedout.Read(cfg); return k != nil }

func (h *issuerHere) logout(yes bool) (int, string) {
	var out bytes.Buffer
	rc := logoutRun(h.getenv, yes, &out, &out)
	return rc, out.String()
}

// The computer that runs its organisation signs out, the account's last admin
// machine too: it asks, stops the service, moves the organisation aside, and
// only then ends the session (spec/identity/SignOut.tla).
func TestLogoutKeepsTheOrganisation(t *testing.T) {
	//serial: package variables and t.Setenv
	h := newIssuerHere(t)
	rc, out := h.logout(false)
	if rc != 0 || h.asked == "" || strings.Join(h.log, ",") != "pause,revoke" {
		t.Fatalf("rc %d, asked %q, did %v\n%s", rc, h.asked, h.log, out)
	}
	for _, want := range []string{"Signing out stops your links and your inbox for others until you sign in again.", "stay on this computer", "nfltr login goes on with it"} {
		if !strings.Contains(out, want) {
			t.Errorf("does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Also in your organisation") {
		t.Errorf("names others where there are none:\n%s", out)
	}
	k, err := signedout.Read(h.cfg)
	if err != nil || k == nil || k.Account != "ann@example.com" || k.Machine != "box1" || k.Relay != "nfltr.xyz" || !k.Service || k.UpFile != "/x/up.yaml" {
		t.Fatalf("kept %+v %v", k, err)
	}
	for _, p := range forgetPaths(h.cfg) {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left", p)
		}
	}
	// Again: nothing is signed in, and it says what lies here.
	if rc, out := h.logout(false); rc != 0 || !strings.Contains(out, "nfltr login") || !signedOut(h.cfg) {
		t.Fatalf("again: %d %s", rc, out)
	}
}

// What keeps it from signing out keeps everything: no answer, a no, a relay
// that is away, a process that still serves, a service that does not stop.
func TestLogoutOfTheIssuerRefusedChangesNothing(t *testing.T) {
	//serial: package variables and t.Setenv
	for name, c := range map[string]struct {
		set  func(t *testing.T, h *issuerHere)
		says string
	}{
		"a no":        {func(_ *testing.T, h *issuerHere) { h.answer = false }, "you are still signed in"},
		"no terminal": {func(_ *testing.T, h *issuerHere) { h.noTTY = errors.New("no terminal") }, "nfltr logout --yes"},
		"relay away":  {func(_ *testing.T, h *issuerHere) { h.list = http.StatusBadGateway }, "nothing was removed"},
		"no pause": {func(_ *testing.T, h *issuerHere) {
			logoutPause = func() (string, func(), error) { return "", nil, errors.New("another program's job") }
		}, "nfltr daemon uninstall"},
		"still served": {func(t *testing.T, h *issuerHere) {
			free, err := orgenrol.HoldServeLock(t.Context(), orgissuer.Dir(h.cfg))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(free)
		}, "still runs your organisation"},
		"two organisations": {func(t *testing.T, h *issuerHere) {
			if err := os.CopyFS(signedout.Dir(h.cfg), os.DirFS(orgissuer.Dir(h.cfg))); err != nil {
				t.Fatal(err)
			}
		}, "nfltr org move"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newIssuerHere(t)
			c.set(t, h)
			rc, out := h.logout(false)
			if rc != 1 || !strings.Contains(out, c.says) || !signedout.ServesIssuer(h.cfg) || !machinecli.HoldsCertificate() || strings.Contains(strings.Join(h.log, ","), "revoke") {
				t.Fatalf("rc %d, did %v\n%s", rc, h.log, out)
			}
			if name == "still served" && h.started != 1 {
				t.Fatal("its service was not started again")
			}
		})
	}
}

// A sign-out that stopped after the move (the relay went away) is finished by
// the next one, without the question; the organisation stays out meanwhile.
func TestLogoutAgainFinishesTheSignOut(t *testing.T) {
	//serial: package variables and t.Setenv
	h := newIssuerHere(t)
	h.refuse = http.StatusBadGateway
	if rc, out := h.logout(true); rc != 1 || h.asked != "" || !strings.Contains(out, "run nfltr logout again") || !signedOut(h.cfg) || !machinecli.HoldsCertificate() {
		t.Fatalf("cut: rc %d, asked %q\n%s", rc, h.asked, out)
	}
	h.refuse = 0
	if rc, out := h.logout(false); rc != 0 || h.asked != "" || !signedOut(h.cfg) || machinecli.HoldsCertificate() {
		t.Fatalf("again: rc %d, asked %q\n%s", rc, h.asked, out)
	}
}

// Who else is in it is named in the question, with what they lose and the
// other way.
func TestLogoutQuestionNamesTheOthers(t *testing.T) {
	t.Parallel()
	q := questionOf([]string{"ann@example.org", "nas"})
	for _, want := range []string{"ann@example.org, nas", "new machines cannot join", "renewals and removals wait", "nfltr org move"} {
		if !strings.Contains(q, want) {
			t.Errorf("does not say %q: %s", want, q)
		}
	}
}
