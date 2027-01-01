// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// footgunRelay is an accounts service listing this machine (box1, admin)
// and another admin machine; it counts the DELETEs it takes.
func footgunRelay(t *testing.T) (getenv func(string) string, deletes *int) {
	t.Helper()
	deletes = new(int)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			*deletes++
		}
		_, _ = w.Write([]byte(`{"machines":[{"id":"` + machinetest.MachineID + `","name":"box1","group":"default","admin":true},{"id":"m-b","name":"b","admin":true}]}`))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	machinetest.Enrolled(t, "nfltr.xyz")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	return func(k string) string { return map[string]string{"NFLTR_PROXY_URL": srv.URL}[k] }, deletes
}

// nfltr machines revoke of this machine itself, by name or id, is refused
// before anything is revoked (on the issuer's machine it
// revoked its own organisation certificate and grants, unasked); the
// refusal names nfltr logout.
func TestMachinesRevokeRefusesSelf(t *testing.T) {
	for _, name := range []string{"box1", machinetest.MachineID} {
		t.Run(name, func(t *testing.T) {
			getenv, deletes := footgunRelay(t)
			var out bytes.Buffer
			code := machinesRun([]string{"revoke", name}, getenv, &out, &out)
			if code != 1 || *deletes != 0 || !strings.Contains(out.String(), "is this machine") ||
				!strings.Contains(out.String(), "nfltr logout") || !strings.Contains(out.String(), "nothing was revoked") {
				t.Fatalf("revoke %s: exit %d, %d deletes, want 1 and none, naming nfltr logout:\n%s", name, code, *deletes, out.String())
			}
		})
	}
}

// nfltr machines revoke of the machine that holds the organisation's
// issuer is refused before the relay ends its credential, by name, by id
// and where the relay has no machine of it; another machine's is not, nor
// one of which it cannot tell (it says so).
func TestMachinesRevokeRefusesTheIssuersMachine(t *testing.T) {
	//serial: t.Setenv names the config directory, and the checks are package variables
	t.Cleanup(func() { checkRevoke, revokeName = orgcli.CheckRevoke, orgcli.RevokeName })
	revoked := 0
	revokeName = func(string, time.Time) (bool, error) { revoked++; return false, nil }
	checkRevoke = func(id, name string) error {
		if id == "m-b" || name == "gone" {
			return orgcli.HoldsIssuer{Name: name}
		}
		return nil
	}
	for _, name := range []string{"b", "m-b", "gone"} {
		getenv, deletes := footgunRelay(t)
		var out bytes.Buffer
		code := machinesRun([]string{"revoke", name}, getenv, &out, &out)
		if code != 1 || *deletes != 0 || revoked != 0 || !strings.Contains(out.String(), "nfltr org move receive") || !strings.Contains(out.String(), "nothing was revoked") {
			t.Fatalf("revoke %s: exit %d, %d deletes, %d names revoked, want 1 and none, naming nfltr org move:\n%s", name, code, *deletes, revoked, out.String())
		}
	}
	for _, err := range []error{nil, errors.New("the relay holds no status")} {
		checkRevoke = func(string, string) error { return err }
		getenv, deletes := footgunRelay(t)
		var out bytes.Buffer
		code := machinesRun([]string{"revoke", "b"}, getenv, &out, &out)
		if code != 0 || *deletes != 1 || strings.Contains(out.String(), "could not check") != (err != nil) {
			t.Fatalf("revoke of another machine (check: %v): exit %d, %d deletes, want 0 and 1:\n%s", err, code, *deletes, out.String())
		}
	}
}

// On the issuer's machine the refusal names signing out and moving the issuer, never
// revoking it from another machine: a revoked issuer publishes nothing.
func TestMachinesRevokeSelfOnIssuerNamesMove(t *testing.T) {
	//serial: t.Setenv names the config directory
	getenv, deletes := footgunRelay(t)
	orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(machinecli.CertPath()), "org"), "ops")
	var out bytes.Buffer
	code := machinesRun([]string{"revoke", machinetest.MachineID}, getenv, &out, &out)
	if code != 1 || *deletes != 0 || !strings.Contains(out.String(), "nfltr org move receive") ||
		!strings.Contains(out.String(), "nothing was revoked") || strings.Contains(out.String(), "on another machine of the account") {
		t.Fatalf("revoke of the issuer's machine: exit %d, %d deletes, want 1 and none, naming nfltr org move:\n%s", code, *deletes, out.String())
	}
}
