// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// The organisation's code is signed before the relay mints its half: when
// the relay then fails, the code is shown without that half, with one line
// that says so and what the new machine runs. Off an organisation nothing
// was made, and nothing is shown.
func TestMachinesAddShowsTheCodeTheRelayGaveNoHalfOf(t *testing.T) {
	//serial: sets environment variables
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the relay is restarting", http.StatusServiceUnavailable)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	machinetest.Enrolled(t, "relay.example")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	run := func(server string) (string, string, int) {
		var out, errb bytes.Buffer
		code := machinesRun([]string{"add", "work-laptop"}, func(k string) string {
			return map[string]string{"NFLTR_SERVER": server, "NFLTR_PROXY_URL": srv.URL}[k]
		}, &out, &errb)
		return out.String(), errb.String(), code
	}
	if out, errs, code := run("relay.example:8443"); code != 1 || out != "" {
		t.Fatalf("in no organisation: exit %d %q %s", code, out, errs)
	}
	orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org"), "all")
	for _, c := range []struct{ saved, want string }{
		{`{}`, "on work-laptop run nfltr login --join - and paste this code"},
		{`{"server":"relay.example:8443","proxy_url":"https://relay.example:8444"}`, "on the relay run nfltr relay machines code --data-dir <its data dir> --name work-laptop --account " + machinecli.ForRelay("relay.example:8443").MachineID() + ", then on work-laptop nfltr join with the code it prints and nfltr join again with this one"},
	} {
		if err := os.WriteFile(os.Getenv("NFLTR_CONFIG"), []byte(c.saved), 0o600); err != nil {
			t.Fatal(err)
		}
		out, errs, code := run("relay.example:8443")
		m, err := orgcli.ParseMachineCode([]byte(out))
		if code != 1 || err != nil || m.Join == nil || m.Code != "" || orgcli.CheckJoinBundle(m.Join) != nil {
			t.Fatalf("exit %d, the code %q: %+v %v\n%s", code, out, m, err, errs)
		}
		_, l, _ := strings.Cut(errs, "nfltr machines add: ")
		if l = strings.TrimSpace(l); strings.Contains(l, "\n") || !strings.Contains(l, "the relay is restarting") || !strings.Contains(l, c.want) {
			t.Fatalf("want one line saying what the relay did not do and what finishes it (%s):\n%s", c.want, errs)
		}
	}
}

// On a relay of one's own whose admin machine is another one, as a
// customer's on its vendor's relay, add names the relay's whole command, in
// this machine's account: without --account the new machine would start an
// account of its own, which the organisation's code cannot join.
func TestMachinesAddNamesTheRelaysCommand(t *testing.T) {
	//serial: sets environment variables
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden: only this relay's admin machine mints codes", http.StatusForbidden)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	machinetest.Enrolled(t, "relay.example")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org"), "all")
	if err := os.WriteFile(os.Getenv("NFLTR_CONFIG"), []byte(`{"server":"relay.example:8443","proxy_url":"https://relay.example:8444"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := machinesRun([]string{"add", "site-1"}, func(k string) string {
		return map[string]string{"NFLTR_SERVER": "relay.example:8443", "NFLTR_PROXY_URL": srv.URL}[k]
	}, &out, &errb)
	want := "Unless site-1 is enrolled there already, first on the relay run nfltr relay machines code --data-dir <its data dir> --name site-1 --account " + machinecli.ForRelay("relay.example:8443").MachineID() + "; on site-1 run nfltr join with the code it prints, then nfltr join again with the code below"
	if code != 0 || !strings.Contains(errb.String(), want) {
		t.Fatalf("exit %d, want %q:\n%s", code, want, errb.String())
	}
}
