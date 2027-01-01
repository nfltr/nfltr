// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// An admin machine holding a certificate presents it on the Fleet API
// and sends no key; machines add with no organisation here prints a relay
// code for the name in --group, which nfltr join and nfltr login
// --code-file read.
func TestFleetByMachineCertificate(t *testing.T) {
	var got []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "" {
			http.Error(w, "a key was sent beside the certificate", http.StatusBadRequest)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !strings.HasSuffix(r.TLS.PeerCertificates[0].URIs[0].String(), machinetest.MachineID) {
			http.Error(w, "no machine certificate", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.URL.Path+" "+strings.TrimSpace(string(body)))
		switch r.URL.Path {
		case machineCodesPath:
			_, _ = w.Write([]byte(`{"code":"enr_one"}`))
		default:
			_, _ = w.Write([]byte(`{"machines":[{"id":"m-x","group":"canary","name":"c1"}]}`))
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	machinetest.Enrolled(t, "nfltr.xyz")
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	env := map[string]string{"NFLTR_PROXY_URL": srv.URL}
	getenv := func(k string) string { return env[k] }
	run := func(f func([]string, func(string) string, io.Writer, io.Writer) int, args ...string) (string, int) {
		var out bytes.Buffer
		code := f(args, getenv, &out, &out)
		return out.String(), code
	}
	if out, code := run(machinesRun); code != 0 || !strings.Contains(out, "c1") {
		t.Fatalf("list: %d %s", code, out)
	}
	var out, errb bytes.Buffer
	code := machinesRun([]string{"add", "build", "--group", "release"}, getenv, &out, &errb)
	m, err := orgcli.ParseMachineCode(out.Bytes())
	if code != 0 || err != nil || m.Code != "enr_one" || m.Join != nil {
		t.Fatalf("add: %d %q %+v %v: %s", code, out.String(), m, err, errb.String())
	}
	if len(got) != 2 || !strings.Contains(got[1], `"name":"build"`) || !strings.Contains(got[1], `"group":"release"`) {
		t.Fatalf("requests %q", got)
	}
	for _, args := range [][]string{{"add"}, {"add", "a", "b"}} {
		if _, code := run(machinesRun, args...); code != 2 {
			t.Fatalf("%v: %d, want 2", args, code)
		}
	}
}
