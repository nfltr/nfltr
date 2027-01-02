// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// machines add prints one machine code on the
// organisation's machine: the relay's code for the name in the account's
// default group, a token in --group (default all), and this machine's own
// relay with its pin; no hex string a person would copy. Off the
// organisation's machine it prints a relay code alone, for the name in
// --group at the relay (the account's default group with none).
func TestMachinesAddPrintsOneCode(t *testing.T) {
	var got []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, strings.TrimSpace(string(body)))
		_, _ = w.Write([]byte(`{"code":"enr_0123456789abcdef0123456789abcdef"}`))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	machinetest.Enrolled(t, "relay.example")
	pin := relaytrust.Fingerprint(srv.Certificate().Raw)
	t.Setenv(relaytrust.PinEnv, pin)
	getenv := func(k string) string {
		return map[string]string{"NFLTR_SERVER": "relay.example:8443", "NFLTR_PROXY_URL": srv.URL}[k]
	}
	run := func(args ...string) (string, string, int) {
		var out, errb bytes.Buffer
		code := machinesRun(append([]string{"add"}, args...), getenv, &out, &errb)
		return out.String(), errb.String(), code
	}
	for i, tc := range [][]string{{"ci-1", "--group", "ci"}, {"ci-2"}} {
		out, errs, code := run(tc...)
		m, err := orgcli.ParseMachineCode([]byte(out))
		if code != 0 || err != nil || m.Code == "" || m.Join != nil || !strings.Contains(errs, "On "+tc[0]+", run nfltr join") {
			t.Fatalf("off the organisation's machine %v: exit %d %q %+v %v: %s", tc, code, out, m, err, errs)
		}
		if want := []string{`{"group":"ci","name":"ci-1"}`, `{"group":"","name":"ci-2"}`}[i]; len(got) != i+1 || got[i] != want {
			t.Fatalf("the relay got %q, want %s last", got, want)
		}
	}
	// Off an organisation the flags of an organisation's code are refused
	// before the relay mints anything.
	if _, errs, code := run("ci-9", "--may", "admin"); code != 1 || len(got) != 2 || !strings.Contains(errs, "this machine is in no organisation, and --may, --uses, --ttl and a name ending in * are an organisation code's: nfltr machines add ci-9 (the relay's code alone); nothing was made") {
		t.Fatalf("--may off an organisation: exit %d, relay requests %q: %s", code, got, errs)
	}
	got = nil
	orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org"), "all", "ops")
	cfgPath := os.Getenv("NFLTR_CONFIG")
	if err := os.WriteFile(cfgPath, []byte(`{"server":"relay.example:8443","proxy_url":"https://relay.example:8444","relay_cert_sha256":"`+pin+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errs, code := run("work-laptop")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(errs, "work-laptop joins group all: it uses and serves what your access rules allow. It has no admin powers; --may admin gives them.\nOn work-laptop, run nfltr join and paste this code. It works once, within 15 minutes.") {
		t.Fatalf("add: exit %d %q %s", code, out, errs)
	}
	if w := regexp.MustCompile(`(?i)certificate|\bCRL\b|issuer|serial|generation`).FindString(errs); w != "" {
		t.Errorf("machines add names %q: %s", w, errs)
	}
	if regexp.MustCompile(`[0-9a-f]{32,}`).MatchString(out) {
		t.Errorf("the code shows a hex string: %q", out)
	}
	m, err := orgcli.ParseMachineCode([]byte(out))
	if err != nil || m.Code != "enr_0123456789abcdef0123456789abcdef" || m.Relay != "relay.example:8443" || m.Proxy != "https://relay.example:8444" || m.Pin != pin {
		t.Fatalf("the code: %+v %v", m, err)
	}
	if len(got) != 1 || got[0] != `{"group":"","name":"work-laptop"}` {
		t.Fatalf("the relay got %q", got)
	}
	if _, errs, code := run("db-2", "--review"); code != 0 || len(got) != 2 {
		t.Fatalf("--review, which an earlier nfltr's callers pass: exit %d, relay requests %q: %s", code, got, errs)
	}
	got = got[:1]
	for _, wide := range [][]string{{"ci-*"}, {"db-3", "--uses", "2"}, {"db-3", "--may", "admin", "--yes"}, {"db-3", "--ttl", "1h"}} {
		if _, errs, code := run(wide...); code != 1 || len(got) != 1 || !strings.Contains(errs, "nothing was made") || !strings.Contains(errs, "nfltr machines add ") {
			t.Fatalf("%v in an organisation that keeps no member log: exit %d, relay requests %q: %s", wide, code, got, errs)
		}
	}
	for _, bad := range [][]string{{"db-3", "--uses", "0"}, {"db-3", "--uses", "1001"}, {"db-3", "--ttl", "721h"}, {"db-3", "--may", "root"}, {"Db_3"}} {
		if _, errs, code := run(bad...); code != 1 || len(got) != 1 || !strings.Contains(errs, "nothing was made") || !strings.Contains(errs, "nfltr machines add ") {
			t.Fatalf("%v: exit %d, relay requests %q: %s", bad, code, got, errs)
		}
	}
	if _, errs, code := run("db-1", "--group", "nope"); code != 1 || len(got) != 1 {
		t.Fatalf("a group outside the organisation's: exit %d, relay requests %q: %s", code, got, errs)
	}
}
