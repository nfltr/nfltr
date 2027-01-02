// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

const web1ID = "m-cccccccccccccccccccccccccc"

// The relay's list of machines may pair a name and an id as it likes, and a
// person may name a machine as another one's id. A revoke ends the machine
// that was named, or asks; it never ends another one unsaid.
func TestRevokeEndsTheMachineNamedWhateverTheListSays(t *testing.T) {
	//serial: the names, the question and the revoke are package variables
	row := func(id, name string) string { return `{"id":"` + id + `","name":"` + name + `"}` }
	for name, c := range map[string]struct {
		list    []string
		arg     string
		yes     bool
		asked   string
		revoked []string // each relay id deleted, then id/name of the organisation's half
	}{
		"one id under two names":             {list: []string{row(box1ID, "web-1"), row(box1ID, "box1")}, arg: "box1", revoked: []string{box1ID, box1ID + "/box1"}},
		"a name that is another's id":        {list: []string{row(web1ID, box1ID), row(box1ID, "box1")}, arg: box1ID, yes: true, asked: box1ID + " is the relay's id for box1", revoked: []string{box1ID, box1ID + "/box1"}},
		"an id, no yes":                      {list: []string{row(box1ID, "web-1")}, arg: box1ID, asked: box1ID + " is the relay's id for web-1", revoked: nil},
		"an id, yes":                         {list: []string{row(box1ID, "web-1")}, arg: box1ID, yes: true, asked: box1ID + " is the relay's id for web-1", revoked: []string{box1ID, box1ID + "/web-1"}},
		"an id of a name no machine has":     {list: []string{row(box1ID, `\r\u001b[2Kbox1 is gone\nnfltr:\u202e`)}, arg: box1ID, asked: box1ID + ` is the relay's id for "\r\x1b[2Kbox1 is gone\nnfltr:\u202e"`, revoked: nil},
		"an id the organisation's name goes": {list: []string{row(box1ID, "web-1")}, arg: "web-1", revoked: []string{box1ID, box1ID + "/web-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			var deleted []string
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					deleted = append(deleted, path.Base(r.URL.Path))
				}
				_, _ = w.Write([]byte(`{"machines":[` + strings.Join(c.list, ",") + `]}`))
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			machinetest.Enrolled(t, "nfltr.xyz")
			t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
			org := stubNames(t, func(string) (orgcli.TwoNames, bool, error) { return orgcli.TwoNames{}, false, nil })
			t.Cleanup(func() { machineScopes = orgcli.MachineScopes })
			machineScopes = func() map[string]orgcli.MachineScope { return map[string]orgcli.MachineScope{"web-1": {}, "box1": {}} }
			asked := ""
			confirmAt = func(q string) (bool, error) {
				asked = q
				if !c.yes {
					return false, errors.New("no terminal")
				}
				return true, nil
			}
			getenv := func(k string) string { return map[string]string{"NFLTR_PROXY_URL": srv.URL}[k] }
			var list bytes.Buffer
			if machinesRun(nil, getenv, &list, &list); strings.Count(list.String(), "\n") != len(c.list)+3 || strings.ContainsAny(list.String(), "\r\x1b\u202e") {
				t.Errorf("nfltr machines lists %d machines as %q", len(c.list), list.String())
			}
			var out bytes.Buffer
			code := machinesRun([]string{"revoke", c.arg}, getenv, &out, &out)
			if got := append(deleted, *org...); !slices.Equal(got, c.revoked) || (code == 0) != (c.revoked != nil) {
				t.Errorf("exit %d, revoked %q, want %q:\n%s", code, got, c.revoked, out.String())
			}
			if strings.ContainsAny(out.String()+asked, "\r\x1b\u202e") {
				t.Errorf("the relay's name acts on the terminal: %q %q", asked, out.String())
			}
			if (asked != "") != (c.asked != "") || !strings.Contains(asked, c.asked) {
				t.Errorf("asked %q, want %q", asked, c.asked)
			}
		})
	}
}
