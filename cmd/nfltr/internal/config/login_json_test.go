// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
)

// Each way a sign-in for a program ends short: its code, nothing kept, and
// the address in no other place than its own line.
func TestLoginJSONEnds(t *testing.T) {
	//serial: replaces package variables
	for _, c := range []struct {
		name, state, want string
		timeout           time.Duration
	}{
		{"timeout", "", steps.Timeout, time.Millisecond},
		{"cancelled", "", steps.Cancelled, time.Minute},
		{"another state", "wrong", steps.Refused, time.Minute},
		{"no certificate of ours", "same", steps.Failed, time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			configTestSetup(t)
			inR, inW := io.Pipe()
			orig := loginOpenBrowser
			t.Cleanup(func() { loginOpenBrowser = orig; _ = inW.Close() })
			opened := ""
			loginOpenBrowser = func(u string) error {
				opened = u
				if c.state != "" {
					return callbackFrom(t, loginSignupURL, func(s string) string {
						if c.state == "same" {
							return s
						}
						return c.state
					}, "no chain")(u)
				}
				if c.want == steps.Cancelled {
					_ = inW.Close()
				}
				return nil
			}
			var out, errb bytes.Buffer
			rc := loginJSON("", false, c.timeout, inR, &out, &errb)
			d := json.NewDecoder(&out)
			var first, end steps.Line
			if err := d.Decode(&first); err != nil {
				t.Fatal(err)
			}
			if err := d.Decode(&end); err != nil {
				t.Fatal(err)
			}
			if rc != 1 || first.Step != "browser" || first.URL != opened || !strings.HasPrefix(first.Fingerprint, "SHA256:") || end.Error != c.want {
				t.Fatalf("rc %d, step %q, end %+v, want %s", rc, first.Step, end, c.want)
			}
			if strings.Contains(errb.String()+end.Text, "state=") {
				t.Fatal("the address is in the error")
			}
			if es, _ := os.ReadDir(filepath.Dir(cliconfig.ConfigPath())); len(es) != 0 {
				t.Fatalf("left %v", es)
			}
		})
	}
}

func TestLoginJSONIsTheBrowserSignInAlone(t *testing.T) {
	//serial: replaces package variables
	configTestSetup(t)
	for _, args := range [][]string{{"--relay", "hosted"}, {"--code-file", "-"}, {"--join", "x"}, {"--replace"}, {"--oidc-token", "-"}} {
		if _, stderr, rc := captureConfigCmd(t, append([]string{"login", "--json"}, args...)); rc != 2 || !strings.Contains(stderr, "nothing was changed") {
			t.Errorf("%v: rc %d %s", args, rc, stderr)
		}
	}
}

// A sign-in that ends well keeps the certificate and names the machine; run
// again it is done at once, with no browser.
func TestLoginJSONSignsIn(t *testing.T) {
	//serial: replaces package variables
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "relay.test:443")
	machinecli.Forget()
	open, url, org := loginOpenBrowser, loginSignupURL, loginAccountOrg
	t.Cleanup(func() { loginOpenBrowser, loginSignupURL, loginAccountOrg = open, url, org; machinecli.Forget() })
	loginOpenBrowser, loginSignupURL = certCallback(t, true), "https://relay.test/cli-signup"
	loginAccountOrg = func() (string, error) { return "", nil }
	run := func() []steps.Line {
		t.Helper()
		inR, inW := io.Pipe()
		defer inW.Close()
		var out, errb bytes.Buffer
		if rc := loginJSON("", false, 10*time.Second, inR, &out, &errb); rc != 0 {
			t.Fatalf("rc %d %s", rc, errb.String())
		}
		if s := out.String() + errb.String(); strings.Contains(s, "PRIVATE KEY") || strings.Contains(s, "BEGIN CERTIFICATE") {
			t.Fatal("a secret was printed")
		}
		var ls []steps.Line
		for d := json.NewDecoder(&out); d.More(); {
			var l steps.Line
			if err := d.Decode(&l); err != nil {
				t.Fatal(err)
			}
			ls = append(ls, l)
		}
		return ls
	}
	if ls := run(); len(ls) != 2 || !ls[1].Done || !machinecli.HoldsCertificate() {
		t.Fatalf("%+v", ls)
	}
	loginOpenBrowser = func(string) error { t.Error("opened a browser again"); return nil }
	if ls := run(); len(ls) != 1 || !ls[0].Done {
		t.Fatalf("again: %+v", ls)
	}
}
