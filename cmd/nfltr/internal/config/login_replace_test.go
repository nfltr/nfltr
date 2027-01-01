// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// A machine holding a good certificate is not enrolled over by accident:
// the new enrolment would be a second machine, leaving the first's
// processes and organisation key behind (spec/identity
// Enrol, mutant login-replaces-working; 2026-11-17: login on the
// operator Mac). --replace does it on purpose. The code is not spent on a
// refusal: the relay is not asked.
func TestLoginRefusesToEnrolOverAGoodCertificate(t *testing.T) {
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	srv, gotCode := enrolServer(t)
	defer srv.Close()
	t.Setenv(relaytrust.PinEnv, "") // set-relay exports its pin
	host := srv.Listener.Addr().String()
	machinecerttest.Save(t, filepath.Dir(machinecli.CertPath()), machinecert.RelayHost(host))
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte("enr_test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relay := []string{"login", "--relay", host, "--proxy-url", srv.URL, "--cert-sha256", relaytrust.Fingerprint(srv.Certificate().Raw), "--code-file", codeFile}
	for _, args := range [][]string{relay, {"login", "--code-file", codeFile}} {
		_, stderr, rc := captureConfigCmd(t, args)
		if rc == 0 || *gotCode != "" || !strings.Contains(stderr, "--replace") || !strings.Contains(stderr, machinecerttest.MachineID) {
			t.Fatalf("%v: rc=%d code sent %q stderr=%q; want a refusal naming the machine and --replace, the relay not asked", args[0], rc, *gotCode, stderr)
		}
	}
	if _, stderr, rc := captureConfigCmd(t, append(relay, "--replace")); rc != 0 || *gotCode != "enr_test" {
		t.Fatalf("--replace: rc=%d code %q stderr=%q", rc, *gotCode, stderr)
	}
}
