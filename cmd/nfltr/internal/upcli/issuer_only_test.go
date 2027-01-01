// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
)

// In package upcli_test: orgclitest imports orgcli, which imports upcli.

// nfltr up with no -c and no ./nfltr.yaml serves the organisation issuer
// this machine holds (nfltr org init) and nothing else; without an issuer,
// or with a -c file that is not there, it refuses naming why. A file
// with no services stays refused either way ("no services", "nothing").
func TestLoadNoFileServesTheIssuer(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Chdir(t.TempDir())
	_, issuerOnly, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{})
	if err == nil || issuerOnly || !strings.Contains(err.Error(), "no organisation issuer") || !strings.Contains(err.Error(), "nfltr org init") {
		t.Fatalf("no issuer: issuer-only %v, %v", issuerOnly, err)
	}
	orgclitest.WriteOrg(t, transportcli.OrgIssuerDir(), "ops")
	f, issuerOnly, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{})
	if err != nil || !issuerOnly || len(f.Services)+len(f.Connect) != 0 {
		t.Fatalf("with an issuer: issuer-only %v, %+v, %v", issuerOnly, f, err)
	}
	if _, _, err := upcli.LoadForTest("other.yaml", true, upcli.Common{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("-c other.yaml: %v, want not exist", err)
	}
	if err := os.WriteFile("nfltr.yaml", []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ce *upcli.ConfigError
	if _, _, err := upcli.LoadForTest("nfltr.yaml", false, upcli.Common{}); !errors.As(err, &ce) {
		t.Fatalf("services: {} beside an issuer: %v, want a *upcli.ConfigError", err)
	}
}
