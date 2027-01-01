// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// TestServeE2EEDefault: an enrolled machine's service is end to end unless
// --e2ee=false or --address says otherwise; a machine in no organisation
// serves it plain.
func TestServeE2EEDefault(t *testing.T) {
	//serial: sets NFLTR_CONFIG (t.Setenv), where the serve flags look for the organisation
	cfg := filepath.Join(t.TempDir(), "nfltr", "nfltr.json")
	t.Setenv("NFLTR_CONFIG", cfg)
	check := func(want bool, args ...string) {
		t.Helper()
		var v serveFlags
		fs := serveFlagSet(&v)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		explicit := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
		v.defaultE2EE(explicit)
		if v.e2ee != want {
			t.Fatalf("%v: e2ee %v, want %v", args, v.e2ee, want)
		}
	}
	check(false) // no organisation: plain
	dir := orgmachine.Dir(filepath.Dir(cfg))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgmachine.CertFile), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(true)
	check(false, "--e2ee=false")
	check(false, "--address")
	check(true, "--e2ee")
}
