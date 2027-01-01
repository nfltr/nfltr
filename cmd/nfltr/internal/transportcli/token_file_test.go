// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// TestTokenFileIsTheCredential: --token-file's token (an identity
// provider's, for the relay's OIDC provider) is the session's credential,
// and a token file others may read is refused.
func TestTokenFileIsTheCredential(t *testing.T) {
	t.Setenv(cliutil.TokenFileEnv, "")
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("idp.jwt.token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cliutil.UseTokenFile(path); err != nil {
		t.Fatal(err)
	}
	cfg := DialConfig("127.0.0.1:1", true, "", nil, nil)
	if cfg.Token != "idp.jwt.token" || cfg.ClientCert != nil {
		t.Fatalf("token %q, client certificate %v: want the token only", cfg.Token, cfg.ClientCert != nil)
	}
	if runtime.GOOS == "windows" {
		return
	}
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("idp.jwt.token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cliutil.UseTokenFile(open); err == nil {
		t.Fatal("a 0644 token file was accepted")
	}
}
