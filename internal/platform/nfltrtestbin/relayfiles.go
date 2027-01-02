// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/tlsconfig"
)

// The released nfltr-relay's interface the tests rely on (nfltr-relay's
// selfhost and relayserver; nfltr links neither).
const (
	// AdminCodeFile is the single-use admin enrol code a self-hosted
	// relay writes into its data dir on its first start.
	AdminCodeFile = "admin-enrol-code"
	// PortsFileEnv names the file a relay started with --from-env writes
	// its bound ports to.
	PortsFileEnv = "NFLTR_RELAY_PORTS_FILE"
)

// SelfSigned writes a self-signed certificate for localhost and 127.0.0.1
// into dir/tls/{cert,key}.pem (a relay data dir's layout) and returns the
// two paths.
func SelfSigned(t testing.TB, dir string) (certFile, keyFile string) {
	t.Helper()
	certPEM, keyPEM, err := tlsconfig.SelfSignedPEM("nfltr-relay", []string{"localhost", "127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(dir, "tls")
	certFile, keyFile = filepath.Join(tlsDir, "cert.pem"), filepath.Join(tlsDir, "key.pem")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// CertPin is the relaytrust pin of the certificate a relay serving dataDir
// serves (dataDir/tls/cert.pem).
func CertPin(t testing.TB, dataDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "tls", "cert.pem")) // #nosec G304 -- the data dir of a relay the test started
	block, _ := pem.Decode(raw)
	if err != nil || block == nil {
		t.Fatalf("relay certificate %s/tls/cert.pem: %v", dataDir, err)
	}
	return relaytrust.Fingerprint(block.Bytes)
}
