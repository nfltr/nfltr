// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orchlocal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/keyfile"
	"github.com/nfltr/nfltr/relaycore/tlsconfig"
)

// The local relay serves TLS and authenticates machine certificates of its
// own machine CA, as every relay does: its data dir (Config.DataDir) holds the CA, its self-signed TLS
// certificate and its machines file, laid out as `nfltr-relay serve
// --data-dir` lays out its own (nfltr-relay's selfhost), and each client
// machine enrols with a single-use code (Enrol) into a config directory of
// its own: NFLTR_CONFIG=<that dir>/nfltr.json is the whole credential.

// The data dir's files (nfltr-relay's selfhost's names).
const (
	machinesFile = "machines"
	caCertFile   = "machine-ca/ca.pem"
	caKeyFile    = "machine-ca/ca.key"
	tlsCertFile  = "tls/cert.pem"
	tlsKeyFile   = "tls/key.pem"
)

// validity of the local relay's CA and TLS certificate.
const validity = 10 * 365 * 24 * time.Hour

// LocalMachineName is the name of the machine the local relay's own clients
// (the TUI, its workers and hubs) share.
const LocalMachineName = "local"

func dataPath(cfg Config, name string) string { return filepath.Join(cfg.DataDir, name) }

// Prepare creates cfg.DataDir (0700), its machine CA and its TLS
// certificate (for loopback and cfg.ExtraListenAddresses) when absent; a
// restart keeps them, so enrolled machines and pins stay valid.
func Prepare(cfg Config) error {
	if cfg.DataDir == "" {
		return errors.New("local relay: no data dir")
	}
	for _, d := range []string{cfg.DataDir, filepath.Dir(dataPath(cfg, caKeyFile)), filepath.Dir(dataPath(cfg, tlsKeyFile))} {
		if err := os.MkdirAll(d, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory: owner only, rwx
			return err
		}
	}
	if _, err := os.Stat(dataPath(cfg, caCertFile)); errors.Is(err, os.ErrNotExist) { // the certificate, written last: a stopped writeCA is made again
		if err := writeCA(dataPath(cfg, caCertFile), dataPath(cfg, caKeyFile)); err != nil {
			return fmt.Errorf("local relay machine CA: %w", err)
		}
	}
	// The machines file exists before the relay starts, as selfhost writes
	// it: a relay that finds none serves gRPC with no key store, refusing
	// every certificate the file later holds.
	if _, err := os.Stat(dataPath(cfg, machinesFile)); errors.Is(err, os.ErrNotExist) {
		if err := atomicfile.Write(dataPath(cfg, machinesFile), []byte("# the local relay's machines (orchlocal.Enrol)\n"), 0o600); err != nil {
			return err
		}
	}
	if _, err := os.Stat(dataPath(cfg, tlsCertFile)); errors.Is(err, os.ErrNotExist) {
		certPEM, keyPEM, err := tlsconfig.SelfSignedPEM("nfltr-relay", append([]string{"localhost"}, ListenAddresses(cfg)...), validity)
		if err != nil {
			return err
		}
		if err := atomicfile.Write(dataPath(cfg, tlsKeyFile), keyPEM, 0o600); err != nil {
			return err
		}
		if err := atomicfile.Write(dataPath(cfg, tlsCertFile), certPEM, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// writeCA writes an ECDSA P-256 machine CA (nfltr-relay's selfhost
// EnsureMachineCA's profile).
func writeCA(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "nfltr local relay machine CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validity),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600); err != nil {
		return err
	}
	return atomicfile.Write(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

// CertSHA256 is the pin of the relay's TLS certificate (relaytrust).
func CertSHA256(cfg Config) (string, error) {
	raw, err := os.ReadFile(dataPath(cfg, tlsCertFile)) // #nosec G304 -- the relay's own data dir
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return "", fmt.Errorf("%s holds no certificate", dataPath(cfg, tlsCertFile))
	}
	return relaytrust.Fingerprint(blk.Bytes), nil
}

func keyManager(cfg Config) (*keyfile.KeyManager, error) {
	path, store := dataPath(cfg, machinesFile), keyfile.NewStore()
	if _, err := os.Stat(path); err == nil {
		if store, err = keyfile.Load(path); err != nil {
			return nil, err
		}
	}
	return keyfile.NewKeyManager(path, store, slog.New(slog.NewTextHandler(io.Discard, nil))), nil
}

// savedConfig is the nfltr.json of a local relay machine: the relay's
// address, URL and pin (cliconfig.NfltrConfig's fields).
type savedConfig struct {
	Server          string `json:"server"`
	ProxyURL        string `json:"proxy_url"`
	RelayCertSHA256 string `json:"relay_cert_sha256"`
}

// Enrol makes configDir a machine named name of the running relay cfg
// describes, in account's account (a machine's id or name; "" its own),
// and returns its NFLTR_CONFIG (<configDir>/nfltr.json, naming the
// relay's current address and pin). A machine that already holds a
// certificate of this relay's CA, valid for another hour, keeps it (its
// clients renew it); otherwise the name's old machine is revoked and a new
// one enrols with a single-use code. The relay must be running.
func Enrol(cfg Config, configDir, name, account string) (string, error) {
	pin, err := CertSHA256(cfg)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory: owner only, rwx
		return "", err
	}
	path := filepath.Join(configDir, "nfltr.json")
	data, _ := json.MarshalIndent(savedConfig{Server: ServerAddr(cfg), ProxyURL: ProxyURL(cfg), RelayCertSHA256: pin}, "", "  ")
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return "", err
	}
	if issuedHere(cfg, configDir) {
		return path, nil
	}
	km, err := keyManager(cfg)
	if err != nil {
		return "", err
	}
	for _, r := range km.List() {
		if r.Name == name {
			if err := km.Revoke(r.MachineID); err != nil {
				return "", err
			}
		}
	}
	code, err := km.MintCode(name, account, 10*time.Minute, time.Now())
	if err != nil {
		return "", err
	}
	key, err := machinecert.NewKey()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tr := &http.Transport{TLSClientConfig: relaytrust.WithPin(&tls.Config{MinVersion: tls.VersionTLS12}, pin)}
	c := &machinecert.Client{BaseURL: ProxyURL(cfg), HTTP: &http.Client{Transport: tr}}
	cert, err := c.Enrol(ctx, code, "", name, key)
	if err != nil {
		return "", fmt.Errorf("enrol local machine %s: %w", name, err)
	}
	s := &machinecert.Saved{Cert: *cert, RelayHost: machinecert.RelayHost(ServerAddr(cfg)), BaseURL: ProxyURL(cfg)}
	return path, machinecert.SavePair(configDir, s, key)
}

// issuedHere reports whether configDir holds a certificate of cfg's machine
// CA valid for another hour.
func issuedHere(cfg Config, configDir string) bool {
	s, err := machinecert.Load(configDir)
	if err != nil || time.Until(s.NotAfter) < time.Hour {
		return false
	}
	raw, err := os.ReadFile(dataPath(cfg, caCertFile)) // #nosec G304 -- the relay's own data dir
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return false
	}
	_, err = s.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err == nil
}
