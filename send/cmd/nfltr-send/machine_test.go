// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
)

// enrol writes machine.json and machine.key into dir as `nfltr config
// login` saves them, for relay host; it returns the key's certificate.
func enrol(t *testing.T, dir, host string) *machinecert.Cert {
	t.Helper()
	key, err := machinecert.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := machinecert.SaveKey(filepath.Join(dir, "machine.key"), key); err != nil {
		t.Fatal(err)
	}
	c := certFor(t, key.Public())
	c.MachineID, c.Name, c.Group = "m1", "laptop", "default"
	b, _ := json.Marshal(savedCert{Cert: *c, RelayHost: host, BaseURL: "https://" + host})
	if err := os.WriteFile(filepath.Join(dir, "machine.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

func certFor(t *testing.T, pub any) *machinecert.Cert {
	t.Helper()
	ca, _ := machinecert.NewKey()
	nb := time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: nb, NotAfter: nb.Add(24 * time.Hour)},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, pub, ca)
	if err != nil {
		t.Fatal(err)
	}
	c, err := machinecert.ParseCert(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// skipKeyFileOnWindows: machinecert.LoadKey refuses a key file group or
// others may read, and Windows reports every writable file as 0666.
func skipKeyFileOnWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relay client machinecert.LoadKey's owner-only check reads Windows file modes as 0666")
	}
}

// The default credential is the one `nfltr config login` left beside the
// nfltr config file ($NFLTR_CONFIG, else ~/.config/nfltr/nfltr.json).
func TestMachinePathDefaultsToNfltrConfig(t *testing.T) {
	//serial: t.Setenv: $NFLTR_CONFIG, $HOME, $USERPROFILE
	dir := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "nfltr.json"))
	if got, want := machinePath(""), filepath.Join(dir, "machine.json"); got != want {
		t.Fatalf("machinePath = %q, want %q", got, want)
	}
	if got := machinePath("/x/m.json"); got != "/x/m.json" {
		t.Fatalf("--machine-credential not taken: %q", got)
	}
	t.Setenv("NFLTR_CONFIG", "")
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if got, want := machinePath(""), filepath.Join(dir, ".config", "nfltr", "machine.json"); got != want {
		t.Fatalf("machinePath = %q, want %q", got, want)
	}
}

// No machine certificate: a typed error naming `nfltr config login`,
// whatever API key the environment holds (there is no API key path); send
// then serves with no account (here at no relay: exit 5, unreachable), unless the
// missing certificate is one --machine-credential named (exit 1).
func TestNoMachineCredential(t *testing.T) {
	//serial: t.Setenv: $NFLTR_CONFIG, $NFLTR_API_KEY, $NFLTR_SEND_RELAY
	dir := t.TempDir()
	t.Setenv("NFLTR_CONFIG", filepath.Join(dir, "nfltr.json"))
	t.Setenv("NFLTR_API_KEY", "k")
	t.Setenv("NFLTR_SEND_RELAY", "127.0.0.1:1") // never a real relay
	_, err := loadMachine(machinePath(""))
	if !errors.Is(err, errNoMachine) || !strings.Contains(err.Error(), "nfltr config login") {
		t.Fatalf("loadMachine = %v, want errNoMachine naming nfltr config login", err)
	}
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stalltest.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if code := sendCmd(ctx, []string{f}); code != 5 {
		t.Fatalf("send without a machine certificate, at no relay, exited %d, want 5", code)
	}
	if code := sendCmd(ctx, []string{"--machine-credential", filepath.Join(dir, "machine.json"), f}); code != 1 {
		t.Fatalf("send --machine-credential <missing> exited %d, want 1", code)
	}
	if code := sendCmd(ctx, []string{"--api-key-file", f, f}); code != 1 {
		t.Fatalf("send --api-key-file exited %d, want 1 (no such flag)", code)
	}
}

// The certificate is presented as the TLS client certificate, and a
// renewal is kept in machine.json (0600) and presented from then on.
func TestMachineCredentialPresentsAndKeepsRenewals(t *testing.T) {
	t.Parallel()
	skipKeyFileOnWindows(t)
	dir := t.TempDir()
	c := enrol(t, dir, "relay.example")
	m, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m.cert(); got == nil || !got.Leaf.Equal(c.Leaf) {
		t.Fatal("the loaded certificate is not presented")
	}
	next := certFor(t, m.key.Public())
	next.MachineID = "m1"
	if err := m.save(next); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.cert(); !got.Leaf.Equal(next.Leaf) {
		t.Fatal("the renewed certificate is not presented")
	}
	again, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !again.saved.Leaf.Equal(next.Leaf) || again.saved.RelayHost != "relay.example" || again.saved.BaseURL != "https://relay.example" {
		t.Fatalf("machine.json after renewal: %+v", again.saved)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "machine.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("machine.json mode %o, want 0600", fi.Mode().Perm())
	}
}

// A certificate is for the relay it was issued by: serving on another is
// refused before connecting, naming both.
func TestMachineCredentialIsForItsRelay(t *testing.T) {
	t.Parallel()
	skipKeyFileOnWindows(t)
	dir := t.TempDir()
	enrol(t, dir, "relay.example")
	m, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"relay.example:443", "relay.example"} {
		if err := m.forRelay(ok); err != nil {
			t.Errorf("relay %s: %v", ok, err)
		}
	}
	if err := m.forRelay("other.example:443"); err == nil || !strings.Contains(err.Error(), "relay.example") {
		t.Errorf("another relay: %v, want refused naming the certificate's relay", err)
	}
}

// A machine enrolled when the default relay was grpc.nfltr.xyz:443 keeps
// relay_host "grpc.nfltr.xyz"; its certificate is still the hosted relay's,
// which serves every connection on nfltr.xyz:443 (relay client machinecert
// renames it on load).
func TestMachineCredentialOfTheOldDefaultRelayIsTheHostedRelays(t *testing.T) {
	t.Parallel()
	skipKeyFileOnWindows(t)
	dir := t.TempDir()
	enrol(t, dir, "grpc.nfltr.xyz")
	m, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.forRelay(hostedRelay); err != nil {
		t.Errorf("relay %s: %v", hostedRelay, err)
	}
}

// The address names its relay as relays' nf1.hosts and nfltr up do: the
// HTTPS port 443 left out (the relay checks the registration proof against
// that name, and refused "nfltr.xyz:443").
func TestAddressNamesTheRelayWithoutPort443(t *testing.T) {
	t.Parallel()
	for relay, want := range map[string]string{"relay.example:443": "relay.example", "relay.example:8444": "relay.example:8444"} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		c := addCommon(fs, true)
		if err := fs.Parse([]string{"--relay", relay}); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := c.config()
		if err != nil || cfg.Relay != want {
			t.Errorf("--relay %s: address relay %q (%v), want %q", relay, cfg.Relay, err, want)
		}
	}
}

// A renewal reaches a relay whose self-signed certificate is pinned
// (--cert-sha256, else $NFLTR_RELAY_CERT_SHA256, else the saved relay's),
// as the sessions do; without the pin it is refused (
// renewals used Go's default transport, which trusts no pin).
func TestMachineRenewalHonoursThePin(t *testing.T) {
	//serial: t.Setenv (the relay pin variable) and relaytrust.CloseIdleConnections, which closes every test's pooled relay connections
	skipKeyFileOnWindows(t)
	t.Setenv(relaytrust.PinEnv, "")
	dir := t.TempDir()
	enrol(t, dir, "relay.example")
	m, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	var self relaytrusttest.Kind
	for _, k := range relaytrusttest.New(t).Kinds {
		if k.Name == "self-signed" {
			self = k
		}
	}
	m.saved.BaseURL = "https://" + relaytrusttest.Addr(relaytrusttest.Serve(t, self.Cert))
	defer relaytrust.CloseIdleConnections()
	for _, pin := range []string{relaytrust.Fingerprint(self.Cert.Leaf.Raw), ""} {
		m.pin = pin
		_, err := m.client().Renew(context.Background(), &m.saved.Cert, m.key)
		// The server answers 200 with no body: an error about the answer
		// means the renewal reached it.
		if reached := err != nil && strings.Contains(err.Error(), "machinecert: the answer"); reached != (pin != "") {
			t.Errorf("pin %q: reached the relay %v: %v", pin, reached, err)
		}
	}
}

// A renewed machine.json is durable before it is
// presented: the temp file fsynced, renamed, its directory fsynced. A
// failed directory sync is returned and the old certificate is still
// presented (the renewal loop retries).
func TestMachineRenewalIsDurableBeforeUse(t *testing.T) {
	t.Parallel()
	skipKeyFileOnWindows(t)
	dir := t.TempDir()
	c := enrol(t, dir, "relay.example")
	m, err := loadMachine(filepath.Join(dir, "machine.json"))
	if err != nil {
		t.Fatal(err)
	}
	next := certFor(t, m.key.Public())
	failed := errors.New("dir fsync failed")
	var synced []string
	if err := m.saveWith(next, func(d string) error { synced = append(synced, d); return failed }); !errors.Is(err, failed) {
		t.Fatalf("save with a failed directory sync: %v, want it returned", err)
	}
	if got, _ := m.cert(); !got.Leaf.Equal(c.Leaf) {
		t.Fatal("presented a renewal not yet durable")
	}
	if err := m.saveWith(next, func(d string) error { synced = append(synced, d); return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.cert(); !got.Leaf.Equal(next.Leaf) {
		t.Fatal("the durable renewal is not presented")
	}
	if len(synced) != 2 || synced[0] != dir || synced[1] != dir {
		t.Fatalf("directory syncs %v, want [%s %s]", synced, dir, dir)
	}
}
