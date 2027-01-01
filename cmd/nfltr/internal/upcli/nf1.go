// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
)

// Capability addresses (address: true, nfltr serve --address): a service's address and
// its Ed25519 key live in one owner-only file beside the config,
// nf1/<agent>.<service>.key (line 1 the address, line 2 the key's seed),
// so a restart serves the same address. The secret is never on argv, in
// the environment or in a file others can read; a new address (the old
// one revoked) is a new file (nfltr serve --new-address).

// AddressPath is the address file of agent's service.
func AddressPath(agent, service string) string {
	return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "nf1", agent+"."+service+".key")
}

// LoadOrMintAddress is the listener of agent's service at relay: the
// stored address, or a new one (minted) when there is none or the stored
// one names another relay. A stored address with no registration proof
// (minted before rids were bound to keys) is refused: relays refuse its
// declaration (a hard cut).
func LoadOrMintAddress(relay, agent, service string) (l *nf1.Listener, minted bool, err error) {
	path := AddressPath(agent, service)
	addr, key, err := readAddress(path)
	switch {
	case err == nil && addr.Relay == relay:
		if l, err = nf1.NewListener(addr, key); err == nil && l.RegistrationProof() == nil {
			l, err = nil, fmt.Errorf("%s holds an address minted before nfltr bound addresses to their key, which relays no longer serve: "+
				"serve it with --new-address (nfltr serve %s --agent %s --address --new-address ..., or for nfltr up: nfltr serve %[2]s --agent %[3]s --show-address --new-address, then restart it); its clients need the new address", path, service, agent)
		}
		return l, false, err
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, false, err
	}
	l, key, err = nf1.Mint(relay)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		return nil, false, err
	}
	data := l.Address().String() + "\n" + base64.StdEncoding.EncodeToString(key.Seed()) + "\n"
	if err := atomicfile.Write(path, []byte(data), 0o600); err != nil {
		return nil, false, err
	}
	return l, true, nil
}

// StoredAddress is the address agent's service was last served under.
func StoredAddress(agent, service string) (string, error) {
	a, _, err := readAddress(AddressPath(agent, service))
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s/%s has no address yet: serve it with --address", agent, service)
	}
	return a.String(), err
}

// NewAddress replaces agent's service's stored address with a new one at
// the same relay and returns it: the old one stops working once nothing
// serves it (a running nfltr up serves it until it restarts).
func NewAddress(agent, service string) (string, error) {
	path := AddressPath(agent, service)
	old, _, err := readAddress(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s/%s has no address yet: serve it with --address", agent, service)
	}
	if err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	l, _, err := LoadOrMintAddress(old.Relay, agent, service)
	if err != nil {
		return "", err
	}
	return l.Address().String(), nil
}

// readAddress reads an address file; one others can read is refused.
func readAddress(path string) (capaddr.Address, ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return capaddr.Address{}, nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return capaddr.Address{}, nil, fmt.Errorf("%s holds a capability address and is readable by others (mode %04o): chmod 600 %s, or delete it for a new address", path, fi.Mode().Perm(), path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- this machine's own address file
	if err != nil {
		return capaddr.Address{}, nil, err
	}
	lines := bytes.Fields(b)
	bad := fmt.Errorf("%s: not an address file (delete it for a new address)", path)
	if len(lines) != 2 {
		return capaddr.Address{}, nil, bad
	}
	a, err := capaddr.Parse(string(lines[0]))
	seed, serr := base64.StdEncoding.DecodeString(string(lines[1]))
	if err != nil || serr != nil || len(seed) != ed25519.SeedSize {
		return capaddr.Address{}, nil, bad
	}
	return a, ed25519.NewKeyFromSeed(seed), nil
}

// serveAddresses gives each address: true service its listener at the
// identity's relay. The returned announce prints an address once, when it
// is minted, or writes its --address-file: call it once the relay
// accepted the services, so a dial with it finds them (as nfltr-pipe
// listen prints only after nfnet.Listen registered; r96 TestToolParity
// dialled a printed address 2 ms before its agent registered).
func serveAddresses(agent string, services []Service, cfg *tunnelcli.Config, w io.Writer) (func() error, error) {
	var later []func() error
	for i, s := range services {
		if !s.Address {
			continue
		}
		relay, err := AddressRelay(cfg)
		if err != nil {
			return nil, err
		}
		l, minted, err := LoadOrMintAddress(relay, agent, s.Name)
		if err != nil {
			return nil, fmt.Errorf("service %s: address: %w", s.Name, err)
		}
		if !tunnelcli.HasCredential(cfg) { // no account: direct only, its relay signalling (nf1-anon)
			if l, err = l.WithAnonymous(); err != nil {
				return nil, fmt.Errorf("service %s: address: %w", s.Name, err)
			}
		}
		cfg.Services[i].NF1 = l
		later = append(later, func() error {
			switch {
			case s.AddressFile != "":
				if err := WriteAddressFile(s.AddressFile, l.Address().String()); err != nil {
					return fmt.Errorf("service %s: --address-file: %w", s.Name, err)
				}
				fmt.Fprintf(w, "Address of %s/%s written to %s (mode 0600; anyone who has it can open the service; keep it secret)\n", agent, s.Name, s.AddressFile)
			case minted:
				fmt.Fprintf(w, "Address of %s/%s (anyone who has it can open the service; keep it secret):\n%s\n", agent, s.Name, l.Address())
			}
			return nil
		})
	}
	return func() error {
		for _, f := range later {
			if err := f(); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

// WriteAddressFile writes addr to path owner-only (0600 from creation,
// replaced atomically): never readable by others, unlike a shell's > file.
func WriteAddressFile(path, addr string) error {
	return atomicfile.Write(path, []byte(addr+"\n"), 0o600)
}

// AddressRelay is the relay an address names, R: the host (and port,
// unless HTTPS's 443) of the relay's HTTP address, where clients open
// sessions.
func AddressRelay(cfg *tunnelcli.Config) (string, error) {
	base := tunnelcli.DefaultHTTPBase(cfg)
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the relay's HTTP address %q names no host (--http-addr)", base)
	}
	return strings.TrimSuffix(u.Host, ":443"), nil
}
