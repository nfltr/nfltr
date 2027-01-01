// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// The seams of resume; tests replace them.
var (
	loginOwns = func(k *signedout.Kept, host string) (account string, mine bool, err error) {
		c, err := fleetapi.New(os.Getenv)
		if err != nil {
			return "", false, err
		}
		return k.Owns(c, host)
	}
	loginUndo = func() error {
		_, err := fleetcli.UndoEnrol(os.Getenv)
		if err != nil && fleetcli.Forget(io.Discard, os.Stderr) != 0 { // the relay keeps it; this computer does not
			return fmt.Errorf("%w; run nfltr logout", err)
		}
		return err
	}
	loginService = func(upFile string, w io.Writer) error {
		return agentsvc.InstallOn(upFile, func(p string) error { _, err := upcli.Load(p, upcli.Common{}); return err }, w)
	}
)

func cfgDir() string { return filepath.Dir(cliconfig.ConfigPath()) }

// resume is what every sign-in does before it says that it is done, on a
// computer whose organisation is signed out (spec/identity/SignOut.tla): a
// session of the account it was signed out of brings it back, with the
// service that runs it; any other is undone, and the organisation stays as it
// is. A relay that does not say whose the session is leaves both, and the same
// command run again goes on here. nil: brought back, or there is none.
func resume(stdout, stderr io.Writer) error {
	cfg := cfgDir()
	k, err := signedout.Read(cfg)
	if k == nil {
		return err
	}
	saved, err := machinecert.Load(cfg)
	if err != nil {
		return nil // no session was made (nfltr login --relay alone)
	}
	account, mine, err := loginOwns(k, saved.RelayHost)
	switch {
	case err != nil:
		return fmt.Errorf("you are signed in, but the relay did not say whose account it is (%w), so organisation %s stays signed out: run nfltr login again to go on", err, k.Name)
	case !mine:
		if err := loginUndo(); err != nil {
			return fmt.Errorf("%w; but %w", k.SomebodyElse(account), err)
		}
		return steps.Error(steps.OtherOwner, k.SomebodyElse(account))
	}
	if err := signedout.Resume(cfg); err != nil {
		return fmt.Errorf("organisation %s was not brought back (%w): run nfltr login again", k.Name, err)
	}
	fmt.Fprintf(stdout, "Organisation %s goes on, as it was.\n", k.Name)
	if k.Service {
		if err := loginService(k.UpFile, stdout); err != nil {
			fmt.Fprintf(stderr, "Its service did not start (%v), so nobody reaches this computer yet: %s\n", err, agentsvc.Next(err))
		}
	} else {
		fmt.Fprintln(stderr, "Nothing runs it yet: nfltr daemon install, or nfltr up in a terminal, as before.")
	}
	if !time.Now().Before(k.IssuerEnds) {
		fmt.Fprintln(stderr, "It was signed out for so long that its issuer's certificate ended: run nfltr org issuer renew, or no machine gets in.")
	}
	if name := orgName(cfg); name != "" && name != saved.Name {
		fmt.Fprintf(stderr, "In the organisation this computer is %s, at the relay %s: run nfltr machines rename %s %s, or its certificate is not renewed.\n", name, saved.Name, saved.Name, name)
	}
	return nil
}

// orgName is this computer's name in its organisation ("": none).
func orgName(cfg string) string {
	b, _ := os.ReadFile(filepath.Join(orgmachine.Dir(cfg), orgmachine.CertFile)) // #nosec G304 -- this machine's own certificate
	p, _ := pem.Decode(b)
	if p == nil {
		return ""
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return ""
	}
	return c.Subject.CommonName
}

// resumed is resume for a login that ended with rc: 1 when it failed.
func resumed(rc int) int {
	if rc != 0 {
		return rc
	}
	if err := resume(os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "nfltr login: %v\n", err)
		return 1
	}
	return 0
}

// goesOn is the login on a computer that is signed out but holds a session: a
// logout or a login that stopped half-way. done: the session is good, and rc
// is how bringing the organisation back ended. Else the relay ended the
// session, and the login makes a new one over it.
func goesOn(k *signedout.Kept) (rc int, done bool) {
	if _, _, err := loginOwns(k, ""); relayRefuses(err) {
		return 0, false
	}
	return linked(0), true
}
