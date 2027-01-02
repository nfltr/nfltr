// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/democlock"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// OrgRelay is the relay account's mailboxes (orgenrol's transport): the
// relay resolved as every command does (NFLTR_SERVER / NFLTR_PROXY_URL or
// HTTP_SERVER_ADDR, else the saved config), server instead when given.
// This machine's certificate for the relay is the credential (an
// expired one is renewed at the next handshake; RenewOrgRelay keeps it
// renewed while a long-running command runs).
func OrgRelay(server string) (mailboxclient.Client, error) {
	r, mc, err := orgRelay(server)
	if err != nil {
		return mailboxclient.Client{}, err
	}
	return mailboxclient.Client{ProxyURL: machinecli.RelayBase(r, os.Getenv), HTTP: machinecli.HTTPClient(mc)}, nil
}

// RenewOrgRelay renews the certificate OrgRelay(server) signs in with
// while ctx lasts (nfltr up, nfltr serve); stop ends that and returns
// once the renewal has finished (machinecred Run: it was started with a
// context that never ended). Without a relay account it
// does nothing.
func RenewOrgRelay(ctx context.Context, server string) (stop func()) {
	_, mc, err := orgRelay(server)
	if err != nil {
		return func() {}
	}
	return mc.Run(ctx, nil)
}

// orgRelay is the relay OrgRelay resolves and this machine's credential
// for it.
func orgRelay(server string) (cliconfig.Relay, *machinecli.Credential, error) {
	r, ok := cliconfig.ResolveRelay(os.Getenv)
	if server != "" {
		r.Server, r.ProxyURL, ok = server, "", true
	}
	if addr := os.Getenv("HTTP_SERVER_ADDR"); r.ProxyURL == "" && addr != "" {
		r.ProxyURL = addr // the relay's HTTPS address, as nfltr up's --http-addr defaults to it
	}
	mc := machinecli.For(cmp.Or(r.Server, cliconfig.DefaultServer), true, false)
	if !ok || mc == nil {
		return r, nil, errors.New("no relay account: enrol this machine: " + machinecli.EnrolFix())
	}
	return r, mc, nil
}

// DeclareOrg is mb declaring share on every call: the organisation's
// mailboxes are shared ones (nfltr-relay's
// shared holds): the issuer holds
// them (ShareHolder: root, crl and answers broadcasts, the enrol drop
// box), every machine of the account is a member (ShareMember), whatever
// its groups; orgenrol.ShareRelease gives a hold up (nfltr org move
// send). Another Mailbox (a test's) is returned as it is, or its Declare's.
func DeclareOrg(mb orgenrol.Mailbox, share string) orgenrol.Mailbox {
	switch c := mb.(type) {
	case mailboxclient.Client:
		c.Share = share
		return c
	case interface{ Declare(string) orgenrol.Mailbox }: // a test's relay that keeps holds
		return c.Declare(share)
	}
	return mb
}

// KeepOrgMachine keeps this machine's organisation identity current while
// ctx lasts (orgenrol.Keeper: renewal, the CRL, the root over mb), when
// the machine is enrolled (nfltr org join); otherwise it does nothing.
// stop ends the keeper and returns once it has returned: nothing of the
// keeper writes the machine's directory after stop returned (guard
// TestKeepOrgMachineStopJoinsTheKeeper); the caller defers it.
// nfltr up (and so nfltr daemon) and nfltr serve --ssh run it; their other processes on
// the machine read the files it writes (OrgMachine's reload). relayErr is
// OrgRelay's error: an enrolled machine without a relay account is logged
// as not renewed, never skipped silently. The error is CheckOrgName's: the
// caller refuses to run (exit 1); with renewOnly it is only logged. renewOnly (a process that serves
// nothing: nfltr forward, an nfltr up of connect: mappings) runs the
// keeper's renewal alone (orgenrol.Keeper.RenewOnly): its sessions take
// the CRL and the rules at their open.
func KeepOrgMachine(ctx context.Context, mb orgenrol.Mailbox, relayErr error, renewOnly bool, logger *slog.Logger) (stop func(), err error) {
	dir := orgmachine.Dir(filepath.Dir(cliconfig.ConfigPath()))
	if _, err := os.Stat(filepath.Join(dir, orgmachine.CertFile)); err != nil {
		return func() {}, nil
	}
	if relayErr != nil {
		logger.Warn("org: this machine's organisation identity is not renewed by this process (no relay account)", "error", relayErr)
		return func() {}, nil
	}
	m, err := OrgMachine()
	if err != nil {
		logger.Warn("org: this machine's organisation files do not load; not renewed", "error", err)
		return func() {}, nil
	}
	var resolve machinecred.MachineFunc
	if c, ok := mb.(mailboxclient.Client); ok && c.HTTP != nil {
		resolve = machinecred.Machines(c.ProxyURL, c.HTTP)
	}
	if renewOnly {
		logger.Info(RenewOnlyLog)
	}
	return keepOrgMachine(ctx, mb, m, resolve, renewOnly, logger)
}

// RenewOnlyLog is KeepOrgMachine's line for a renew-only keeper.
const RenewOnlyLog = "org: this process serves nothing: it renews this machine's organisation certificate and follows nothing; its sessions take the CRL and the access rules when they open"

// keepOrgMachine runs m's keeper over mb after CheckOrgName, following
// this machine's relay machine id (resolve nil: no relay names to check,
// no move); stop is KeepOrgMachine's.
func keepOrgMachine(ctx context.Context, mb orgenrol.Mailbox, m *orgmachine.Machine, resolve machinecred.MachineFunc, renewOnly bool, logger *slog.Logger) (stop func(), err error) {
	k := orgenrol.Keeper{Mailbox: DeclareOrg(mb, mailboxclient.ShareMember), Machine: m, Logger: logger, RenewOnly: renewOnly, AnswerWait: teststep.AnswerWait()}
	self := ""
	if resolve != nil {
		leaf, _ := m.Current()
		var err error
		self, err = CheckOrgName(ctx, leaf.Subject.CommonName, resolve)
		switch {
		case err != nil && !renewOnly:
			return nil, err
		case err != nil: // its name routes nothing here: renewed, no move
			logger.Info("org: this process serves nothing, so it runs on; a service here would be refused until the names agree", "error", err)
		}
	}
	if self != "" {
		// A re-enrolment (nfltr login: a new relay machine id, the
		// same name) moves the organisation name with it (Enrol.tla Move).
		k.RelayMachineID = func() string { return self }
	}
	if !renewOnly { // before the caller serves: a machine that was off admits no one removed since
		orgenrol.CatchUp(ctx, k.Mailbox, m, time.Now, logger)
	}
	ctx, cancel := context.WithCancel(ctx)
	var run sync.WaitGroup
	run.Go(func() { k.Run(ctx) }) // Run returns once its follows did
	return func() { cancel(); run.Wait() }, nil
}

// CheckOrgName refuses an organisation machine named name whose machine
// certificate is not the account machine of that name's (the
// strict rule):
// <name>.<agent> routes to the account machine name, so a machine
// running on another machine's certificate, or a name the account has not,
// is unreachable by its name. resolve is the relay's name resolution as
// this machine ("" name: its own account machine); self is that machine.
func CheckOrgName(ctx context.Context, name string, resolve machinecred.MachineFunc) (self string, err error) {
	self, err = resolve(ctx, "")
	if err != nil {
		return "", fmt.Errorf("this machine's account machine: %w", relayRefusal(err))
	}
	id, err := accountMachine(resolve)(ctx, name)
	if err != nil {
		return "", fmt.Errorf("the account machine named %s: %w", name, err)
	}
	if id == self {
		return self, nil
	}
	if id == "" { // its relay name was given before (or it joined as nfltr-<n>, before v2.1.148)
		return "", fmt.Errorf("this machine is %s in its organisation, but the machine certificate in use is account machine %s's (the account has no machine named %s): it reaches services, and to serve one it needs that name at the relay too. On nfltr.xyz: nfltr machines rename %s %s. On a relay you run, there: nfltr relay machines code --data-dir <dir> --name %s --account <a machine of the account>, then here: nfltr login --relay <host:port> --code-file - --replace, with that code", name, self, name, self, name, name)
	}
	return "", fmt.Errorf("this machine is %s in its organisation, but the machine certificate in use is account machine %s's (the account's machine %s is %s): an organisation machine's name is its account machine's name; enrol each machine with its own certificate (nfltr login --machine %s), or enrol it again under its own account machine's name (nfltr machines lists them)", name, self, name, id, name)
}

// OrgIssuerDir is the organisation's issuer directory under nfltr's
// config directory (nfltr org init writes it).
func OrgIssuerDir() string { return filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org") }

// OrgIssuer is the issuer's service over dir (orgenrol.Service): nfltr up
// runs it beside its services, or alone
// (ServeOrgIssuer).
func OrgIssuer(dir string, mb orgenrol.Mailbox, logger *slog.Logger, now func() time.Time) orgenrol.Service {
	svc := orgenrol.Service{Mailbox: DeclareOrg(mb, mailboxclient.ShareHolder), Dir: dir, Logger: logger, Now: now}
	if c, ok := mb.(mailboxclient.Client); ok && c.HTTP != nil {
		svc.MachineOf = accountMachine(machinecred.Machines(c.ProxyURL, c.HTTP))
	}
	return svc
}

// relayRefusal is err, a failed machines/resolve call, as what happened
// and the command that fixes it, as nfltr status and nfltr pipe say it:
// the relay refused this machine's certificate (machinecred.Machines'
// "HTTP 401"), or nothing answers at the relay's address.
func relayRefusal(err error) error {
	if strings.Contains(err.Error(), ": HTTP 401: ") {
		return fleetapi.Refusal(http.StatusUnauthorized, err.Error(), false)
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Addr != nil {
		return cliutil.RelayUnreachable(err, op.Addr.String())
	}
	return err
}

// accountMachine is orgenrol.Service.MachineOf over the relay's name
// resolution: "" for a name the account has not.
func accountMachine(resolve machinecred.MachineFunc) func(context.Context, string) (string, error) {
	return func(ctx context.Context, name string) (string, error) {
		id, err := resolve(ctx, name)
		if errors.Is(err, machinecred.ErrNoMachine) {
			return "", nil
		}
		return id, err
	}
}

// issuerRetry: how soon nfltr up tries again to serve the issuer after
// another process held it (another nfltr up) or it stopped on an error, and
// how often it looks for an organisation that arrives (nfltr org move
// receive) while it holds none, or a moved one.
const issuerRetry = time.Minute

// ServeOrgIssuer serves this machine's organisation issuer while ctx
// lasts when the issuer's files are here (nfltr org init, or a move's
// import), so the CRL is re-signed and published as long as nfltr up runs
// (nfltr daemon). One service per issuer directory
// (orgenrol.ErrServing): while another nfltr up holds it, this one waits and
// takes over when it stops. An organisation that moved away
// (orgpki.ErrMoved) is not served; one that arrives later is. stop ends
// it and returns once it has returned; the caller defers it.
func ServeOrgIssuer(ctx context.Context, mb orgenrol.Mailbox, logger *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var run sync.WaitGroup
	run.Go(func() { serveOrgIssuer(ctx, OrgIssuerDir(), mb, logger, issuerRetry) })
	// A hosted organisation's root machine re-dates its version while it
	// runs (KeepRedated): the relay renews members while it is off.
	run.Go(func() { KeepRedated(ctx, OrgIssuerDir(), mb, logger, democlock.Now, redateEvery) })
	return func() { cancel(); run.Wait() }
}

func serveOrgIssuer(ctx context.Context, dir string, mb orgenrol.Mailbox, logger *slog.Logger, retry time.Duration) {
	var was error
	for ctx.Err() == nil {
		err := errNoOrg
		if orgissuer.Exists(dir) {
			svc := OrgIssuer(dir, mb, logger, nil)
			if !errors.Is(was, orgenrol.ErrServing) && !errors.Is(was, orgpki.ErrMoved) {
				logger.Info("org issuer: serving enrolments, renewals, the CRL and the root through the relay")
			}
			err = svc.Run(ctx)
		}
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, orgenrol.ErrServing):
			if !errors.Is(was, orgenrol.ErrServing) {
				logger.Info("org issuer: served by another process (another nfltr up); this one takes over when it stops")
			}
		case errors.Is(err, orgpki.ErrMoved):
			if !errors.Is(was, orgpki.ErrMoved) {
				logger.Info("org issuer: the organisation moved to another machine; not served here", "detail", err)
			}
		case errors.Is(err, errNoOrg):
		case err != nil:
			logger.Warn("org issuer: stopped (again shortly)", "error", err)
		}
		was = err
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}

var errNoOrg = errors.New("no organisation here")
