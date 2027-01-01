// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// Lend serves target, <machine>/<service>, at a port of this machine that
// it picks, as nfltr forward does with no flags, on sessions of the
// identity as (a command's own, orgid RunPass): addr is the port's address.
// closePort ends it and every session it has open; a session that cannot
// open says why on errs.
func Lend(target string, as *orgid.Identity, errs io.Writer) (addr string, closePort func(), err error) {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	sf := addSessionFlags(fs)
	ev := &Events{W: errs, Format: FormatNone}
	o, code := sf.options([]string{target}, ev)
	if code >= 0 { // ev said why
		return "", nil, fmt.Errorf("%s cannot be reached from this machine", target)
	}
	o.Config.Org, o.Config.LoadOrg = as, nil
	m := &Mapping{Name: "pass", Target: o.Target, Names: o.names, Listen: "127.0.0.1:0", Config: o.Config,
		Direct: o.Dial.Direct, OpenTimeout: o.OpenTimeout, Events: ev}
	ctx, cancel := context.WithCancel(context.Background())
	renewed := keepRenewed(ctx, o, *sf.useTLS, slog.New(slog.NewTextHandler(errs, &slog.HandlerOptions{Level: slog.LevelWarn}))) // the terminal is the command's
	if err = m.CheckRelay(ctx); err == nil {
		err = m.Bind()
	}
	if err != nil {
		cancel()
		renewed()
		return "", nil, err
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = m.Serve(ctx, 0)
	}()
	return m.Listen, func() {
		cancel()
		<-served
		renewed()
	}, nil
}

// keepRenewed keeps the certificates that a mapping's sessions present
// renewed until ctx ends: this machine's for the relay, as nfltr up's (guard
// TestForwardRenewsTheMachineCertificate), and its organisation's. A
// forward serves nothing, so the keeper renews alone (orgenrol.Keeper.RenewOnly;
// guard TestForwardKeepsItsOrgCertificate). stop returns once both have ended.
func keepRenewed(ctx context.Context, o SessionOptions, useTLS bool, logger *slog.Logger) (stop func()) {
	var stops []func()
	if mc := machinecli.For(o.relay, useTLS, false); mc != nil {
		stops = append(stops, mc.Run(ctx, nil))
	}
	if o.Config.Org != nil {
		mb, relayErr := transportcli.OrgRelay("")
		if keep, err := transportcli.KeepOrgMachine(ctx, mb, relayErr, true, logger); err == nil {
			stops = append(stops, keep)
		}
		// The issuer certificate no process renews: its warning, as nfltr up's.
		stops = append(stops, transportcli.WarnIssuerExpiry(ctx, logger))
	}
	return func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}
}
