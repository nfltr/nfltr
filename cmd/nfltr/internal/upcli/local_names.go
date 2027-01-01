// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/adapters/localnames"
	"github.com/nfltr/nfltr/internal/platform/svcname"
)

// Local names (local_names:): nfltr up answers <service>.<where>.<org>.nfltr.internal
// on this machine with a loopback address of the service's own and
// connects what an app opens there to the service, a connect mapping per
// name (the same sessions and admission as connect:). The stub and its
// listeners are internal/adapters/localnames, which the per-machine agent
// will host unchanged.

// parseLocalNames is local_names:'s stub address: on (localnames.DefaultDNS)
// or a loopback host:port; "" off.
func parseLocalNames(v string) (string, error) {
	switch v {
	case "", "off", "false":
		return "", nil
	case "on", "true":
		return localnames.DefaultDNS, nil
	}
	host, _, err := net.SplitHostPort(v)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return "", &ConfigError{Key: "local_names", Msg: "want on, off or a loopback host:port for the name stub (" + localnames.DefaultDNS + ")"}
	}
	return v, nil
}

// localNameMapping is the connect mapping of a local name's listener: the
// file's relay, organisation mode as connect: has it.
func localNameMapping(n svcname.Name, common Common) (*connectcli.Mapping, error) {
	var args []string
	if s := relayHTTP(common); s != "" {
		args = append(args, "--server="+s)
	}
	args = append(args, "--listen=127.0.0.1:0") // the listener is localnames'
	return connectMapping(n.String(), args, []string{n.String()}, common, func(key, format string, a ...any) (*connectcli.Mapping, error) {
		return nil, &ConfigError{Key: "local_names", Msg: n.String() + ": " + fmt.Sprintf(format, a...)}
	})
}

// runLocalNames serves f's local names until ctx ends; started reports the
// stub and how apps reach it.
func runLocalNames(ctx context.Context, f *File, opts RunOptions, started func([]Status, error)) error {
	org := transportcli.OrgShortName()
	if org == "" {
		return &ConfigError{Key: "local_names", Msg: "local names need this machine in an organisation: nfltr join"}
	}
	probe, err := localNameMapping(svcname.Name{Where: "x", Service: "x"}, f.common) // the relay and credential, checked once
	if err != nil {
		return err
	}
	names := probe.Names
	s, err := localnames.Start(ctx, localnames.Config{
		Org: org, DNS: f.LocalNames,
		Lookup: func(ctx context.Context, n svcname.Name) (int, error) {
			p, err := names.Port(ctx, n)
			if err == nil && p == 0 {
				err = localnames.ErrNoService
			}
			return p, err
		},
		Open: func(ctx context.Context, n svcname.Name, ln net.Listener) {
			m, err := localNameMapping(n, f.common)
			if err != nil {
				_ = ln.Close()
				return
			}
			m.Events, m.OpenTimeout = opts.eventsOrDefault(), opts.OpenTimeout
			if m.OpenTimeout <= 0 {
				m.OpenTimeout = connectcli.DefaultOpenTimeout(false, m.Direct)
			}
			m.Listen = ln.Addr().String()
			m.BindListener(ln)
			_ = m.Serve(ctx, opts.Drain)
		},
		Logf: log.Printf,
	})
	if err != nil {
		return err
	}
	started([]Status{{Service: "local_names", Type: "names", AgentID: "*." + org + "." + svcname.Suffix, Access: "dns " + s.DNSAddr(), Note: localNamesNote(s.DNSAddr())}}, nil)
	<-ctx.Done() // the stub and its listeners end with ctx
	return nil
}

// localNamesNote says plainly whether apps resolve the names: the
// one-time install (localnames.OSConfig) present or not.
func localNamesNote(dns string) string {
	if localnames.Installed(runtime.GOOS, "/", dns) {
		return "apps on this machine resolve the names"
	}
	path, content, ok := localnames.OSConfig(runtime.GOOS, "/", dns)
	if !ok {
		return "apps do not resolve the names here (no install for " + runtime.GOOS + " yet); query " + dns + " directly"
	}
	return fmt.Sprintf("not installed: apps do not resolve the names until %s holds %q (once, as root); a name whose own address cannot be bound answers 127.0.0.1 on a port of its own (logged)", path, strings.TrimSpace(string(content)))
}
