// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
)

// ServicesOf are the services this account's machine named machine serves
// now, by the relay's listing, sorted; none when it is offline (or the
// account has no such machine).
func ServicesOf(ctx context.Context, machine string) ([]string, error) {
	r, mc, err := orgRelay("")
	if err != nil {
		return nil, err
	}
	base, client := strings.TrimSuffix(machinecli.RelayBase(r, os.Getenv), "/"), machinecli.HTTPClient(mc)
	n := &Names{Get: func(ctx context.Context, path string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, 0, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		return b, resp.StatusCode, err
	}}
	id, err := n.machineID(ctx, machine)
	if err != nil || id == "" {
		return nil, err
	}
	list, err := presenceclient.List(ctx, n.Get, nil)
	if err != nil {
		return nil, err
	}
	return servicesOf(list.GetAgents(), id), nil
}

// servicesOf are the services the agents of the machine with id serve.
func servicesOf(agents []*presencev1.Agent, id string) []string {
	var names []string
	for _, a := range agents {
		if strings.HasPrefix(a.GetAgentId(), id+"-") {
			for _, s := range a.GetServices() {
				if s.GetName() != agent.DirectServiceName { // nfltr's own, not one to invite to
					names = append(names, s.GetName())
				}
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
