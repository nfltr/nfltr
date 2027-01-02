// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import "github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"

// holdAgents takes the lock of each agent f's services register (one
// under agent:, else one per published service; connect: mappings
// register none), keyed by service name; on a refusal it releases the
// ones it took.
func holdAgents(f *File, replace bool) (map[string]func(), error) {
	held := map[string]func(){}
	hold := func(svc, relay, agent string) error {
		r, err := agenthold.Hold(relay, agent, replace)
		if err != nil {
			for _, r := range held {
				r()
			}
			return err
		}
		held[svc] = r
		return nil
	}
	if f.Identity != nil {
		return held, hold(f.Agent, f.Identity.Server, f.Agent)
	}
	for _, svc := range f.Services {
		if err := hold(svc.Name, svc.HTTP.Server, svc.Name); err != nil { // agent-less services are http (Load)
			return nil, err
		}
	}
	return held, nil
}
