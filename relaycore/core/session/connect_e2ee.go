// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"fmt"

	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/platform/config"
	"google.golang.org/grpc/codes"
)

// CheckServicesE2EE refuses a declaration with a tcp service whose own
// E2EE choice the policy forbids, as a FailedPrecondition the agent shows
// at startup.
func CheckServicesE2EE(decls []agentservices.Decl, policy string) error {
	for _, d := range decls {
		if !d.Kind.Sessions() {
			continue
		}
		switch {
		case policy == config.E2EERequire && d.E2EE == agentservices.E2EEOff:
			return RelayStatus(codes.FailedPrecondition, relayv1.ErrorReason_ERROR_REASON_E2EE_REQUIRED,
				fmt.Sprintf("service %s is declared e2ee: false, and this relay requires end-to-end encryption of TCP services (tcp.e2ee_policy=require)", d.Name)).Err()
		case policy == config.E2EEForbid && d.E2EE == agentservices.E2EEOn:
			return RelayStatus(codes.FailedPrecondition, relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE,
				fmt.Sprintf("service %s is declared e2ee: true, and this relay forbids end-to-end encryption of TCP services (tcp.e2ee_policy=forbid)", d.Name)).Err()
		}
	}
	return nil
}

// ServiceE2EE is whether sessions to a tcp service are end to end
// encrypted: the agent's choice, else the policy's, else the default.
func ServiceE2EE(d agentservices.Decl, policy string, def bool) bool {
	switch {
	case d.E2EE == agentservices.E2EEOn:
		return true
	case d.E2EE == agentservices.E2EEOff:
		return false
	case policy == config.E2EERequire:
		return true
	case policy == config.E2EEForbid:
		return false
	}
	return def
}

// ResolveServicesE2EE returns decls with each tcp service's E2EE stated
// (agentservices.Decl.E2EE): the declaration the relay accepts and echoes, so the
// agent knows (and shows) the mode of every service.
func ResolveServicesE2EE(decls []agentservices.Decl, policy string, def bool) []agentservices.Decl {
	if decls == nil {
		return nil
	}
	out := make([]agentservices.Decl, len(decls))
	for i, d := range decls {
		if d.Kind.Sessions() {
			on := ServiceE2EE(d, policy, def)
			d.E2EE = agentservices.E2EEOff
			if on {
				d.E2EE = agentservices.E2EEOn
			}
		}
		out[i] = d
	}
	return out
}
