// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"fmt"
	"testing"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/platform/config"
	"google.golang.org/grpc/metadata"
)

// TestAgentServicesResolved: an agent's declaration is echoed and stored
// with each tcp service's E2EE resolved (its own choice, else the policy's
// or the default).
func TestAgentServicesResolved(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy string
		def    bool
		want   string
	}{
		{config.E2EEAllow, true, "ssh=tcp+e2ee,web=http"},
		{config.E2EEAllow, false, "ssh=tcp+plain,web=http"},
		{config.E2EERequire, false, "ssh=tcp+e2ee,web=http"},
	} {
		t.Run(fmt.Sprintf("%s/default=%v", tc.policy, tc.def), func(t *testing.T) {
			d, cancel := newTestDispatcher(t)
			defer cancel()
			d.Config.E2EEPolicy, d.Config.E2EEDefault = tc.policy, tc.def
			client, ctx := dialDispatcher(t, serveDispatcherAs(t, d, "svc-agent"))
			ctx = metadata.AppendToOutgoingContext(ctx, agentservices.Header, "ssh=tcp,web=http")
			stream, err := client.ConnectHTTP(ctx)
			if err != nil {
				t.Fatal(err)
			}
			hdr, err := stream.Header()
			if err != nil {
				t.Fatal(err)
			}
			if got := hdr.Get(agentservices.Header); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("echo %q, want %q", got, tc.want)
			}
			if services, _ := d.AgentServices("svc-agent"); agentservices.Format(services) != tc.want {
				t.Fatalf("served %q, want %q", agentservices.Format(services), tc.want)
			}
		})
	}
}

// answerReason is a refusal's reason (UNSPECIFIED for none, -1 for link's own
// codes).
func answerReason(a *link.Abort) relayv1.ErrorReason {
	if a == nil {
		return relayv1.ErrorReason_ERROR_REASON_UNSPECIFIED
	}
	if r, ok := dataplane.AbortReason(a); ok {
		return r
	}
	return -1
}
