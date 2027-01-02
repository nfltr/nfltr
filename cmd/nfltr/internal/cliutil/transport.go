// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"fmt"
	"strings"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// TransportEnv sets --transport.
const TransportEnv = "NFLTR_TRANSPORT"

// TransportFlagVar registers --transport: how an agent's sessions reach a
// relay that takes the agent link.
// allow:wrapper — one flag name, env default and usage for every agent command.
func TransportFlagVar(fs *flag.FlagSet, p *string) {
	fs.StringVar(p, "transport", EnvOrDefault(TransportEnv, ""),
		"how the agent's sessions reach the relay: `transport` "+strings.Join(agent.Transports, ", ")+
			" (tcp: link over TLS/TCP; quic: QUIC over UDP, TCP when it fails; auto: both raced, QUIC first); the gRPC stream when neither connects (default: tcp; "+TransportEnv+")")
}

// Transport validates a --transport value.
func Transport(spec string) (string, error) {
	t, err := agent.ParseTransport(spec)
	if err != nil {
		return "", fmt.Errorf("--transport: %w", err)
	}
	return t, nil
}
