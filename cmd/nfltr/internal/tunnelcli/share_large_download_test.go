// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal/orchlocaltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

type shareTestRelay struct {
	*orchlocaltest.Relay
	// SNIPort is the E2EE passthrough port the relay bound
	// (E2EE_TLS_PASSTHROUGH_PORT=0), 0 when it serves none.
	SNIPort int
}

// startShareTestRelay runs the local relay (the production relay code) on
// kernel-chosen loopback ports, with request bodies up to 1 GiB, and makes
// its machine "share" this test's (NFLTR_CONFIG, the relay pin). Its write
// and request timeouts stay the production 60 s: idle bounds on the wall
// clock, which a starved machine outlasts (test-under-load: 2 s ones fired
// 1.7-7.6 s late), so here they only guard against a hang; that transfers
// outlive them is tested in nfltr-relay (TestWriteProgressDeadline*) and
// relay-core (TestUploadDrainToSlowBackendIsProgress).
// extraEnv are further KEY=VALUE pairs of the relay's environment.
func startShareTestRelay(t *testing.T, extraEnv ...string) shareTestRelay {
	t.Helper()
	r := orchlocaltest.Start(t, orchlocal.Config{}, append([]string{"HTTP_SERVER_MAX_REQUEST_BODY_SIZE=" + strconv.Itoa(1<<30)}, extraEnv...)...)
	t.Setenv("NFLTR_CONFIG", r.Machine(t, "share"))
	t.Setenv(relaytrust.PinEnv, r.Pin)
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	relay := shareTestRelay{Relay: r}
	var ports map[string]string
	if b, err := os.ReadFile(r.PortsFile); err == nil && json.Unmarshal(b, &ports) == nil {
		relay.SNIPort, _ = strconv.Atoi(ports["e2ee.tls_passthrough.port"])
	}
	// A TLS relay with passthrough routes by SNI on its one public port
	// (nfltr-relay main's SNI mux mode) and binds no port of its own for it.
	if relay.SNIPort == 0 && slices.Contains(extraEnv, "E2EE_TLS_PASSTHROUGH_ENABLED=true") {
		relay.SNIPort = r.ProxyPort
	}
	return relay
}
