// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A services agent's Connect refusal: a generation refusal (this nfltr or
// the relay too old, the client generation 4 cut) stays a version refusal
// naming what to update, never "invalid configuration; fix the flags"; any
// other FailedPrecondition with services is the services' configuration.
func TestServicesRefusedKeepsVersionRefusals(t *testing.T) {
	for _, msg := range []string{agentwire.RelayTooOld, agentwire.ClientGenerationTooOld} {
		err := fmt.Errorf("agent: the relay refused the connection: %w", status.Error(codes.FailedPrecondition, msg))
		got := servicesRefused(err, true)
		if class, _ := cliutil.FatalClassOf(got); class != cliutil.FatalVersion {
			t.Errorf("%q: class %q, want %q", msg, class, cliutil.FatalVersion)
		}
		if strings.Contains(got.Error(), "invalid configuration") || !strings.Contains(got.Error(), msg) {
			t.Errorf("%q: %v", msg, got)
		}
	}
	got := servicesRefused(status.Error(codes.FailedPrecondition, "service db: port in use"), true)
	if class, _ := cliutil.FatalClassOf(got); class != cliutil.FatalConfig {
		t.Errorf("services refusal: class %q, want %q (%v)", class, cliutil.FatalConfig, got)
	}
	plain := status.Error(codes.FailedPrecondition, "service db: port in use")
	if got := servicesRefused(plain, false); !errors.Is(got, plain) {
		t.Errorf("no services: %v, want the error unchanged", got)
	}
}
