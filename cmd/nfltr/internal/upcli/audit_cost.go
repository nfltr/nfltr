// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"crypto/x509"
	"log/slog"
	"os"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// timedAudit is m, each session's open line timed: with VERBOSE, the
// serving end logs how long the line took to be durable. It is the one
// cost an organisation session's first byte may have over an address
// session's (TestToolParity reads it).
type timedAudit struct{ *orgmachine.Machine }

var auditCostLog = func() *slog.Logger {
	if !cliutil.EnvOrBool("VERBOSE", false) {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}()

func (a timedAudit) Audit(certs []*x509.Certificate, service string, services []string, opened time.Time) (func(orgaudit.End), error) {
	start := time.Now()
	end, err := a.Machine.Audit(certs, service, services, opened)
	auditCostLog.Debug("e2ee tcp: audit open line durable", "service", service, "took", time.Since(start), "error", err)
	return end, err
}
