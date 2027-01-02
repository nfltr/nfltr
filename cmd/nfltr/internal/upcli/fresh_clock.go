// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

// A smoke's controlled clock (democlock; a demo's step
// 8): in a democlock build a fresh: service's check, and every
// organisation service's check (step 19, the checkpoint), runs on
// democlock.Now, so the smoke sees a CRL two hours old in seconds. A move
// of that clock is a change of what the check checks against (Changed):
// open sessions are checked again on the new clock, as the session's
// timer would at that time (row 6b: the CRL db-1 holds lapses with the
// relay withholding its successor). A release build has no such hook
// (democlock.On is false: these are f and timedAudit{m}).

import (
	"crypto/x509"
	"os"
	"time"

	"github.com/nfltr/nfltr/internal/platform/democlock"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

func clocked() bool { return democlock.On && os.Getenv(democlock.Env) != "" }

func clockedFresh(f *orgmachine.Fresh) agent.Org {
	if clocked() {
		return skewedFresh{f}
	}
	return f
}

type skewedFresh struct{ *orgmachine.Fresh }

// Changed also fires when the controlled clock moves (agent.Org). allow:wrapper
func (s skewedFresh) Changed() <-chan struct{} { return democlock.Changed(s.Fresh.Changed()) }

func (s skewedFresh) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	return wallEnd(s.Fresh.CheckClient)(certs, services, now)
}

// wallEnd is check on the controlled clock, the end it returns as wall
// time: the session's timer, which runs on the wall clock, then fires when
// the controlled clock reaches the end (row 21b: a grant's end, told as
// one, not as a revoke).
func wallEnd(check func([]*x509.Certificate, []string, time.Time) (time.Time, error)) func([]*x509.Certificate, []string, time.Time) (time.Time, error) {
	return func(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
		d := democlock.Skew()
		until, err := check(certs, services, now.Add(d))
		return until.Add(-d), err
	}
}

func clockedOrg(m *orgmachine.Machine) agent.Org {
	if clocked() {
		return skewedMachine{m}
	}
	return timedAudit{m}
}

// skewedMachine is the machine's own check on the controlled clock; the
// rest (the head exchange included) is the machine's.
type skewedMachine struct{ *orgmachine.Machine }

// Changed also fires when the controlled clock moves (agent.Org). allow:wrapper
func (s skewedMachine) Changed() <-chan struct{} { return democlock.Changed(s.Machine.Changed()) }

func (s skewedMachine) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	return wallEnd(s.Machine.CheckClient)(certs, services, now)
}
