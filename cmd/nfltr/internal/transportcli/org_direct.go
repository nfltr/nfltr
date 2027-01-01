// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/agent"
)

// Direct paths: a session in
// organisation mode that asks (nfnet.DialOptions.Direct: --direct, direct:
// on a connect: mapping) is framed for them from its first byte and moves
// to a QUIC connection straight to the agent's machine when one can be
// punched, back to the relay when it dies (relay client/nfnet, agent
// direct_client.go).
// Organisation mode prefers direct: unset is on, off
// the only opt-out (that end sends no addresses); the session stays
// relayed only when no direct path works.

// ErrDirectNeedsOrg: a direct path is for an organisation-mode session.
var ErrDirectNeedsOrg = errors.New("--direct needs organisation mode: this machine is not enrolled, or --plain was given")

// errDirectPublic: public was removed: on or off.
var errDirectPublic = errors.New(`direct "public" was removed (2026-11-16): want on or off`)

// ParseDirect reads a direct setting: on (true) or off (false, "").
// It collapses into agent.ParseDirectMode at the relay bump that removes
// agent.DirectPublic.
func ParseDirect(s string) (agent.DirectMode, error) {
	if strings.EqualFold(strings.TrimSpace(s), "public") {
		return agent.DirectOff, errDirectPublic
	}
	m, err := agent.ParseDirectMode(s)
	if err != nil {
		return agent.DirectOff, fmt.Errorf("direct %q: want on or off", s)
	}
	return m, nil
}

// DirectDefault is this machine's organisation default (the config key
// org_direct): on when unset, an error when it cannot be read.
func DirectDefault() (agent.DirectMode, error) {
	v := cliconfig.LoadConfig().OrgDirect
	if v == "" {
		return agent.DirectOn, nil
	}
	m, err := ParseDirect(v)
	if err != nil {
		return agent.DirectOff, fmt.Errorf("org_direct in %s: %w (on|off)", cliconfig.ConfigPath(), err)
	}
	return m, nil
}

// ResolveDirect is a session's or a service's direct mode: its own
// setting m when set (off included), else, in organisation mode (org),
// the machine's default; a plain one takes none.
func ResolveDirect(set bool, m agent.DirectMode, org bool) (agent.DirectMode, error) {
	if set || !org {
		return m, nil
	}
	return DirectDefault()
}

// AddressDirect is an nf1... address dial's mode: on unless the dial says
// (direct always preferred). Where the address is served
// with an account the session relays when no direct path works; served
// with none it opens only direct (exit 12 direct_required).
func AddressDirect(set bool, m agent.DirectMode) agent.DirectMode {
	if set {
		return m
	}
	return agent.DirectOn
}

// DirectFlag is --direct (on) or --direct=on|off; Was, when not
// nil, records that it was given.
type DirectFlag struct {
	M   *agent.DirectMode
	Was *bool
}

// String: flag.Value. allow:wrapper
func (f DirectFlag) String() string {
	if f.M == nil || *f.M == agent.DirectOff {
		return ""
	}
	return string(*f.M)
}

// Set: flag.Value.
func (f DirectFlag) Set(s string) (err error) {
	if f.Was != nil {
		*f.Was = true
	}
	*f.M, err = ParseDirect(s)
	return err
}

// IsBoolFlag: --direct alone is on.
func (DirectFlag) IsBoolFlag() bool { return true }

// DirectUsage is --direct's help (dial, tcp-connect, a connect: mapping's
// direct:).
const DirectUsage = "move sessions to a direct path to the agent's machine when one can be punched, relayed when none works (organisation mode or an nf1... address; not when the agent's service is off): the agent learns this machine's public and LAN addresses and this one the agent's; --direct=off relayed only; without it the machine's org_direct (its config file), on when unset; an nf1... address served with no account runs on a direct path only, so with --direct=off, or when no direct path works, it exits 12 direct_required"
