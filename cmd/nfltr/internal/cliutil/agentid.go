// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/servicename"
	"github.com/nfltr/nfltr/relay/client/machinecred"
)

// DefaultAgentID returns the saved agent identity from local config when
// available, else this machine's name in its account (its certificate for
// the configured relay: clients reach <machine>.<machine>/<service>), else
// a derived machine fingerprint.
func DefaultAgentID() string {
	if cfg := cliconfig.LoadConfig(); strings.TrimSpace(cfg.Name) != "" {
		return strings.TrimSpace(cfg.Name)
	}
	if n := certName(); n != "" {
		return n
	}
	return DerivedAgentID()
}

// certName is the name this machine's certificate for the configured relay
// gives it, when that is a valid agent name; "" when it holds none.
func certName() string {
	r, _ := cliconfig.ResolveRelay(os.Getenv)
	mc := machinecred.ForRelay(filepath.Dir(cliconfig.ConfigPath()), cmp.Or(r.Server, cliconfig.DefaultServer))
	if mc == nil {
		return ""
	}
	if n := mc.Name(); n != "" && servicename.Of(n) == n {
		return n
	}
	return ""
}

// DerivedAgentID generates a human-readable machine fingerprint from the
// system hostname and hardware/network identity.
// Format: "<hostname>-<4hex>" e.g. "devbox-a3f1"
func DerivedAgentID() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "agent"
	}
	if hostname = servicename.Of(hostname); hostname == "" {
		hostname = "agent"
	}

	// Build a short fingerprint from MAC addresses + GOOS/GOARCH.
	h := sha256.New()
	ifaces, _ := net.Interfaces()
	var macs []string
	for _, iface := range ifaces {
		if mac := iface.HardwareAddr.String(); mac != "" {
			macs = append(macs, mac)
		}
	}
	sort.Strings(macs)
	for _, m := range macs {
		h.Write([]byte(m))
	}
	h.Write([]byte(runtime.GOOS + "/" + runtime.GOARCH))
	fingerprint := hex.EncodeToString(h.Sum(nil))[:4]

	return servicename.Of(hostname + "-" + fingerprint)
}

// ResolveAgentID chooses the effective agent identity for a parsed command.
// Precedence is: environment > explicit parsed value > saved config name >
// this machine's certificate name > derived fallback. When the parsed value is the implicit derived fallback, it
// is persisted into the CLI config so future runs stay stable.
func ResolveAgentID(agentID *string) {
	if agentID == nil {
		return
	}
	if value := strings.TrimSpace(os.Getenv("AGENT_ID")); value != "" {
		*agentID = value
		return
	}
	if value := strings.TrimSpace(os.Getenv("AgentID")); value != "" {
		*agentID = value
		return
	}

	current := strings.TrimSpace(*agentID)
	derived := DerivedAgentID()
	if current != "" && current != derived {
		*agentID = current
		return
	}

	cfg := cliconfig.LoadConfig()
	if value := strings.TrimSpace(cfg.Name); value != "" {
		*agentID = value
		return
	}

	if value := certName(); value != "" {
		*agentID = value
		return
	}

	*agentID = derived
	cfg.Name = derived
	if err := cliconfig.SaveConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not persist generated agent identity to %s: %v\n", cliconfig.ConfigPath(), err)
	}
}
