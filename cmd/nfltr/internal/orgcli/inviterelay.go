// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
)

// The invitee's relay admission in the invite: on a relay
// you run (nfltr login --relay), the owner's machine, the relay's admin
// machine, mints a single-use enrolment code for the person's machine
// (nfltr-relay's POST machineCodesPath, admin only, 1 hour) and the invite
// carries it as a relay code, so nfltr join enrols that machine at the
// relay first. The code admits the machine to the relay, not to a service:
// the organisation's rules still decide that.

// machineCodesPath is nfltr-relay's code mint (relay.MachineCodesPath).
const machineCodesPath = "/api/v1/dashboard/machines/codes"

// relayCodeLife is how long a minted relay code works (nfltr-relay's
// MintedCodeTTL).
const relayCodeLife = time.Hour

// errNoRelayCode: this relay mints no code for the invitee (nfltr.xyz,
// where the person signs in in the browser); the invite then carries none.
var errNoRelayCode = errors.New("no relay code")

// mintRelayCode is a relay code for a machine named name at this machine's
// relay; on a relay you run that mints none for this machine (not its
// admin machine, a relay without the route), the relay's address alone,
// so the invitee's nfltr login --join signs in at the right relay;
// errNoRelayCode on nfltr.xyz.
func mintRelayCode(name string) (string, error) {
	cfg := cliconfig.LoadConfig()
	if s := strings.TrimSpace(cfg.Server); s == "" || s == cliconfig.DefaultServer {
		return "", errNoRelayCode
	}
	at := MachineCode{Relay: cfg.Server, Proxy: cfg.ProxyURL, Pin: cliconfig.RelayCertPin(os.Getenv)}
	c, err := fleetapi.New(os.Getenv)
	if err != nil {
		return FormatMachineCode(at), nil
	}
	var out struct {
		Code string `json:"code"`
	}
	if err := c.Do(http.MethodPost, machineCodesPath, map[string]string{"name": name}, &out); err != nil {
		if se, ok := errors.AsType[fleetapi.StatusError](err); ok && (se.Status == http.StatusNotFound || se.Status == http.StatusForbidden) {
			return FormatMachineCode(at), nil
		}
		return "", err
	}
	at.Code = out.Code
	return FormatMachineCode(at), nil
}

// inviteMachineName is the relay machine name of person's machine: the
// address's local part, lower case, each run of other characters than
// a-z, 0-9 and - one -.
func inviteMachineName(person string) string {
	local, _, _ := strings.Cut(strings.ToLower(person), "@")
	var b strings.Builder
	dash := false
	for _, r := range local {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		switch {
		case ok:
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
