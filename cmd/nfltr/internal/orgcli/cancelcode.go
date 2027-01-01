// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr machines joined, on a member machine: it reads the member log the
// issuer publishes: whether a machine of a name joined, and is still in.
// (nfltr machines cancel ends a code by a code-cancel entry: scopedcode.go.)

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// ErrCodeUsed: the code enrolled every machine it was for before cancel
// ended it.
var ErrCodeUsed = errors.New("code already used")

// JoinState is a machine's place in the member log (nfltr machines joined).
type JoinState int

// The answers of MachineJoined.
const (
	NotJoined JoinState = iota
	JoinedLive
	JoinedRemoved
)

// MachineJoined reads, on a member machine, whether a machine named name
// joined the organisation: its person and groups while it is in.
func MachineJoined(name string) (JoinState, string, error) {
	return machineJoined(defaultEnv(), name)
}

func machineJoined(e env, name string) (JoinState, string, error) {
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil || !m.HoldsLog() {
		return NotJoined, "", errors.New("this machine is in no organisation: nfltr machines joined reads the member log on a machine in it")
	}
	o, err := linkOf(e, m)
	if err != nil {
		return NotJoined, "", err
	}
	for _, lm := range o.l.State().Machines {
		if lm.Machine == name {
			g := slices.Clone(lm.Groups)
			return JoinedLive, fmt.Sprintf("person %s, groups %s", lm.Person, strings.Join(g, ",")), nil
		}
	}
	if wasMachine(o.l, name) {
		return JoinedRemoved, "", nil
	}
	return NotJoined, "", nil
}
