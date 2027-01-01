// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
)

// A config copied to another machine is noticed (spec/identity
// CopyIsNoticed): the
// enrolment saves this host's id beside the pair, and a pair whose saved
// id is not this host's is a copy.

// HostFile is the host id's file, beside the pair (logout removes it).
const HostFile = "machine.host"

func hostPath() string { return filepath.Join(dir(), HostFile) }

// machineID is the operating system's machine id ("" when it has none);
// a variable for tests.
var machineID = osMachineID

// HostID is this host's id as saved: a hash, so the platform's own id is
// never written; "" when the host has none.
func HostID() string {
	id := strings.TrimSpace(machineID())
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("nfltr-host:" + id))
	return hex.EncodeToString(sum[:16])
}

// saveHost records this host as the one the pair was enrolled on.
func saveHost() error {
	id := HostID()
	if id == "" {
		return os.Remove(hostPath()) // nothing to compare; an older host id would be wrong
	}
	return atomicfile.Write(hostPath(), []byte(id+"\n"), 0o600) // whole or the old one after a crash, never empty
}

// Copied reports whether the pair was enrolled on another host: the id
// saved at enrolment is not this host's (a host with no id is not the one
// that saved it). False with no saved id: a pair enrolled before this
// check, on a host with none, or an empty file (one an older nfltr
// created before a crash, its bytes never written).
func Copied() bool {
	saved, err := os.ReadFile(hostPath()) // #nosec G304 -- this config's own file
	id := strings.TrimSpace(string(saved))
	return err == nil && id != "" && id != HostID()
}

// copyProblem is a copy's problem and its fix.
func copyProblem() Problem {
	return Problem{"this config was copied from another machine: both act as one machine, and revoking one cuts both",
		"give this machine a certificate of its own (the other keeps its own): " + EnrolFix() + ", with --replace"}
}

var noticed sync.Once

// NoticeCopy says on stderr, once per process, that the config is a copy.
func NoticeCopy() { noticed.Do(func() { noticeCopy(os.Stderr) }) }

func noticeCopy(w io.Writer) {
	if Copied() {
		p := copyProblem()
		fmt.Fprintf(w, "nfltr: %s; %s\n", p.Problem, p.Fix)
	}
}
