// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build relaytrace

package anonshare

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

// Trace mode (go test -tags relaytrace, RELAYTRACE=<dir>) writes the steps
// of spec/CodeJoin.tla this relay process takes to
// <dir>/codejoin-<n>.ndjson, one file per Rendezvous: each share opened
// with a placement (Open: its channel, relay id and digits) and each claim
// naming one (Join: the channel, the relay id and digits the claim
// assumed, and whether it spent the share's attempt). Each line is written
// under the Rendezvous's lock inside the step, so the file's order is the
// order the steps took. A share or claim without a placement (an app from
// before it) is outside the model and not written. spec/TraceCodeJoin.tla
// checks each file (scripts/spec.sh cjtraces, make spec-traces-codejoin).
type codeJoinTrace struct{ f *os.File }

var codeJoinN atomic.Uint64

func (t *codeJoinTrace) write(e map[string]any) {
	dir := os.Getenv("RELAYTRACE")
	if dir == "" {
		return
	}
	if t.f == nil {
		f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("codejoin-%d.ndjson", codeJoinN.Add(1))), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- the test's own trace dir
		if err != nil {
			panic(err)
		}
		t.f = f
	}
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	if _, err := t.f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}

// open: a share opened on channel c with placement at (CodeJoin Open).
func (t *codeJoinTrace) open(c int, at At) {
	if at != (At{}) {
		t.write(map[string]any{"ev": "Open", "c": c, "r": at.Relay, "d": at.Digits})
	}
}

// join: a claim of channel c split as at; spent: it took the share's
// attempt (CodeJoin Join).
func (t *codeJoinTrace) join(c int, at At, spent bool) {
	if at != (At{}) {
		t.write(map[string]any{"ev": "Join", "c": c, "r": at.Relay, "d": at.Digits, "spent": spent})
	}
}
