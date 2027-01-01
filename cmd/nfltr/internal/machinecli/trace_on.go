// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build identitytrace

package machinecli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// Trace mode (go test -tags identitytrace, IDENTITYTRACE=<dir>) appends one
// JSON line per identity step to <dir>/<pid>.ndjson: an enrolment saved
// (enrol), refused over a good certificate (refuse) or let through by
// --replace (replace), each verdict nfltr status shows (verdict), and each
// logout (logout, TraceLogout).
// scripts/spec-identity.sh traces checks them with
// spec/identity/TraceIdentity.tla. c is the config directory: one per test.
var traceMu sync.Mutex

func trace(ev string, good bool, v verdictFacts) {
	out := os.Getenv("IDENTITYTRACE")
	if out == "" {
		return
	}
	b, _ := json.Marshal(struct {
		Ev       string `json:"ev"`
		C        string `json:"c"`
		Good     bool   `json:"good"`
		Has      bool   `json:"has"`
		Same     bool   `json:"same"`
		Expired  bool   `json:"expired"`
		Problems int    `json:"problems"`
		Fixed    bool   `json:"fixed"`
		Copied   bool   `json:"copied"`
	}{ev, dir(), good, v.has, v.same, v.expired, v.problems, v.fixed, v.copied})
	writeTrace(out, b)
}

// TraceLogout records one logout (fleetcli logoutRun).
func TraceLogout(l LogoutStep) {
	out := os.Getenv("IDENTITYTRACE")
	if out == "" {
		return
	}
	b, _ := json.Marshal(struct {
		Ev string `json:"ev"`
		C  string `json:"c"`
		LogoutStep
	}{"logout", dir(), l})
	writeTrace(out, b)
}

func writeTrace(out string, b []byte) {
	traceMu.Lock()
	defer traceMu.Unlock()
	f, err := os.OpenFile(filepath.Join(out, strconv.Itoa(os.Getpid())+".ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		panic(err)
	}
}
