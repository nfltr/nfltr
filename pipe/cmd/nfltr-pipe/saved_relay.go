// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// hostedRelay is the relay used when neither --relay, its environment
// variable nor the nfltr config names one (defaultRelay).
const hostedRelay = "nfltr.xyz:443"

// noTestRelay is the relay a test gets when it names none: a test without
// a relay once reached the production one. The
// .invalid name never resolves (RFC 6761): such a test fails at its dial.
const noTestRelay = "a-test-must-name-its-relay.invalid:443"

// defaultRelay is hostedRelay, except in a test (a go test binary, or a
// build with the tests' tag nfltr_teststep): noTestRelay.
func defaultRelay() string {
	if testBuild || flag.Lookup("test.v") != nil {
		return noTestRelay
	}
	return hostedRelay
}

// nfltrConfigPath is p's nfltr config file: $NFLTR_CONFIG, else
// ~/.config/nfltr/nfltr.json.
func nfltrConfigPath(p proc) string {
	if cfg := p.env("NFLTR_CONFIG", ""); cfg != "" {
		return cfg
	}
	if home := p.getenv(homeVar()); home != "" { // as os.UserHomeDir, from p's environment
		return filepath.Join(home, ".config", "nfltr", "nfltr.json")
	}
	return "nfltr.json"
}

// homeVar is the variable naming the home directory (os.UserHomeDir's).
func homeVar() string {
	switch runtime.GOOS {
	case "windows":
		return "USERPROFILE"
	case "plan9":
		return "home"
	}
	return "HOME"
}

// savedRelay is the relay `nfltr login --relay` saved in the nfltr
// config: its address and certificate pin. Only these fields are read;
// nothing of an account.
type savedRelay struct {
	Server string `json:"server"`
	Pin    string `json:"relay_cert_sha256"`
}

// loadSavedRelay is the saved relay; zero when none is saved or the file
// does not parse.
func loadSavedRelay(p proc) savedRelay {
	var s savedRelay
	b, err := os.ReadFile(nfltrConfigPath(p)) // #nosec G304 -- this machine's nfltr config
	if err != nil || json.Unmarshal(b, &s) != nil {
		return savedRelay{}
	}
	s.Server, s.Pin = strings.TrimSpace(s.Server), strings.TrimSpace(s.Pin)
	return s
}
