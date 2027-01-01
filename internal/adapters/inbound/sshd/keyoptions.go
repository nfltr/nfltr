// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// keyOptions are the authorized_keys options of one key (sshd(8),
// AUTHORIZED_KEYS FILE FORMAT) that limit it. The server offers no port,
// agent or X11 forwarding to any key, so no-port-forwarding,
// no-agent-forwarding and no-X11-forwarding hold already.
type keyOptions struct {
	command string    // command=: run for every session instead of the client's
	noPTY   bool      // no-pty, restrict: no terminal
	expiry  time.Time // expiry-time=: refused after this, when hasExpiry
	// hasExpiry: expiry is set (year 1 is the zero time.Time, not "none")
	hasExpiry bool
}

// keyOptionsKey indexes ssh.Permissions.ExtraData.
type keyOptionsKey struct{}

// parseKeyOptions reads the options ssh.ParseAuthorizedKey returns, in
// order (restrict,pty gives the terminal back; pty,restrict does not). An
// option the server does not implement is an error, never ignored.
func parseKeyOptions(options []string) (keyOptions, error) {
	var o keyOptions
	for _, opt := range options {
		name, value, hasValue := strings.Cut(opt, "=")
		name = strings.ToLower(name)
		switch name {
		case "restrict", "no-pty", "pty", "no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding":
			if hasValue {
				return o, fmt.Errorf("option %q takes no value", name)
			}
		}
		switch name {
		case "restrict", "no-pty":
			o.noPTY = true
		case "pty":
			o.noPTY = false
		case "no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding":
		case "command":
			v, err := dequote(name, value, hasValue)
			if err != nil {
				return o, err
			}
			if o.command != "" {
				return o, errors.New(`option "command" given twice`)
			}
			if v == "" {
				return o, errors.New(`option "command" is empty`)
			}
			o.command = v
		case "expiry-time":
			v, err := dequote(name, value, hasValue)
			if err != nil {
				return o, err
			}
			t, err := parseExpiry(v)
			if err != nil {
				return o, err
			}
			if !o.hasExpiry || t.Before(o.expiry) {
				o.expiry, o.hasExpiry = t, true
			}
		case "from":
			return o, errors.New(`option "from" is not supported: nfltr serve --ssh does not see the client's address`)
		default:
			return o, fmt.Errorf("option %q is not supported", name)
		}
	}
	return o, nil
}

// dequote reads a "quoted" option value; \" is a quote (OpenSSH's
// opt_dequote).
func dequote(name, value string, hasValue bool) (string, error) {
	if !hasValue || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", fmt.Errorf("option %q needs a quoted value", name)
	}
	return strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`), nil
}

// parseExpiry reads YYYYMMDD[HHMM[SS]], local time, or UTC with a Z suffix
// (sshd(8) expiry-time).
func parseExpiry(v string) (time.Time, error) {
	loc := time.Local
	if s, ok := strings.CutSuffix(v, "Z"); ok {
		v, loc = s, time.UTC
	}
	layout := map[int]string{8: "20060102", 12: "200601021504", 14: "20060102150405"}[len(v)]
	if layout == "" {
		return time.Time{}, fmt.Errorf(`option "expiry-time" %q is not YYYYMMDD[HHMM[SS]][Z]`, v)
	}
	t, err := time.ParseInLocation(layout, v, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf(`option "expiry-time" %q: %w`, v, err)
	}
	return t, nil
}
