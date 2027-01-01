// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package svcname is the one name a user gives a service: the dial
// name <where>/<service>, where is a machine or a group of the
// organisation (the issuer keeps the two name sets disjoint), and the same
// name on the machine, <service>.<where>.<org>.nfltr.internal, which the
// local resolver answers. It parses and prints; which of a machine or a
// group <where> is, and the agent that serves it, is the resolver's
// (cmd/nfltr/internal/transportcli.Names). Help, hints and errors take
// their words from here, so the forms are said once.
package svcname

import (
	"fmt"
	"strings"
)

// Suffix is the DNS subtree of local names: under ICANN's private-use
// .internal, not clouds' own .internal zones.
const Suffix = "nfltr.internal"

// Words every surface uses for the forms.
const (
	// Form is the dial name's form.
	Form = "<where>/<service>"
	// Where says what <where> is.
	Where = "<where> is a machine or a group of your organisation"
	// Usage is a want-one-target error's text.
	Usage = "want one target: " + Form + " (" + Where + ") or an nf1... address"
	// Example is a dial name in help text.
	Example = "db/pg"
)

// Labels an agent advertises with the relay (listed, never routed by):
// its machine's name, and each tcp or udp service's port (the key ends
// with the service's session target), which the listing's dial names and
// the local listeners take.
const (
	MachineLabel    = "nfltr.machine"
	PortLabelPrefix = "nfltr.port."
)

// Help is the targets' paragraph of every dialling command's help.
const Help = `<where>/<service> names a service: <where> is a machine of your account
(web-1/pg: that machine's pg) or a group of your organisation (db/pg: any
machine of group db that publishes pg; organisation mode). Machine and
group names differ; a name that is both is refused. A name is always your
own organisation's: a machine another organisation granted this machine
access to is reached with --org and that organisation's id. On this machine the
same service is <service>.<where>.<org>.nfltr.internal (nfltr up's
local_names:). nfltr services lists the names.`

// Name is a service by name.
type Name struct {
	Where   string // a machine or a group
	Service string
}

// String is the dial name, <where>/<service>.
func (n Name) String() string { return n.Where + "/" + n.Service }

// DNS is the name on the machine, <service>.<where>.<org>.nfltr.internal;
// org is the organisation's short name (or its id, o-<hash>).
func (n Name) DNS(org string) string {
	return n.Service + "." + n.Where + "." + org + "." + Suffix
}

// Parse reads a dial name. Every other form (agents, refs,
// <service>@<group>, <machine>.<agent>/<service>) is refused with the one
// form and an example, never accepted as an alias.
func Parse(s string) (Name, error) {
	where, svc, ok := strings.Cut(s, "/")
	switch {
	case strings.Contains(s, "@"):
		return Name{}, fmt.Errorf("%q: name a service as %s (%s), e.g. %s", s, Form, Where, Example)
	case !ok || strings.Contains(svc, "/"):
		return Name{}, fmt.Errorf("%q: %s", s, Usage)
	case !ValidLabel(where):
		return Name{}, fmt.Errorf("invalid <where> %q in %q: a machine or group name (lowercase letters, digits and dashes)", where, s)
	case !ValidService(svc):
		return Name{}, fmt.Errorf("invalid service %q in %q (lowercase letters, digits and dashes, starting with a letter)", svc, s)
	}
	return Name{Where: where, Service: svc}, nil
}

// ParseDNS reads a local name, case-insensitively and with or without the
// root's trailing dot: the name and the organisation label, ok false for a
// name that is not <service>.<where>.<org>.nfltr.internal.
func ParseDNS(host string) (n Name, org string, ok bool) {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	rest, found := strings.CutSuffix(h, "."+Suffix)
	if !found {
		return Name{}, "", false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 || !ValidService(parts[0]) || !ValidLabel(parts[1]) || !ValidLabel(parts[2]) {
		return Name{}, "", false
	}
	return Name{Where: parts[1], Service: parts[0]}, parts[2], true
}

// ValidLabel is a DNS label of lowercase letters, digits and dashes, no
// dash at either end: a machine, group or organisation name.
func ValidLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ValidService is a service name: a ValidLabel starting with a letter.
func ValidService(s string) bool { return ValidLabel(s) && s[0] >= 'a' && s[0] <= 'z' }
