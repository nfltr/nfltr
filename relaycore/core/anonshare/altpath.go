// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import "net/url"

// AltPath is a relay-advertised alternative path or relay chain for this
// session: an untrusted hint (the relay may lie; the client proves the
// peer end to end with the session's keys). Kind names the offer (AltRelay,
// "chain", or a later one: unknown kinds are kept and ignored); URL is
// where it is.
type AltPath struct {
	Kind string `json:"kind"`
	URL  string `json:"url"`
}

// AltRelay is the code's relay itself, offered with a chained claim's
// answer (core/relaychain): a chained carrier that breaks is dialled
// there, with the same token, at once (spec/AnonChain Switch).
const AltRelay = "relay"

// Bounds of the offers a client keeps from one answer.
const (
	maxAltPaths = 4
	maxAltLen   = 256
)

// altPaths is the offers of a relay's answer a client keeps: at most
// maxAltPaths, each with a kind and an https URL, neither over maxAltLen;
// anything else is dropped (a hint is never an error).
func altPaths(in []AltPath) []AltPath {
	var out []AltPath
	for _, p := range in {
		if len(out) == maxAltPaths {
			break
		}
		u, err := url.Parse(p.URL)
		if p.Kind == "" || len(p.Kind) > maxAltLen || len(p.URL) > maxAltLen || err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// AltPaths is the alternative paths the relay offered with this session's
// open or claim: at most four, each with a kind and an https URL (others
// are dropped). A chained claim's mailbox dials its AltRelay offer when
// its carrier breaks; the others are kept, never dialled.
func (m *HTTPMailbox) AltPaths() []AltPath { return m.alt }
