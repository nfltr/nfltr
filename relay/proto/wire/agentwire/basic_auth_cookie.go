// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentwire

import (
	"net/http"
	"strings"
)

// BasicAuthCookie is the session cookie an agent gives a visitor who signed
// in to a tunnel with --basic-auth. It is the tunnel's credential, never the
// service's to see (DropBasicAuthCookie).
const BasicAuthCookie = "_nfltr_auth"

// DropBasicAuthCookie removes BasicAuthCookie from a request's header h and
// leaves every other cookie as it came.
func DropBasicAuthCookie(h http.Header) {
	var lines []string
	for _, line := range h["Cookie"] {
		var kept []string
		dropped := false
		for part := range strings.SplitSeq(line, ";") {
			if name, _, _ := strings.Cut(part, "="); strings.TrimSpace(name) == BasicAuthCookie {
				dropped = true
				continue
			}
			kept = append(kept, part)
		}
		if dropped {
			line = strings.TrimSpace(strings.Join(kept, ";"))
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		h.Del("Cookie")
		return
	}
	h["Cookie"] = lines
}
