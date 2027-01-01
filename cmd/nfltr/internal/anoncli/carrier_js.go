// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anoncli

import (
	"net/http"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// carrierDial (a browser): the WebSocket carrier, the one a page can open.
var carrierDial = anonshare.DialWebSocket

// relayHTTP (a browser): the browser's fetch (net/http uses it only for a
// transport without dial hooks), so its TLS: a pin cannot apply here.
func relayHTTP(*env) *http.Client { return http.DefaultClient }

// listPin (a browser): none: a page has no TLS connection of its own to
// take a relay's proof on (the page's origin is its relay).
func listPin(*env, string) string { return "" }
