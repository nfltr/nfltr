// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaytrust

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Client is hc (nil: http.DefaultClient; copied, never changed) for calls to
// a relay: what a call sends (a message, an enrolment code, a pass) goes to
// the relay the caller named and to no host the relay's answer names. A
// redirect is an error, but for the one a relay makes of its own API when
// its accounts service is apart: once, over https, to dashboard.<a domain>, all
// else of the request the same. A CheckRedirect of hc's own
// stays. Every HTTP client of a relay is one of these
// (cmd/nfltr TestRelayClientsFollowNoRedirect).
func Client(hc *http.Client) *http.Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	c := *hc
	if c.CheckRedirect == nil {
		c.CheckRedirect = checkRedirect
	}
	return &c
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	from := via[0].URL
	if len(via) == 1 && req.Method == via[0].Method && dashboardHop(from, req.URL) {
		return nil
	}
	return fmt.Errorf("%s sent this request on to %q, a host it chose; nothing was sent there (nfltr status shows the relay in use)", from.Host, req.URL.Host)
}

// dashboardHop reports whether to is from on a relay's dashboard host, all
// else the same: a relay whose accounts service runs apart answers its
// machines API and its IdP so. That host is dashboard.<its share domain>,
// which need not be under the name the relay is called by. Over https only,
// so nothing is sent before the host proved that name (or the relay's pinned
// certificate): no service on this machine or its network can.
//
// Remove this exception, so that no redirect is followed, once every relay
// in use carries those calls to its accounts service itself instead of
// redirecting them (serveAccountsPath in the relay server): until then
// nfltr machines and nfltr groups need it.
func dashboardHop(from, to *url.URL) bool {
	same := *from
	same.Host = to.Host // nosemgrep: shared-url-struct-mutation -- same is a copy of *from
	return to.Scheme == "https" && strings.HasPrefix(to.Hostname(), "dashboard.") && to.Port() == from.Port() && to.String() == same.String()
}
