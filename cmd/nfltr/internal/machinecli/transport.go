// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"crypto/tls"
	"net/http"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// Transport is c.TransportFor(base) (nil: the relay's pin,
// c.Transport) whose round-trip errors are c.Refusal's: past the 90-day
// grace the renewal is refused for good and the expired certificate's
// connection closes at once (machinecred closes one at its end), so the
// relay's 401 never arrives; the command still ends with the machine's
// refusal (ErrRefused, exit 2), not a network error
// (guard TestPresenceOfARefusedExpiredCertificateIsAnAuthError).
// ponytail: drop once relay client machinecred arms no close for a
// certificate already past its end.
func Transport(c *Credential, base *tls.Config) http.RoundTripper {
	t := c.Transport()
	if base != nil {
		t = c.TransportFor(base)
	}
	return refusing{c: c, rt: t}
}

// HTTPClient is a client over Transport(c, nil), bounded only by each
// call's context.
func HTTPClient(c *Credential) *http.Client {
	return relaytrust.Client(&http.Client{Transport: Transport(c, nil)})
}

type refusing struct {
	c  *Credential
	rt http.RoundTripper
}

func (r refusing) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.rt.RoundTrip(req)
	if err != nil {
		return nil, r.c.Refusal(err)
	}
	return resp, nil
}
