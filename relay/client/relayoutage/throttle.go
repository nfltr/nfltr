// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayoutage

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// Throttled wraps base so a request the relay throttles (429 Too Many
// Requests) is resent after the answer's Retry-After (1 s when it names none)
// until it is answered otherwise. A 429 is sent before the request is handled,
// so resending is safe for any method. It is bounded by the request's context
// and Budget: a Retry-After that would pass either returns the 429. A body is
// resent only when the request can replay it (GetBody, as http.NewRequest
// sets for bytes, strings and no body).
func Throttled(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = relaytrust.Transport(os.Getenv(relaytrust.PinEnv))
	}
	return throttledTransport{base: base}
}

type throttledTransport struct{ base http.RoundTripper }

func (t throttledTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	deadline := time.Now().Add(Budget)
	if d, ok := req.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	for {
		resp, err := t.base.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || (req.Body != nil && req.GetBody == nil) {
			return resp, err
		}
		wait := retryAfter(resp.Header.Get("Retry-After"))
		if time.Now().Add(wait).After(deadline) {
			return resp, nil
		}
		_ = resp.Body.Close()
		if req.Body != nil {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				return nil, bodyErr
			}
			req = req.Clone(req.Context())
			req.Body = body
		}
		timer := time.NewTimer(wait)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}
	}
}

// retryAfter reads Retry-After as seconds or an HTTP date; 1 s otherwise. It
// is at least 1 s (a relay that says 0 is not asked in a loop) and at most
// maxRetryAfter, which no Budget waits out.
func retryAfter(v string) time.Duration {
	wait := time.Second
	if s, err := strconv.ParseInt(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) { // out of range: the nearest int64
		wait = time.Duration(min(max(s, 1), int64(maxRetryAfter/time.Second))) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		wait = time.Until(at)
	}
	return min(max(wait, time.Second), maxRetryAfter)
}

const maxRetryAfter = time.Hour
