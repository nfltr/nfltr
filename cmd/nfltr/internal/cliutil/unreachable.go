// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// RelayUnreachable says in words, with the commands that check and change
// the relay, why a request to the relay at relay got no answer: nothing
// listens there, its name does not resolve, or it did not answer in time.
// Any other error (an answer from the relay) is returned unchanged. A
// client edge that calls the relay over HTTP wraps its errors with it
// (`nfltr services` once printed Go's
// `Get "https://…": dial tcp …: connection refused`).
func RelayUnreachable(err error, relay string) error {
	const fix = "nfltr status checks it; nfltr status shows the saved relay, nfltr login --relay changes it"
	var dns *net.DNSError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("the relay at %s is not running, or the address is wrong (connection refused): %s", relay, fix)
	case errors.As(err, &dns):
		return fmt.Errorf("the relay's name in %s does not resolve (%s): %s", relay, dns.Err, fix)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) || isTimeout(err):
		return fmt.Errorf("the relay at %s did not answer in time: check the network, then %s", relay, fix)
	}
	return err
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
