// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"

	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
)

// RelayOnTCP reports whether dials of t's nf1 address ride TCP to its
// relay because QUIC does not pass there: an HTTP proxy is the way out,
// QUIC failed on this network within quicfirst.FailureTTL, or a dial's
// QUIC that TCP outran is still unanswered. A transfer then gains from
// more sessions at once: each is a TCP connection of its own, and loss
// bounds each connection's rate, not their sum. Ask once a session is
// open: the first dial is what finds out.
func (d *Dialer) RelayOnTCP(ctx context.Context, t Target) bool {
	hostport := d.nf1HostPort(t.Address)
	if d.cfg.DialRelay == nil {
		if proxy, _ := relayProxy(hostport); proxy != nil {
			return true
		}
	}
	r := d.nf1Race(ctx, hostport, nil)
	return r.quic != nil && r.key != "" && (quicfirst.FailedRecently(r.failures, r.key) || quicfirst.Unanswered(r.failures, r.key))
}
