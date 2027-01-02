// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"net"
	"testing"
)

// TestDirectServerWithoutOrgRefusesOtherNames: a direct listener of a
// machine with no organisation direct service (an address served alone:
// nfltr serve --address --direct on) refuses a handshake for any name but
// an nf1 session's, an organisation peer's punch reaching its port
// included; it never takes the organisation's certificate it does not
// have (a nil Org: the serving process panicked in GetCertificate).
func TestDirectServerWithoutOrgRefusesOtherNames(t *testing.T) {
	t.Parallel()
	d := &directServer{sessions: map[*directSession]struct{}{}}
	for _, name := range []string{"m-peer.example", ""} {
		sc, cc := net.Pipe()
		errc := make(chan error, 1)
		go func() { errc <- tls.Server(sc, d.listenTLS()).Handshake(); _ = sc.Close() }()
		err := tls.Client(cc, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}).Handshake() //nolint:gosec // the server must refuse before any certificate is checked
		_ = cc.Close()
		if err == nil {
			t.Fatalf("name %q: handshake succeeded, want refused", name)
		}
		if serr := <-errc; serr == nil {
			t.Fatalf("name %q: server handshake succeeded, want refused", name)
		}
	}
}
