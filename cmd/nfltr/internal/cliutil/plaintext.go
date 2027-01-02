// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"net/netip"
	"strings"
)

// RefusePlaintext refuses a relay reached without TLS (--tls=false,
// RPC_TLS=false or an http:// address) unless it is on this machine: anyone
// on the way could read and change the traffic and take the credential.
func RefusePlaintext(server string, useTLS bool) error {
	server = strings.TrimSpace(server)
	if strings.HasPrefix(server, "https://") || useTLS && !strings.HasPrefix(server, "http://") {
		return nil
	}
	host, port := ParseGRPCServer(server)
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil && a.Unmap().IsLoopback() || strings.EqualFold(host, "localhost") {
		return nil
	}
	return fmt.Errorf("the relay %s:%d is not on this machine, and without TLS anyone on the way could read and change what you send: "+
		"drop --tls=false and http://, and unset RPC_TLS; a relay of your own with a certificate of its own is trusted by its fingerprint: nfltr login --relay HOST:PORT --cert-sha256 FINGERPRINT", host, port)
}
