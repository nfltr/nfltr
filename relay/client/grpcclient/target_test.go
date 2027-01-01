// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcclient

import (
	"crypto/tls"
	"testing"

	"google.golang.org/grpc"
)

// TestTargetOfAnIPv6Relay: a relay named by its IPv6 address is a target
// gRPC can dial.
func TestTargetOfAnIPv6Relay(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{"::1": "[::1]:443", "2001:db8::1": "[2001:db8::1]:443", "192.0.2.1": "192.0.2.1:443", "relay.example": "relay.example:443"} {
		for name, dial := range map[string]func() (*grpc.ClientConn, error){
			"token": func() (*grpc.ClientConn, error) { return NewClientConn(false, host, 443) },
			"mTLS": func() (*grpc.ClientConn, error) {
				return NewMTLSClientConn(host, 443, &tls.Config{MinVersion: tls.VersionTLS12})
			},
		} {
			c, err := dial()
			if err != nil {
				t.Errorf("%s, %s: %v", host, name, err)
				continue
			}
			if c.Target() != want {
				t.Errorf("%s, %s: target %s, want %s", host, name, c.Target(), want)
			}
			_ = c.Close()
		}
	}
}
