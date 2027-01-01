// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/simnet"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestShareListenerSaysSo: ListenOptions.Share reaches the agent's service,
// whose sessions then tell their client no instance.
func TestShareListenerSaysSo(t *testing.T) {
	t.Parallel()
	l, _, err := nf1.Mint("relay.example:443")
	if err != nil {
		t.Fatal(err)
	}
	for _, share := range []bool{true, false} {
		svc, err := listenService(Config{Relay: "relay.example:443", Token: "key", Agent: "a"}, "share", ListenOptions{Address: l, Share: share, Direct: DirectOn})
		if err != nil || svc.Share != share {
			t.Errorf("Share %v: the service says %v (%v)", share, svc.Share, err)
		}
	}
}

// TestShareDialExpectsNoInstance: a dial of a share's address
// (Target.Share) reads the path layer's first frame first, as its sender
// writes it, in this version and in the apps in the stores; a dial of
// another address reads its process's instance before it.
func TestShareDialExpectsNoInstance(t *testing.T) {
	t.Parallel()
	for name, share := range map[string]bool{"a share": true, "an address": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				m, _, err := nf1.Mint("relay.example:443")
				if err != nil {
					t.Fatal(err)
				}
				l, err := m.WithDirect()
				if err != nil {
					t.Fatal(err)
				}
				cfg, _, _ := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
					defer s.Close() //nolint:errcheck
					if o.GetNf1Control() {
						<-s.Done()
						return
					}
					if err := l.WriteAnswer(s); err != nil {
						t.Error(err)
						return
					}
					tc, _, err := l.AdmitKind(context.Background(), s)
					if err != nil {
						t.Error(err)
						return
					}
					if !share {
						i := dataplane.NewInstance()
						_, _ = tc.Write(i[:])
					}
					c := pathswitch.Server(tlsStream{tc}, agent.PathRelayed, pathswitch.Config{})
					_, _ = io.Copy(c, c)
					_ = c.Close()
					<-c.Done()
				})
				udp := simnet.NewDatagrams(1, simnet.DatagramFaults{})
				ctx := relaydial.WithUDP(t.Context(), func() net.PacketConn { return udp.Listen("198.51.100.2:40001") })
				d := dialer(t, cfg)
				c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address(), Share: share}, DialOptions{Direct: DirectOn})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write([]byte("the first bytes")); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 15)
				if _, err := io.ReadFull(c, b); err != nil || string(b) != "the first bytes" {
					t.Errorf("read %q, %v", b, err)
				}
				if err := c.Close(); err != nil {
					t.Errorf("close: %v", err)
				}
				_ = d.Close()
			})
		})
	}
}
