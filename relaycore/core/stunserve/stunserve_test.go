// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package stunserve

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/webrtc/v4"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestAnswerMapsTheSender: a Binding request from an IPv4 or IPv6 sender
// gets the sender's address back, decoded by pion/stun with its
// FINGERPRINT checked; anything else gets nothing.
func TestAnswerMapsTheSender(t *testing.T) {
	t.Parallel()
	for _, from := range []*net.UDPAddr{{IP: net.IPv4(203, 0, 113, 7), Port: 40000}, {IP: net.ParseIP("2001:db8::7"), Port: 1}} {
		req := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.NewSoftware("x"), stun.Fingerprint)
		raw := Answer(req.Raw, from)
		if raw == nil {
			t.Fatalf("%v: no answer to a Binding request", from)
		}
		res := &stun.Message{Raw: raw}
		if err := res.Decode(); err != nil {
			t.Fatal(err)
		}
		if res.Type != stun.BindingSuccess || res.TransactionID != req.TransactionID {
			t.Fatalf("answer %v %x; want a Binding success for %x", res.Type, res.TransactionID, req.TransactionID)
		}
		if err := stun.Fingerprint.Check(res); err != nil {
			t.Fatalf("%v: fingerprint: %v", from, err)
		}
		var xa stun.XORMappedAddress
		if err := xa.GetFrom(res); err != nil || !xa.IP.Equal(from.IP) || xa.Port != from.Port {
			t.Fatalf("mapped %v:%d (%v); want %v", xa.IP, xa.Port, err, from)
		}
		if len(raw) > 52 {
			t.Fatalf("answer of %d bytes; at most 52", len(raw))
		}
	}
	from := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 40000}
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	cookie := append([]byte(nil), req.Raw...)
	cookie[4] ^= 1
	long := append(append([]byte(nil), req.Raw...), 0, 0, 0, 0)
	ind := stun.MustBuild(stun.TransactionID, stun.NewType(stun.MethodBinding, stun.ClassIndication))
	ok := stun.MustBuild(stun.TransactionID, stun.BindingSuccess)
	for name, b := range map[string][]byte{"indication": ind.Raw, "response": ok.Raw, "not stun": []byte("GET / HTTP/1.1\r\n\r\n"),
		"short": req.Raw[:10], "wrong cookie": cookie, "length mismatch": long} {
		if Answer(b, from) != nil {
			t.Errorf("%s: answered; want nothing", name)
		}
	}
	if Answer(req.Raw, &net.TCPAddr{IP: from.IP, Port: from.Port}) != nil {
		t.Error("answered a non-UDP sender")
	}
}

// TestTwoNATsGoDirect: two peers, each behind its own NAT (port
// restricted cone: endpoint-independent mapping, address-and-port
// dependent filtering), learn their server-reflexive candidates from the
// relay's STUN alone and connect directly (srflx to srflx). Without the
// relay's STUN the same two find no pair (the witness that the NATs keep
// them apart).
func TestTwoNATsGoDirect(t *testing.T) {
	t.Parallel()
	for _, withSTUN := range []bool{true, false} {
		want := "failed"
		if withSTUN {
			want = "srflx-srflx"
		}
		if err := stalltest.Try(t, func() error { // the two ends give up after some seconds
			a, b, stunAddr := natLab(t)
			if got := connect(t, a, b, stunAddr, withSTUN); got != want {
				return errors.New(got)
			}
			return nil
		}); err != nil {
			t.Fatalf("with the relay's STUN %v: %v, want %s", withSTUN, err, want)
		}
	}
}

// logs is the lab routers' (quiet: errors only).
var logs = &logging.DefaultLoggerFactory{DefaultLogLevel: logging.LogLevelError}

// natLab is the WAN with the relay (198.51.100.4, STUN on 3478) and two LANs
// behind their NATs (198.51.100.10, 198.51.100.11).
func natLab(t *testing.T) (a, b *vnet.Net, stunAddr string) {
	t.Helper()
	wan, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "198.51.100.0/24", LoggerFactory: logs})
	if err != nil {
		t.Fatal(err)
	}
	relay, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"198.51.100.4"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := wan.AddNet(relay); err != nil {
		t.Fatal(err)
	}
	nat := &vnet.NATType{MappingBehavior: vnet.EndpointIndependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
	lan := func(pub, cidr, ip string) *vnet.Net {
		r, err := vnet.NewRouter(&vnet.RouterConfig{StaticIPs: []string{pub}, CIDR: cidr, NATType: nat, LoggerFactory: logs})
		if err != nil {
			t.Fatal(err)
		}
		n, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{ip}})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.AddNet(n); err != nil {
			t.Fatal(err)
		}
		if err := wan.AddRouter(r); err != nil {
			t.Fatal(err)
		}
		return n
	}
	a = lan("198.51.100.10", "10.0.1.0/24", "10.0.1.2")
	b = lan("198.51.100.11", "10.0.2.0/24", "10.0.2.2")
	if err := wan.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wan.Stop() })
	pc, err := relay.ListenPacket("udp4", "198.51.100.4:3478")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(pc) }()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done // vnet's closed conn is not net.ErrClosed: Serve returns its error

	})
	return a, b, "198.51.100.4:3478"
}

// connect offers from a to b (no trickle: each description carries its
// candidates) and reports the selected pair's candidate types, or
// "failed".
func connect(t *testing.T, a, b *vnet.Net, stunAddr string, withSTUN bool) string {
	t.Helper()
	var servers []webrtc.ICEServer
	if withSTUN {
		servers = []webrtc.ICEServer{{URLs: []string{"stun:" + stunAddr}}}
	}
	peer := func(n *vnet.Net) *webrtc.PeerConnection {
		se := webrtc.SettingEngine{}
		se.SetNet(n)
		se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
		se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
		se.SetICETimeouts(2*time.Second, 4*time.Second, 500*time.Millisecond)
		pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{ICEServers: servers})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	pa, pb := peer(a), peer(b)
	state := make(chan webrtc.PeerConnectionState, 8)
	pa.OnConnectionStateChange(func(s webrtc.PeerConnectionState) { state <- s })
	if _, err := pa.CreateDataChannel("x", nil); err != nil {
		t.Fatal(err)
	}
	local := func(pc *webrtc.PeerConnection, d webrtc.SessionDescription) webrtc.SessionDescription {
		g := webrtc.GatheringCompletePromise(pc)
		if err := pc.SetLocalDescription(d); err != nil {
			t.Fatal(err)
		}
		<-g
		return *pc.LocalDescription()
	}
	offer, err := pa.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pb.SetRemoteDescription(local(pa, offer)); err != nil {
		t.Fatal(err)
	}
	answer, err := pb.CreateAnswer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pa.SetRemoteDescription(local(pb, answer)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		select {
		case s := <-state:
			switch s {
			case webrtc.PeerConnectionStateConnected:
				p, err := pa.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
				if err != nil || p == nil {
					t.Fatalf("connected without a selected pair: %v", err)
				}
				return p.Local.Typ.String() + "-" + p.Remote.Typ.String()
			case webrtc.PeerConnectionStateFailed:
				return "failed"
			}
		case <-ctx.Done():
			t.Fatal("no connected or failed state within 20 s")
		}
	}
}
