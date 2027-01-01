// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// boundShare opens a share on rv, claims it, passes the handshake and
// binds a fresh nf1 address at relay.test to it (W2): the sender's end
// and the rid.
func boundShare(t *testing.T, rv *anonshare.Rendezvous) (*anonshare.RelayEnd, [16]byte) {
	t.Helper()
	ctx := context.Background()
	o, err := rv.Open(anonshare.KindShare, netip.MustParseAddr("192.0.2.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := rv.ClaimChannel(o.Channel, anonshare.At{}, netip.MustParseAddr("198.51.100.7"))
	if err != nil {
		t.Fatal(err)
	}
	s := o.Mailbox.(*anonshare.RelayEnd)
	for _, step := range []struct {
		from, to *anonshare.RelayEnd
		f        anonshare.Frame
	}{
		{r, s, anonshare.Frame{Kind: anonshare.FramePAKE, Body: make([]byte, 33)}},
		{s, r, anonshare.Frame{Kind: anonshare.FramePAKE, Body: make([]byte, 33)}},
		{r, s, anonshare.Frame{Kind: anonshare.FrameConfirm, Body: make([]byte, 32)}},
		{s, r, anonshare.Frame{Kind: anonshare.FrameConfirm, Body: make([]byte, 32)}},
	} {
		if err := step.from.Send(ctx, step.f); err != nil {
			t.Fatal(err)
		}
		if _, err := step.to.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	rid := l.Address().RID
	set, err := carriage.Encode([]carriage.Token{{Type: carriage.NF1Bind, Bytes: append(rid[:], l.RegistrationProof()...)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(ctx, anonshare.Frame{Kind: anonshare.FrameBind, Body: set}); err != nil {
		t.Fatal(err)
	}
	return s, rid
}

// TestBoundLegIsTheShares (W5): a relayed leg to a bound rid's agent is
// budgeted as its share (not LegBytes, no leg time limit); when the box
// ends, the open leg ends and a new one is refused; an unbound rid keeps
// NF1Anon's budget.
func TestBoundLegIsTheShares(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}
		rv := anonshare.NewRendezvous(lim, nil)
		rv.NF1Hosts = []string{"relay.test"}
		r := New(Settings{Enabled: true, Lifetime: time.Hour, LegBytes: 10, LegTime: time.Minute, BucketBytes: 10, BucketRate: 1}, []string{"relay.test"})
		r.BindShares(rv)
		s, rid := boundShare(t, rv)
		leg := r.Leg(AgentID(rid), nil)
		if leg == nil || leg.Time != 0 {
			t.Fatalf("a bound rid's leg: %+v, want one with no time limit", leg)
		}
		if n, _ := leg.Take(1 << 20); n != 1<<20 {
			t.Fatalf("a bound rid's leg carried %d of 1 MiB; the share's cap is 1 GiB, LegBytes (10) is not its budget", n)
		}
		cut := make(chan struct{})
		leg.OnUnbind(func() { close(cut) })
		if err := s.Send(context.Background(), anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(anonshare.ReasonDone)}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-cut:
		default:
			t.Fatal("the open leg did not end with its box")
		}
		if n, _ := leg.Take(1); n != 0 {
			t.Fatalf("the leg carried %d bytes after its box ended", n)
		}
		again := r.Leg(AgentID(rid), nil)
		refused := make(chan struct{})
		again.OnUnbind(func() { close(refused) })
		synctest.Wait()
		select {
		case <-refused:
		default:
			t.Fatal("a new leg to an unbound rid was not refused")
		}
		if n, _ := again.Take(1); n != 0 {
			t.Fatalf("a new leg after the box ended carried %d bytes", n)
		}
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		anon := r.Leg(AgentID(l.Address().RID), nil)
		if anon.Time != time.Minute {
			t.Fatalf("an unbound rid's leg time %v, want LegTime", anon.Time)
		}
		if n, _ := anon.Take(100); n != 10 {
			t.Fatalf("an unbound rid's leg carried %d of 100, want LegBytes (10)", n)
		}
	})
}
