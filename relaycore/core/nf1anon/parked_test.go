// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// parkLab is a registry with the class on and a clock of the test's.
type parkLab struct {
	*testing.T
	r   *Registry
	now time.Time
}

func newParkLab(t *testing.T, s ParkedSettings) *parkLab {
	l := &parkLab{T: t, now: time.Unix(1e9, 0)}
	s.Enabled = true
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	def(&s.Max, 10)
	def(&s.SourceMax, 2)
	def(&s.PrefixMax, 4)
	def(&s.NewKeys, 100)
	def(&s.BucketBytes, 1000)
	if s.NewKeyEvery == 0 {
		s.NewKeyEvery = time.Hour
	}
	if s.LegBytes == 0 {
		s.LegBytes = 1000
	}
	if s.Idle == 0 {
		s.Idle = 30 * 24 * time.Hour
	}
	l.r = New(Settings{Enabled: true, Lifetime: time.Hour, LegBytes: 1 << 20, LegTime: time.Minute, BucketBytes: 1 << 20,
		Max: 2, SourceMax: 2, SourceRate: 100, SourceBurst: 100, Parked: s}, []string{"relay.test"})
	l.r.now = func() time.Time { return l.now }
	return l
}

// computer is one key's holder.
type computer struct {
	decl, reg, id string
	release       func()
}

func (l *parkLab) mint() *computer {
	l.Helper()
	a, _, err := nf1.Mint("relay.test")
	if err != nil {
		l.Fatal(err)
	}
	rid := a.Address().RID
	return &computer{
		decl: agentservices.Format([]agentservices.Decl{{Name: "inbox", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}}),
		reg:  agentservices.FormatReg(rid, a.RegistrationProof()), id: AgentID(rid)}
}

// park registers c from ip as an address that stays; its earlier connection,
// if any, is left as one that died unseen.
func (l *parkLab) park(c *computer, ip string) error {
	_, release, err := l.r.Register(c.decl, []string{c.reg}, net.ParseIP(ip), true, true)
	if err == nil {
		c.release = release
	}
	return err
}

func (l *parkLab) must(err error) {
	l.Helper()
	if err != nil {
		l.Fatal(err)
	}
}

func (l *parkLab) refused(what string, err error) {
	l.Helper()
	if err == nil {
		l.Fatalf("%s was taken", what)
	}
}

// spec/ParkedAddr.tla SourceBounded, ClassBounded; and an IPv6 /48 is not
// 65,536 networks.
func TestParkedPlaces(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{Max: 5})
	a, b := l.mint(), l.mint()
	l.must(l.park(a, "192.0.2.1"))
	l.must(l.park(b, "192.0.2.1"))
	l.refused("a third address of one network", l.park(l.mint(), "192.0.2.1"))
	b.release()
	l.must(l.park(l.mint(), "192.0.2.1"))
	for i := range 3 {
		l.must(l.park(l.mint(), fmt.Sprintf("2001:db8:1:%d::7", i)))
	}
	l.refused("a sixth address of a class of five", l.park(l.mint(), "198.51.100.1"))

	l = newParkLab(t, ParkedSettings{Max: 100})
	for i := range 4 {
		l.must(l.park(l.mint(), fmt.Sprintf("2001:db8:1:%d::7", i)))
	}
	l.refused("a fifth address of one /48", l.park(l.mint(), "2001:db8:1:9::7"))
	l.must(l.park(l.mint(), "2001:db8:2::7"))
}

// A full home comes back to a relay that restarted, all of it at once and in
// any order: to that relay every key is new.
func TestParkedHomeComesBackAfterARestart(t *testing.T) {
	t.Parallel()
	home := ParkedSettings{Max: 2000, SourceMax: 8, PrefixMax: 64, NewKeys: 8}
	l := newParkLab(t, home)
	var devices []*computer
	for range 8 {
		c := l.mint()
		l.must(l.park(c, "192.0.2.1"))
		devices = append(devices, c)
	}
	l.refused("a ninth address of one network", l.park(l.mint(), "192.0.2.1"))
	l.must(l.park(l.mint(), "192.0.2.2"))

	l.r = newParkLab(t, home).r
	for i := range devices {
		l.must(l.park(devices[len(devices)-1-i], "192.0.2.1"))
	}
	l.refused("a ninth address after the restart", l.park(l.mint(), "192.0.2.1"))
}

// ShareKeepsItsPlace: with the class full, a share's address registers as
// before, and the other way round.
func TestParkedTakesNoSharesPlace(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{Max: 2})
	share := func(ip string) error {
		c := l.mint()
		_, _, err := l.r.Register(c.decl, []string{c.reg}, net.ParseIP(ip), true, false)
		return err
	}
	l.must(l.park(l.mint(), "192.0.2.1"))
	l.must(l.park(l.mint(), "192.0.2.1"))
	l.must(share("192.0.2.1"))
	l.must(share("192.0.2.1"))
	l.refused("a third share of a class of two", share("192.0.2.2"))
}

// OwnGhostNeverRefuses: a computer whose connection died unseen comes back at
// a full network, also from another one, and the old connection's end takes
// nothing from the new one.
func TestParkedComesBackBesideItsOwnGhost(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{Max: 2})
	a, b := l.mint(), l.mint()
	l.must(l.park(a, "192.0.2.1"))
	l.must(l.park(b, "192.0.2.1"))
	ghost := a.release
	l.must(l.park(a, "192.0.2.1"))
	ghost()
	if !l.r.Parked(a.id) {
		t.Fatal("the end of the old connection ended the new one's registration")
	}
	l.refused("a third address after the ghost's end", l.park(l.mint(), "192.0.2.1"))
	ghost = a.release
	l.must(l.park(a, "198.51.100.1")) // the laptop moved
	ghost()
	l.must(l.park(b, "192.0.2.1"))
	if got := l.r.parked.sources[netip.MustParseAddr("192.0.2.1")].open; got != 1 {
		t.Fatalf("%d addresses counted at the network one left, want 1", got)
	}
}

// BudgetHolds: a key's bytes are one bucket, over its sessions and over its
// registrations.
func TestParkedBytes(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{BucketBytes: 1000, LegBytes: 600})
	c := l.mint()
	l.must(l.park(c, "192.0.2.1"))
	take := func(n, want int) {
		t.Helper()
		if got, _ := l.r.Leg(c.id, nil).Take(n); got != want {
			t.Fatalf("%d of %d bytes carried, want %d", got, n, want)
		}
	}
	take(5000, 600) // the leg's
	c.release()
	l.must(l.park(c, "192.0.2.1"))
	take(500, 400) // what the bucket has left
	take(1, 0)
	l.must(l.park(l.mint(), "192.0.2.1"))
}

// NewKeysCost.
func TestParkedNewKeysCost(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{NewKeys: 2, NewKeyEvery: time.Hour})
	a := l.mint()
	l.must(l.park(a, "192.0.2.1"))
	a.release()
	b := l.mint()
	l.must(l.park(b, "192.0.2.1"))
	b.release()
	l.refused("a third new key at once", l.park(l.mint(), "192.0.2.1"))
	l.must(l.park(a, "192.0.2.1")) // known: free
	l.must(l.park(l.mint(), "192.0.2.2"))
	l.now = l.now.Add(time.Hour)
	l.must(l.park(l.mint(), "192.0.2.1"))
}

// IdleEnds: nobody reached it for 30 days; a visit starts them again.
func TestParkedIdleEnds(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	l := newParkLab(t, ParkedSettings{Idle: 30 * day})
	c := l.mint()
	l.must(l.park(c, "192.0.2.1"))
	l.now = l.now.Add(29 * day)
	l.r.Leg(c.id, nil).End()
	l.now = l.now.Add(29 * day)
	l.must(l.park(c, "192.0.2.1"))
	l.now = l.now.Add(day)
	l.refused("an address nobody reached for 30 days", l.park(c, "192.0.2.1"))
	if l.r.parked.open != 0 {
		t.Fatalf("%d places taken after its end", l.r.parked.open)
	}
	l.must(l.park(c, "192.0.2.1")) // a new one
}

// ReportEnds: at once, for good, in both classes; taken back, it may come
// again.
func TestParkedReportEnds(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{})
	c, other := l.mint(), l.mint()
	l.must(l.park(c, "192.0.2.1"))
	ended := 0
	forget := l.r.OnBar(c.id, func() { ended++ })
	l.r.OnBar(other.id, func() { t.Error("another address ended") })
	l.r.Bar(c.id, true)
	if ended != 1 {
		t.Fatalf("its connection was ended %d times, want once", ended)
	}
	forget()
	c.release()
	l.refused("a reported address", l.park(c, "192.0.2.1"))
	_, _, err := l.r.Register(c.decl, []string{c.reg}, net.ParseIP("192.0.2.9"), true, false)
	l.refused("a reported address as a share's", err)
	l.r.OnBar(c.id, func() { ended++ }) // it registered as the report came
	if ended != 2 {
		t.Fatal("a connection that came with the report lives on")
	}
	l.r.Bar(c.id, false)
	l.must(l.park(c, "192.0.2.1"))
}

// OffEnds: with the class off nothing of it registers.
func TestParkedOff(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{})
	l.r.s.Parked.Enabled = false
	l.refused("an address with the class off", l.park(l.mint(), "192.0.2.1"))
}

// A key that registers as a share's address gives its place up.
func TestParkedKeyChangesClass(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{Max: 1})
	c := l.mint()
	l.must(l.park(c, "192.0.2.1"))
	_, release, err := l.r.Register(c.decl, []string{c.reg}, net.ParseIP("192.0.2.1"), true, false)
	l.must(err)
	if l.r.Parked(c.id) || l.r.parked.open != 0 {
		t.Fatal("it holds a place in both classes")
	}
	c.release()
	l.must(l.park(c, "192.0.2.1"))
	release()
	if !l.r.Parked(c.id) {
		t.Fatal("the end of its share's connection ended its place")
	}
}

// What the relay remembers is bounded, whatever comes.
func TestParkedMemoryIsBounded(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{Max: 2, PrefixMax: 2, NewKeyEvery: 1000 * time.Hour})
	stays := l.mint()
	l.must(l.park(stays, "192.0.2.1"))
	for i := range 50 {
		c := l.mint()
		l.must(l.park(c, fmt.Sprintf("2001:db8:%x::1", i)))
		l.r.Leg(c.id, nil).Take(100)
		c.release()
	}
	if k, s := len(l.r.parked.keys), len(l.r.parked.sources); k > 9 || s > 11 {
		t.Fatalf("%d keys and %d networks remembered for a class of 2", k, s)
	}
	if !l.r.Parked(stays.id) {
		t.Fatal("the address that stayed was forgotten")
	}
}

// A connection that declares several addresses is ended by a report on any of
// them, and none of them stays: its limits are one address's.
func TestParkedBesideAnother(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{})
	a, b := l.mint(), l.mint()
	both := a.decl + "," + strings.Replace(b.decl, "inbox", "other", 1)
	register := func(stays bool) error {
		_, _, err := l.r.Register(both, []string{a.reg, b.reg}, net.ParseIP("192.0.2.1"), true, stays)
		return err
	}
	l.refused("two addresses that stay on one connection", register(true))
	l.must(register(false))
	if got := Declared(both); len(got) != 2 || got[0] != a.id || got[1] != b.id {
		t.Errorf("declared %q", got)
	}
	l.r.Bar(b.id, true)
	l.refused("a reported address behind another", register(false))
}
