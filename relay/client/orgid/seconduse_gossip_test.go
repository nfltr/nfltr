// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A member machine that is no admin makes an add code for its own person
// (orglog: "a machine of the person within its own groups makes a code"),
// redeems it once through the issuer, and later signs a second redeem with
// the code's key beside the first, with a lower id, and hands that line to
// the serving machine in its session's head exchange. The serving machine
// holds the line and refuses it: its chain stays the issuer's, it admits
// the machines logged after the first redeem as before, across the next
// sessions, the signer's removal and a restart.
func TestMemberGossipsASecondRedeemAndTheFleetDropsLaterEntries(t *testing.T) {
	t.Parallel()
	f := newGossipFleet(t)
	now := time.Now()
	anaChain := []*x509.Certificate{f.anaCert, f.o.iss}
	admitted := func(m *Identity) error {
		_, err := m.CheckClient(anaChain, []string{"pg"}, time.Now())
		return err
	}

	// bob's machine key signs a code for its own person in its own group;
	// the code's key redeems it for bob-2. Then the organisation goes on:
	// the root adds carol's machine.
	v, ok := leafKeys.Load(string(f.bobCert.Raw))
	if !ok {
		t.Fatal("no key for bob")
	}
	bobKey := v.(ed25519.PrivateKey)
	bobID, err := orglog.KeyID(bobKey.Public())
	check(t, err)
	if _, admin := f.l.log.State().Admins[bobID]; admin {
		t.Fatal("setup: bob's key is an admin")
	}
	codeKey := newKey(t)
	pub := func(k ed25519.PrivateKey) string {
		s, err := orglog.EncodeKey(k.Public())
		check(t, err)
		return s
	}
	code := f.l.sign(bobKey, orglog.OpCode, orglog.Code{Key: pub(codeKey), Person: "owner@acme.com", Names: []string{"*"}, May: orglog.Powers(), Groups: []string{"db"}, Expires: t0.Add(24 * time.Hour).Format(time.RFC3339)})
	redeem := f.l.sign(codeKey, orglog.OpRedeem, orglog.Redeem{Key: pub(newKey(t)), Machine: "bob-2"})
	carol, _ := f.o.person(t, "carol", "owner@acme.com", "db")
	f.l.add(carol)
	for _, n := range []string{"web", "ana", "bob"} {
		f.l.write(f.dir(n))
	}
	for _, m := range []*Identity{f.web, f.ana, f.bob} {
		if _, err := m.Reload(now); err != nil {
			t.Fatal(err)
		}
	}
	if err := admitted(f.web); err != nil {
		t.Fatalf("setup: web refuses ana: %v", err)
	}
	if _, err := f.web.CheckClient([]*x509.Certificate{carol, f.o.iss}, []string{"pg"}, time.Now()); err != nil {
		t.Fatalf("setup: web refuses carol: %v", err)
	}

	// bob signs the second redeem on the code's entry, below the first's id.
	ce, err := orglog.Parse(code)
	check(t, err)
	first, err := orglog.Parse(redeem)
	check(t, err)
	body, err := orglog.Body(orglog.Redeem{Key: pub(newKey(t)), Machine: "bob-3"})
	check(t, err)
	var second []byte
	for i := 0; second == nil; i++ {
		line, err := orglog.Sign(codeKey, orglog.Entry{V: 1, Org: ce.Org, N: ce.N + 1, Prev: ce.ID(), Op: orglog.OpRedeem,
			At: t0.Add(time.Duration(i) * time.Second).Format(time.RFC3339), Body: body})
		check(t, err)
		if e, err := orglog.Parse(line); err == nil && e.ID() < first.ID() {
			second = line
		}
	}
	// bob's own copy holds it (his log.jsonl), so his client sends it.
	lf := filepath.Join(f.dir("bob"), LogFile)
	b, err := os.ReadFile(lf)
	check(t, err)
	check(t, os.WriteFile(lf, append(b, append(second, '\n')...), 0o600))
	if _, err := f.bob.Reload(now); err != nil {
		t.Fatal(err)
	}

	// bob's session with web. bob's own client holds the line as its
	// log's and sends it only when its head differs; a client that hands
	// it over whatever its head does what TakeGossip takes here.
	_, _ = f.session(t, f.bob, f.bobCert)
	if _, err := f.web.TakeGossip([][]byte{second}, nil, nil); !errors.Is(err, orglog.ErrFork) {
		t.Fatalf("web taking bob's line: %v, want the fork reported", err)
	}
	if kept, _ := os.ReadFile(filepath.Join(f.dir("web"), LogFile)); !bytes.Contains(kept, second) {
		t.Fatal("web did not keep bob's line (a removal on it would not deny after a restart)")
	}
	if _, err := f.web.CheckClient([]*x509.Certificate{carol, f.o.iss}, []string{"pg"}, time.Now()); err != nil {
		t.Errorf("after a member's session web refuses carol, whom the root added: %v", err)
	}
	if err := admitted(f.web); err != nil {
		t.Errorf("after a member's session web refuses ana: %v", err)
	}

	// ana's next session with web: admitted, and ana admits as before.
	cerr, serr := f.session(t, f.ana, f.anaCert)
	if cerr != nil || serr != nil {
		t.Errorf("ana's session with web: client %v, server %v", cerr, serr)
	}
	if _, err := f.ana.CheckClient([]*x509.Certificate{carol, f.o.iss}, []string{"pg"}, time.Now()); err != nil && !strings.Contains(err.Error(), "access rule") {
		t.Errorf("after her session with web ana refuses carol: %v", err)
	}

	// The organisation removes bob's machine, on its own head; web learns it.
	f.l.remove(f.bobCert)
	f.l.write(f.dir("web"))
	check(t, os.WriteFile(filepath.Join(f.dir("web"), LogFile), append(append(bytes.Join(f.l.lines(), []byte("\n")), '\n'), append(second, '\n')...), 0o600))
	restarted := load(t, f.dir("web"))
	f.o.allow(t, restarted, "db")
	if err := admitted(restarted); err != nil {
		t.Errorf("after bob's removal, the root's new checkpoint and a restart, web still refuses ana: %v", err)
	}
}
