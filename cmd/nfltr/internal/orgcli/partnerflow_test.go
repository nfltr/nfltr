// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A vendor's engineer who asked a customer by its organisation id asks
// again after the customer rotated its root, with no step by hand: the
// machine follows the rotation's record the customer's issuer publishes,
// keeps it, and nfltr org status shows the customer at its new root and
// rotate position. Before this the second request was refused ("a
// rotated root is not followed across organisations yet").
func TestAVendorAsksAgainAfterTheCustomersRotation(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	h, relay := grantSetupIn(t, ctx)
	rec := filepath.Join(h.tmp, "rec.key")
	_, own, _ := h.run("", "status")
	custID := regexp.MustCompile(`o-[a-z2-7]{20,}`).FindString(own)
	if custID == "" {
		t.Fatalf("the customer's status names no organisation id:\n%s", own)
	}

	hv := newHarness(t) // the vendor's organisation, on the same relay
	hv.setNow(h.clock())
	hv.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	hv.ok("init", "--groups", "web", "--recovery-out", filepath.Join(hv.tmp, "rec.key"))
	start, began := hv.clock(), time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = orgenrol.Service{Mailbox: relay, Dir: hv.env.dir, Logger: slog.New(slog.DiscardHandler),
			Now: func() time.Time { return start.Add(time.Since(began)) }, Wait: 20 * time.Millisecond}.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
	shown := func() (rm orgpki.RootMessage) {
		relay.moveRelay.mu.Lock()
		defer relay.moveRelay.mu.Unlock()
		if envs := relay.boxes[orgpki.RootMailbox(custID)]; len(envs) > 0 {
			_ = json.Unmarshal(envs[len(envs)-1].Payload, &rm)
		}
		return rm
	}
	waitFor(t, "both issuers put their roots and CRLs", func() bool {
		relay.moveRelay.mu.Lock()
		defer relay.moveRelay.mu.Unlock()
		roots, crls := 0, 0
		for box, envs := range relay.boxes {
			if strings.HasSuffix(box, ".root") && len(envs) > 0 {
				roots++
			}
			if strings.HasSuffix(box, ".crl") && len(envs) > 0 {
				crls++
			}
		}
		return roots == 2 && crls == 2
	})
	waitFor(t, "the customer's issuer publishes its record", func() bool { return shown().Record != nil })
	eng := hv.joinPerson(t, relay, "eng-1", "eng@vendor.example")
	holdsLog(t, eng, relay, func(id *orgid.Identity) bool { return id.Gossip().Checkpoint != nil })

	eng.accessOK("request", "web-1/web", "--org", custID, "--reason", "first")
	_, st, _ := eng.run("", "status")
	if !strings.Contains(st, "  "+custID+"  root key ") || !strings.Contains(st, "rotate position 0, last confirmed ") {
		t.Fatalf("the vendor's status before the rotation does not list the customer at position 0:\n%s", st)
	}

	if code, _, errs := h.run(bothKeys(t, rec), "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("the customer's rotate: exit %d %s", code, errs)
	}
	_, at := recordIn(t, filepath.Join(h.env.dir, RotationFile))
	waitFor(t, "the customer's issuer publishes the rotation's record", func() bool {
		rm := shown()
		return rm.Record != nil && rm.Record.Rotate != nil
	})
	waitFor(t, "the vendor's engineer asks again under the new root", func() bool {
		code, _, _ := eng.access("request", "web-1/web", "--org", custID, "--reason", "after the rotation")
		return code == 0
	})
	_, st, _ = eng.run("", "status")
	if !strings.Contains(st, "  "+custID+"  root key "+at.Key+", rotate position ") || strings.Contains(st, "rotate position 0, last") {
		t.Fatalf("the vendor's status after the rotation does not list the customer at its new root %s:\n%s", at.Key, st)
	}
	ps, err := orgid.LoadPartners(filepath.Join(eng.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if held, ok := ps.Held(custID); !ok || held.N != at.N || held.Root != at.Key {
		t.Fatalf("the vendor's machine keeps %+v, want position %d root %s", held, at.N, at.Key)
	}
}
