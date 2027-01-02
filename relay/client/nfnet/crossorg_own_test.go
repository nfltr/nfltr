// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A direct grant a customer gave this machine for its db-1/pg takes no
// dial of this machine's own organisation: a session to the own machine
// web, asked by name or as the agent this account's listing gave, opens
// with web, checked under this organisation's root, and its open names no
// other organisation. The grant for db-1's pg was taken for every
// machine's pg, so the own machine was dialled as the customer's.
func TestOwnMachineIsReachedWhileACustomersGrantIsHeld(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newDataRelay(t, true)
		own, cust := r.org.o, newTestOrg(t)
		eng := own.machine(t, "eng", "db")
		ver := must(orgid.NewVerifier(cust.root, cust.rec, orgid.Fingerprint(cust.root), orgid.Fingerprint(cust.rec)))
		ver.Foreign()
		ok(eng.TakeCrossOrg(cust.orgID, ver, cust.iss, nil))
		now := time.Now()
		key := must(orglog.KeyID(must(eng.Certificate()).Leaf.PublicKey))
		for _, where := range []string{"db-1", "web"} { // the second: the customer has a web too
			act := orgid.GrantAct{OrgID: cust.orgID, VOrg: "v", Act: orgid.GrantApproveAct, ID: "r-" + where, Where: "machine:" + where, Service: "pg", Key: key, NB: now.Add(-time.Minute), Until: now.Add(time.Hour)}
			ok(eng.TakeDirectGrant(must(json.Marshal(orgid.SignedAct{Body: must(json.Marshal(act))}))))
			cfg := r.config(true)
			cfg.Org = eng
			d := dialer(t, cfg)
			for _, target := range []Target{
				{Kind: NameTarget, Where: "web", Service: "pg"},
				{Kind: AgentTarget, Agent: "web", Service: "pg"},
			} {
				for len(r.opens) > 0 {
					<-r.opens
				}
				c, err := dial(t, d, target, DialOptions{})
				if err != nil {
					t.Errorf("a grant for the customer's %s/pg held: own %s (kind %d): %v", where, target, target.Kind, err)
				} else {
					_ = c.Close()
				}
				if open := <-r.opens; open.GetOrg() != "" {
					t.Errorf("a grant for the customer's %s/pg held: own %s opened in organisation %s", where, target, open.GetOrg())
				}
			}
		}
	})
}
