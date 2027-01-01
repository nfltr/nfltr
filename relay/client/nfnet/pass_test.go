// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// A session on access that a colleague passed on names its service with the
// mark of a pass and presents the pass, by the machine's name and by
// <machine>/<service>, and nothing else changes for whoever holds none. A
// machine whose nfltr does not know the mark, one that was told of a revoke,
// and an end by time are each said in the giver's name, with what to do.
func TestASessionOnAPass(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	web, ana, ben := o.machine(t, "web", "web"), o.machine(t, "ana", "db"), o.machine(t, "ben", "ci")
	for _, m := range []*orgid.Identity{web, ana} {
		o.rules(m, 2, orgid.Rule{Who: "group:db", Where: "machine:web", Service: "pg", Pass: 1})
	}
	plain := agent.MachineALPN("web", "pg")
	both := []string{plain, agent.PassALPN(plain)}
	byName := Target{Kind: NameTarget, Where: "web", Service: "pg"}
	open := func(m *orgid.Identity, tg Target, protos ...string) error {
		raw, done := orgServer(t, web, protos...)
		return echo(orgClient(raw, tg, m, done))
	}
	if err := open(ben, webPG, both...); err == nil || strings.Contains(err.Error(), "pass from") {
		t.Fatalf("ben, with no pass: %v", err)
	}
	now := time.Now()
	give := func() (string, orgid.Pass) {
		line, p, err := ana.GivePass(orgid.PassAsk{Service: "pg", Machine: "web", To: "ben", For: time.Hour}, now)
		ok(err)
		_, _, err = ben.TakePass(line, now)
		ok(err)
		return line, p
	}
	_, p := give()
	for _, tg := range []Target{webPG, byName} {
		if err := open(ben, tg, both...); err != nil {
			t.Errorf("ben on ana's pass, %s: %v", tg, err)
		}
		if err := open(ben, tg, plain); CodeOf(err) != CodeE2EEClientRefused || !strings.Contains(err.Error(), "web does not take access that a colleague passed on: it does not serve pg, or its nfltr is from before v2.1.147") {
			t.Errorf("a machine from before passes, %s: %v", tg, err)
		}
		if err := open(ana, tg, plain); err != nil {
			t.Errorf("ana, by the rule, on that machine, %s: %v", tg, err)
		}
	}
	if err := open(ben, byName, agent.GroupALPN("pg", "web")); err == nil {
		t.Error("a group's machine took a pass for one machine")
	}

	run, _, err := ana.RunPass(orgid.PassAsk{Service: "pg", Machine: "web"}, "job", now)
	ok(err)
	if err := open(run, webPG, both...); err != nil {
		t.Errorf("a command's session: %v", err)
	}

	var msg orgid.RevokeMessage
	_, _, err = ana.RevokePass(t.Context(), p.ID, now, func(_ context.Context, m orgid.RevokeMessage) error { msg = m; return nil })
	ok(err)
	var revokes [][]byte
	for _, r := range msg.Revokes {
		revokes = append(revokes, json.RawMessage(r))
	}
	must(web.TakeRevokes(revokes))
	who := p.By
	if err := open(ben, webPG, both...); CodeOf(err) != CodeE2EEClientRefused || !strings.HasPrefix(asError(err).Message, "You use web/pg on a pass from "+who+": they may have ended it, or lost the access themselves. Ask "+who+". (") {
		t.Errorf("after the revoke: %v", err)
	}
	c := &Conn{onPass: true, pass: func() string { return who + "'s pass ended." }}
	for _, e := range []*Error{{Code: CodeReset, Reason: "ERROR_REASON_ACCESS_ENDED", Message: "m"}, {Code: CodeReset, Reason: "ERROR_REASON_ACCESS_REVOKED", Message: "m"}} {
		if got := c.passWord(e); got.Message != who+"'s pass ended. (m)" || got.Reason != e.Reason {
			t.Errorf("%s: %q", e.Reason, got.Message)
		}
	}
	if got := c.passWord(&Error{Code: CodeReset, Message: "m"}); got.Message != "m" {
		t.Errorf("a cut for no reason of the access: %q", got.Message)
	}
	c.onPass = false
	if got := c.passWord(&Error{Code: CodeReset, Reason: "ERROR_REASON_ACCESS_REVOKED", Message: "m"}); got.Message != "m" {
		t.Errorf("the end of a session on a rule: %q", got.Message)
	}
}
