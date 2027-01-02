// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
)

const web1 = "m-aaaaaaaaaaaaaaaaaaaaaaaaaa"

func listing() []*presencev1.Agent {
	return []*presencev1.Agent{
		{AgentId: web1 + "-web-1", Services: []*presencev1.Service{{Name: "pg", Group: "db"}, {Name: "ssh"}}},
		{AgentId: "m-bbbbbbbbbbbbbbbbbbbbbbbbbb-web-2", Services: []*presencev1.Service{{Name: "pg", Group: "db"}}},
		{AgentId: "m-cccccccccccccccccccccccccc-x", Services: []*presencev1.Service{{Name: "pg", Group: "both"}}},
		{AgentId: web1 + "-other", Services: []*presencev1.Service{{Name: "dup"}}},
		{AgentId: web1 + "-third", Services: []*presencev1.Service{{Name: "dup"}}},
	}
}

func TestResolve(t *testing.T) {
	for _, c := range []struct {
		name, machine string
		org           bool
		want          string // the target's String, or the error's text
		code          nfnet.Code
	}{
		{name: "db/pg", org: true, want: "pg@db"},
		{name: "web-1/ssh", machine: web1, want: "web-1.web-1/ssh"},
		{name: "web-1/pg", machine: web1, org: true, want: "web-1.web-1/pg"},
		{name: "web-1/gone", machine: web1, code: nfnet.CodeNotFound, want: "is online and serves no gone"}, // online, not served: at once
		{name: "web-9/pg", machine: "m-dddddddddddddddddddddddddd", want: "web-9.pg/pg"},                    // offline: the agent named like the service, held by the relay
		{name: "both/pg", machine: "m-cccccccccccccccccccccccccc", org: true, code: nfnet.CodeUsage, want: "names both a machine and a group"},
		{name: "web-1/dup", machine: web1, code: nfnet.CodeUsage, want: "from 2 processes"},
		{name: "db/pg", code: nfnet.CodeUsage, want: "nfltr join"},
		{name: "home/pg", org: true, code: nfnet.CodeNotFound, want: "no machine of your account and no group"}, // neither: never an agent of that name
	} {
		n, err := svcname.Parse(c.name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Resolve(listing(), n, c.machine, c.org)
		if c.code != 0 {
			e, ok := err.(*nfnet.Error)
			if !ok || e.Code != c.code || !strings.Contains(e.Message, c.want) {
				t.Errorf("%s: err %v, want code %v with %q", c.name, err, c.code, c.want)
			}
			if unknown := strings.HasPrefix(c.want, "no machine"); ok && unknown != (e.Reason == relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND.String()) {
				t.Errorf("%s: reason %q", c.name, e.Reason)
			}
			continue
		}
		if err != nil || got.String() != c.want {
			t.Errorf("%s: %v, %v; want %s", c.name, got, err, c.want)
		}
	}
}

func TestNamesTarget(t *testing.T) {
	var calls atomic.Int64
	get := func(_ context.Context, path string) ([]byte, int, error) {
		calls.Add(1)
		switch {
		case strings.HasPrefix(path, "/api/v1/machines/resolve?name=web-1"):
			return []byte(`{"id":"` + web1 + `","name":"web-1"}`), http.StatusOK, nil
		case strings.HasPrefix(path, "/api/v1/machines/resolve"):
			return []byte("not_found"), http.StatusNotFound, nil
		}
		return []byte(`{"agents":[{"agent_id":"` + web1 + `-web-1","services":[{"name":"ssh"}]}]}`), http.StatusOK, nil
	}
	n := &Names{Get: get}
	for range 2 {
		d, _ := ParseDest("web-1/ssh")
		got, err := n.Target(context.Background(), d)
		if err != nil || got.String() != "web-1.web-1/ssh" {
			t.Fatalf("web-1/ssh: %v, %v", got, err)
		}
	}
	if calls := calls.Load(); calls != 2 {
		t.Errorf("two dials within the TTL made %d relay calls, want 2 (one resolution)", calls)
	}
	// A machine id names an identity provider's machine (no name): no
	// name lookup, the agent by its ref. An agent ref is no machine.
	d, _ := ParseDest(web1 + "/ssh")
	if got, err := n.Target(context.Background(), d); err != nil || got.Kind != nfnet.AgentTarget || got.String() != web1+"-web-1/ssh" {
		t.Fatalf("%s/ssh: %v, %v, want the agent's ref", web1, got, err)
	}
	d, _ = ParseDest(web1 + "-web-1/ssh")
	if _, err := n.Target(context.Background(), d); nfnet.CodeOf(err) != nfnet.CodeNotFound {
		t.Fatalf("the agent ref %s-web-1/ssh: %v, want not found", web1, err)
	}
	if _, err := ParseDest("pg@db"); err == nil || !strings.Contains(err.Error(), "<where>/<service>") {
		t.Errorf("pg@db: %v, want the one form", err)
	}
}

// TestParseDestRefusesOldForms: the agent forms, refs and
// <service>@<group> are refused with the one form, never dialled as an
// alias (a hard cut).
func TestParseDestRefusesOldForms(t *testing.T) {
	for _, s := range []string{"web-1.web-1/pg", "alice.home/web-2", "m-abc:home/pg", "Home/pg", "home_1/pg", "pg@db", "home", "my-db 5432"} {
		d, err := ParseDest(s)
		if err == nil {
			t.Errorf("%q parsed as %v", s, d)
			continue
		}
		var e *nfnet.Error
		if !errors.As(err, &e) || e.Code != nfnet.CodeUsage {
			t.Errorf("%q: %v, want a usage error", s, err)
		}
	}
}

// TestNamesLookupFailureFails: a failed lookup at the relay fails the
// open (unreachable); it never dials <where> as an agent.
func TestNamesLookupFailureFails(t *testing.T) {
	get := func(context.Context, string) ([]byte, int, error) { return nil, 0, errors.New("connection refused") }
	d, _ := ParseDest("home/pg")
	if got, err := (&Names{Get: get}).Target(context.Background(), d); nfnet.CodeOf(err) != nfnet.CodeUnreachable {
		t.Errorf("home/pg with no relay: %v, %v; want unreachable", got, err)
	}
}

// TestPort: the port a group's instance or a machine's agent advertises;
// 0 for a service with none (http) or nobody serving it.
func TestPort(t *testing.T) {
	agents := []*presencev1.Agent{
		{AgentId: web1 + "-web-1", Labels: map[string]string{"nfltr.machine": "web-1", "nfltr.port.pg": "5432", "nfltr.port.ssh": "22"},
			Services: []*presencev1.Service{{Name: "pg", Group: "db"}, {Name: "ssh"}, {Name: "web"}}},
	}
	for name, want := range map[string]int{"db/pg": 5432, "web-1/pg": 5432, "web-1/ssh": 22, "web-1/web": 0, "db/ssh": 0, "web-2/ssh": 0} {
		n, _ := svcname.Parse(name)
		if got := Port(agents, n); got != want {
			t.Errorf("Port(%s) = %d, want %d", name, got, want)
		}
	}
}

// TestNamesTargetWaitsForTheMachine: a dial that starts while the named
// machine has no agent online (its agent reconnecting) waits for one
// within the open's deadline and dials that agent, never a guess named like
// the service: the NAT lab's revoke row dialled web/blob during agent web's
// reconnect and was refused as <web's id>-blob offline for the whole
// --open-timeout, with web back 3 s later.
func TestNamesTargetWaitsForTheMachine(t *testing.T) {
	lists := 0
	get := func(_ context.Context, path string) ([]byte, int, error) {
		if strings.HasPrefix(path, "/api/v1/machines/resolve") {
			return []byte(`{"id":"` + web1 + `","name":"web-1"}`), http.StatusOK, nil
		}
		lists++
		if lists == 1 {
			return []byte(`{"agents":[]}`), http.StatusOK, nil
		}
		return []byte(`{"agents":[{"agent_id":"` + web1 + `-web","services":[{"name":"blob"}]}]}`), http.StatusOK, nil
	}
	n := &Names{Get: get}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, _ := ParseDest("web-1/blob")
	if got, err := n.Target(ctx, d); err != nil || got.String() != "web-1.web/blob" {
		t.Fatalf("web-1/blob while its agent reconnects: %v, %v; want agent web's target", got, err)
	}
	// Without the time to wait, the open holds the agent named like the
	// service (as before), and that guess is not cached for the next open.
	lists = 0
	short, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	d, _ = ParseDest("web-1/blob")
	n = &Names{Get: get}
	if got, err := n.Target(short, d); err != nil || got.String() != "web-1.blob/blob" {
		t.Fatalf("web-1/blob, 1 s left: %v, %v; want the guess", got, err)
	}
	if got, err := n.Target(ctx, d); err != nil || got.String() != "web-1.web/blob" {
		t.Fatalf("the next open: %v, %v; want agent web's target, not the cached guess", got, err)
	}
}

// TestNamesLookupSideBySide: a name's two relay requests (the listing,
// the machine's id) run side by side: the open waits for one round trip,
// not two.
func TestNamesLookupSideBySide(t *testing.T) {
	const rtt = 200 * time.Millisecond
	get := func(_ context.Context, path string) ([]byte, int, error) {
		time.Sleep(rtt)
		if strings.HasPrefix(path, "/api/v1/machines/resolve") {
			return []byte(`{"id":"` + web1 + `","name":"web-1"}`), http.StatusOK, nil
		}
		return []byte(`{"agents":[{"agent_id":"` + web1 + `-web-1","services":[{"name":"ssh"}]}]}`), http.StatusOK, nil
	}
	synctest.Test(t, func(t *testing.T) {
		d, _ := ParseDest("web-1/ssh")
		start := time.Now()
		got, err := (&Names{Get: get}).Target(context.Background(), d)
		if err != nil || got.String() != "web-1.web-1/ssh" {
			t.Fatalf("web-1/ssh: %v, %v", got, err)
		}
		if el := time.Since(start); el != rtt {
			t.Fatalf("the lookup took %v, want %v: its requests ran one after the other", el, rtt)
		}
	})
}
