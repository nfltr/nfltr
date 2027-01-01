// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"

	"gopkg.in/yaml.v3"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// TestHealthHysteresis: one failed probe does not mark a service down,
// healthFall in a row do; one good probe does not mark it up, healthRise
// in a row do.
func TestHealthHysteresis(t *testing.T) {
	bad := errors.New("connection refused")
	var s healthState
	steps := []struct {
		err           error
		changed, down bool
	}{
		{bad, false, false}, {nil, false, false}, // one failure, then good: no flap
		{bad, false, false}, {bad, true, true}, // healthFall in a row: down
		{bad, false, true}, {nil, false, true}, // one good while down: still down
		{bad, false, true}, {nil, false, true}, {nil, true, false}, // healthRise in a row: up
	}
	for i, st := range steps {
		if changed := s.observe(st.err); changed != st.changed || s.down != st.down {
			t.Fatalf("step %d: changed %v down %v, want %v %v", i, changed, s.down, st.changed, st.down)
		}
	}
}

// fakePublisher records each published label set; it fails the first
// fail calls.
type fakePublisher struct {
	mu   sync.Mutex
	fail int
	sets []map[string]string
}

func (p *fakePublisher) PublishHealth(_ context.Context, labels map[string]string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail > 0 {
		p.fail--
		return errors.New("relay gone")
	}
	p.sets = append(p.sets, maps.Clone(labels))
	return nil
}

// TestHealthRunPublishes: a target that stops accepting makes the service
// down (its label published), back up when it accepts again (the labels
// cleared); a failed publish is retried at the next probe; a service
// that stays up publishes nothing.
func TestHealthRunPublishes(t *testing.T) {
	var mu sync.Mutex
	results := map[string][]error{"pg": {fmt.Errorf("refused"), fmt.Errorf("refused"), nil, nil, nil}}
	pub := &fakePublisher{fail: 1}
	h := newHealth(HealthConfig{Interval: time.Millisecond, Timeout: time.Millisecond}, map[string]string{"pg": "pg:5432", "redis": "redis:6379"}, pub)
	var logs []string
	h.logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	ctx, cancel := context.WithCancel(t.Context())
	probes := 0
	h.probe = func(_ context.Context, target string, _ time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		if target != "pg:5432" {
			return nil
		}
		probes++
		if probes > 8 {
			cancel()
		}
		if r := results["pg"]; len(r) > 0 {
			results["pg"] = r[1:]
			return r[0]
		}
		return nil
	}
	h.run(ctx)
	want := []map[string]string{{agentservices.HealthLabel("pg"): agentservices.HealthDown}, {}}
	if fmt.Sprint(pub.sets) != fmt.Sprint(want) {
		t.Fatalf("published %v, want %v (the first publish failed and was retried)", pub.sets, want)
	}
	if got := strings.Join(logs, "\n"); !strings.Contains(got, "service pg down") || !strings.Contains(got, "service pg up") || !strings.Contains(got, "again at the next probe") {
		t.Fatalf("logs:\n%s", got)
	}
}

// TestHealthProbeConnects: the probe is a TCP connect within the timeout.
func TestHealthProbeConnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := healthProbe(t.Context(), ln.Addr().String(), time.Second); err != nil {
		t.Fatalf("listening target: %v", err)
	}
	refused := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t)))
	if err := healthProbe(t.Context(), refused, time.Second); err == nil {
		t.Fatal("refusing target: no error")
	}
}

// TestParseHealth: defaults, overrides and refusals of health:.
func TestParseHealth(t *testing.T) {
	parse := func(s string) (HealthConfig, error) {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(s), &n); err != nil {
			t.Fatal(err)
		}
		return parseHealth(n.Content[0])
	}
	if h, err := parseHealth(nil); err != nil || h != (HealthConfig{DefaultHealthInterval, DefaultHealthTimeout}) {
		t.Fatalf("defaults: %+v %v", h, err)
	}
	if h, err := parse("{ interval: 10s, timeout: 1s }"); err != nil || h != (HealthConfig{10 * time.Second, time.Second}) {
		t.Fatalf("set: %+v %v", h, err)
	}
	for _, bad := range []string{"{ interval: 0s }", "{ interval: soon }", "{ every: 5s }", "{ interval: 1s, timeout: 2s }", "5s"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

// TestHealthTargetsPublishedOnly: only tcp services published under a
// group are probed.
func TestHealthTargetsPublishedOnly(t *testing.T) {
	got := healthTargets([]tunnelcli.ServiceSpec{
		{Name: "pg", Kind: agentservices.TCP, Group: "db", Target: "localhost:5432"},
		{Name: "vault", Kind: agentservices.TCP, Target: "localhost:8200"},
		{Name: "web", Kind: agentservices.HTTP, Target: "http://localhost:3000"},
	})
	if fmt.Sprint(got) != "map[pg:localhost:5432]" {
		t.Fatalf("targets %v", got)
	}
}

// TestLoadHealthNeedsPublished: health: in a file that publishes nothing
// is refused.
func TestLoadHealthNeedsPublished(t *testing.T) {
	machinetest.EnrolledGuard(t)
	path := writeConfig(t, 0o600, "agent: home\nhealth: { interval: 5s }\nservices:\n  db: { tcp: 5432 }\n")
	if _, err := Load(path, Common{}); err == nil || !strings.Contains(err.Error(), "publishes none") {
		t.Fatalf("Load: %v", err)
	}
}

// fakeAgent is an agent's label update: it records each set, or answers
// err.
type fakeAgent struct {
	mu   sync.Mutex
	err  error
	sets []map[string]string
}

func (a *fakeAgent) SetLabels(labels map[string]string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sets = append(a.sets, maps.Clone(labels))
	return a.err
}

// TestAgentHealthSetsLabels: the health loop's publisher is the agent's
// SetLabels: a service down sets its label, back up clears it; a set
// published before the agent exists, and the last one when the agent is
// replaced, reaches the new agent.
func TestAgentHealthSetsLabels(t *testing.T) {
	down := map[string]string{agentservices.HealthLabel("pg"): agentservices.HealthDown}
	p := &agentHealth{logf: t.Logf}
	if err := p.PublishHealth(t.Context(), down); err != nil {
		t.Fatalf("before the agent: %v", err)
	}
	a := &fakeAgent{}
	p.attach(a)
	if err := p.PublishHealth(t.Context(), map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if want := []map[string]string{down, {}}; fmt.Sprint(a.sets) != fmt.Sprint(want) {
		t.Fatalf("set %v, want %v", a.sets, want)
	}
	if err := p.PublishHealth(t.Context(), down); err != nil {
		t.Fatal(err)
	}
	b := &fakeAgent{}
	p.attach(b)
	if want := []map[string]string{down}; fmt.Sprint(b.sets) != fmt.Sprint(want) {
		t.Fatalf("the new agent got %v, want %v", b.sets, want)
	}
	b.err = errors.New("send label update: stream gone")
	if err := p.PublishHealth(t.Context(), map[string]string{}); err == nil {
		t.Fatal("a failed send is not reported (the health loop retries it)")
	}
}

// TestAgentHealthUnsupportedLoggedOnce: a relay without label updates is
// logged once and not an error the health loop retries every probe (the
// agent keeps the set for a relay that applies them); a later success
// re-arms the log.
func TestAgentHealthUnsupportedLoggedOnce(t *testing.T) {
	var logs []string
	p := &agentHealth{logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}
	a := &fakeAgent{err: fmt.Errorf("wrapped: %w", agent.ErrLabelUpdatesUnsupported)}
	p.attach(a)
	down := map[string]string{agentservices.HealthLabel("pg"): agentservices.HealthDown}
	for range 3 {
		if err := p.PublishHealth(t.Context(), down); err != nil {
			t.Fatalf("unsupported is retried: %v", err)
		}
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "label updates") {
		t.Fatalf("logs %q, want one", logs)
	}
	a.err = nil
	_ = p.PublishHealth(t.Context(), map[string]string{})
	a.err = agent.ErrLabelUpdatesUnsupported
	_ = p.PublishHealth(t.Context(), down)
	if len(logs) != 2 {
		t.Fatalf("logs %q, want a second after a success", logs)
	}
}

// TestHealthRunUnsupportedNotRetried: through the health loop, a relay
// without label updates gets one SetLabels per change, not one per probe.
func TestHealthRunUnsupportedNotRetried(t *testing.T) {
	p := &agentHealth{logf: t.Logf}
	a := &fakeAgent{err: agent.ErrLabelUpdatesUnsupported}
	p.attach(a)
	h := newHealth(HealthConfig{Interval: time.Millisecond, Timeout: time.Millisecond}, map[string]string{"pg": "pg:5432"}, p)
	h.logf = t.Logf
	ctx, cancel := context.WithCancel(t.Context())
	probes := 0
	h.probe = func(context.Context, string, time.Duration) error {
		if probes++; probes > 10 {
			cancel()
		}
		return errors.New("refused")
	}
	h.run(ctx)
	if len(a.sets) != 1 {
		t.Fatalf("SetLabels called %d times over %d probes, want once", len(a.sets), probes)
	}
}
