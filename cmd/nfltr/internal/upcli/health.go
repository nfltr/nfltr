// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"gopkg.in/yaml.v3"
)

// Health of published services: nfltr up connects to each published tcp service's target
// every Interval and marks the service down after healthFall failed
// connects in a row, up again after healthRise good ones (one failed probe
// does not flap). The agent advertises a down service as the presence
// label agentservices.HealthLabel(<service>) = HealthDown; the relay picks
// healthy instances first and nfltr services shows it.

// Health probe defaults and hysteresis.
const (
	DefaultHealthInterval = 5 * time.Second
	DefaultHealthTimeout  = 2 * time.Second
	healthFall            = 2 // failed connects in a row before a service is down
	healthRise            = 2 // good connects in a row before a down service is up
)

// HealthConfig is the file's health: { interval:, timeout: }.
type HealthConfig struct {
	Interval, Timeout time.Duration
}

// HealthPublisher advertises the agent's health labels: labels is the full
// set (HealthLabel(service) = HealthDown for each down service) that
// replaces the last one it published; an empty set clears them all. It is
// the agent's label update over its relay connection, and it keeps the
// last set across the agent's reconnects (a new connection starts with
// its connect labels only). PublishHealth is called after each change, and
// again at the next probe after it failed.
type HealthPublisher interface {
	PublishHealth(ctx context.Context, labels map[string]string) error
}

// parseHealth is the health: mapping, defaults for keys it does not set.
func parseHealth(node *yaml.Node) (HealthConfig, error) {
	h := HealthConfig{Interval: DefaultHealthInterval, Timeout: DefaultHealthTimeout}
	if node == nil {
		return h, nil
	}
	if node.Kind != yaml.MappingNode {
		return h, &ConfigError{Key: "health", Msg: "want a mapping: { interval: 5s, timeout: 2s }"}
	}
	for i := 0; i < len(node.Content); i += 2 {
		k, v := node.Content[i].Value, node.Content[i+1].Value
		d, err := cliutil.Length(v)
		if err != nil || d <= 0 {
			return h, &ConfigError{Key: "health", Msg: fmt.Sprintf("%s: want a positive duration (5s), got %q", k, v)}
		}
		switch k {
		case "interval":
			h.Interval = d
		case "timeout":
			h.Timeout = d
		default:
			return h, &ConfigError{Key: "health", Msg: fmt.Sprintf("unknown key %q (want interval, timeout)", k)}
		}
	}
	if h.Timeout > h.Interval {
		return h, &ConfigError{Key: "health", Msg: fmt.Sprintf("timeout %s exceeds interval %s", h.Timeout, h.Interval)}
	}
	return h, nil
}

// healthTargets are the published tcp services' targets by service name.
func healthTargets(services []tunnelcli.ServiceSpec) map[string]string {
	out := map[string]string{}
	for _, s := range services {
		if s.Kind == agentservices.TCP && s.Group != "" {
			out[s.Name] = s.Target
		}
	}
	return out
}

// healthState is one service's hysteresis.
type healthState struct {
	down     bool
	fails    int // failed probes in a row
	goods    int // good probes in a row
	lastFail error
}

// observe counts one probe; it reports whether the service changed state.
func (s *healthState) observe(err error) bool {
	if err != nil {
		s.fails, s.goods, s.lastFail = s.fails+1, 0, err
		if !s.down && s.fails >= healthFall {
			s.down = true
			return true
		}
		return false
	}
	s.fails, s.goods = 0, s.goods+1
	if s.down && s.goods >= healthRise {
		s.down = false
		return true
	}
	return false
}

// healthProbe is a connect to target within timeout.
func healthProbe(ctx context.Context, target string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err == nil {
		_ = c.Close()
	}
	return err
}

// health runs the probes of targets until ctx ends; pub (nil: none) gets
// the labels after each change, and again after a failed publish.
type health struct {
	cfg     HealthConfig
	targets map[string]string
	probe   func(ctx context.Context, target string, timeout time.Duration) error
	pub     HealthPublisher
	logf    func(format string, a ...any)
	states  map[string]*healthState
}

func newHealth(cfg HealthConfig, targets map[string]string, pub HealthPublisher) *health {
	return &health{cfg: cfg, targets: targets, probe: healthProbe, pub: pub, logf: log.Printf, states: map[string]*healthState{}}
}

func (h *health) run(ctx context.Context) {
	if len(h.targets) == 0 {
		return
	}
	t := time.NewTicker(h.cfg.Interval)
	defer t.Stop()
	dirty := false
	for {
		dirty = h.round(ctx) || dirty
		if dirty && h.pub != nil {
			if err := h.pub.PublishHealth(ctx, h.labels()); err != nil {
				h.logf("health: publishing the services' health: %v (again at the next probe)", err)
			} else {
				dirty = false
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// round probes every target once, concurrently; it reports whether any
// service changed state (and logs each change).
func (h *health) round(ctx context.Context) bool {
	names := slices.Sorted(maps.Keys(h.targets))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() { errs[i] = h.probe(ctx, h.targets[name], h.cfg.Timeout) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return false
	}
	changed := false
	for i, name := range names {
		s := h.states[name]
		if s == nil {
			s = &healthState{}
			h.states[name] = s
		}
		if !s.observe(errs[i]) {
			continue
		}
		changed = true
		if s.down {
			h.logf("health: service %s down: its target %s failed %d connects in a row (%v)", name, h.targets[name], s.fails, s.lastFail)
		} else {
			h.logf("health: service %s up: its target %s accepted %d connects in a row", name, h.targets[name], s.goods)
		}
	}
	return changed
}

// labels are the health labels of the services down now.
func (h *health) labels() map[string]string {
	out := map[string]string{}
	for name, s := range h.states {
		if s.down {
			out[agentservices.HealthLabel(name)] = agentservices.HealthDown
		}
	}
	return out
}

// labelSetter is the agent's label update (agent.Agent.SetLabels).
type labelSetter interface {
	SetLabels(labels map[string]string) error
}

// agentHealth is the HealthPublisher of nfltr up: the agent's SetLabels.
// The agent keeps the set across its reconnects; a set published before
// the agent exists, or before a run replaces it, goes to the new one
// (attach). A relay without label updates is logged once, not an error
// the health loop would retry every probe: the agent holds the set for a
// relay that applies them.
type agentHealth struct {
	mu          sync.Mutex
	a           labelSetter
	last        map[string]string
	unsupported bool
	logf        func(format string, a ...any)
}

func (p *agentHealth) attach(a labelSetter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.a = a
	if len(p.last) > 0 {
		_ = p.set() // not connected yet: the agent stores it
	}
}

func (p *agentHealth) PublishHealth(_ context.Context, labels map[string]string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last = maps.Clone(labels)
	if p.a == nil {
		return nil // attach sends it
	}
	return p.set()
}

func (p *agentHealth) set() error {
	err := p.a.SetLabels(p.last)
	switch {
	case errors.Is(err, agent.ErrLabelUpdatesUnsupported):
		if !p.unsupported {
			p.unsupported = true
			p.logf("health: the relay does not apply label updates: services stay listed as up when down (update the relay)")
		}
		return nil
	case err == nil:
		p.unsupported = false
	}
	return err
}
