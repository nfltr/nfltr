// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"slices"
	"sync"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/connectcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
)

// The status endpoint's document (status: in the file): GET /status.

type serviceStatus struct {
	Name      string `json:"name"`
	Direction string `json:"direction"` // publish
	State     string `json:"state"`     // starting, ready, failed
	// E2EE is each tcp service's mode as the relay accepted it (agent:
	// only): true, its sessions are TLS the agent terminates with this
	// machine's organisation certificate.
	E2EE map[string]bool `json:"e2ee,omitempty"`
	// Shares are its http services' share URLs: active, or expired (no
	// visit within the share's lifetime; restart for a new one).
	Shares []shareStatus `json:"shares,omitempty"`
	// Datagrams are its udp services' serving side, by service: every
	// session's flows and datagrams together (relay dgram.Service).
	Datagrams map[string]servedDatagrams `json:"datagrams,omitempty"`
}

// servedDatagrams is a udp service's serving side: flows open now (at most
// its bound across sessions) and so far, the opens refused, the datagrams
// to the target and its replies, those sent on direct paths, the spills,
// and the drops by reason (target_full: the target's queue was full;
// too_large: the target's socket refused the size; flows_full: an open
// past the bound).
type servedDatagrams struct {
	Flows        int               `json:"flows"`
	FlowsTotal   uint64            `json:"flows_total"`
	FlowsRefused uint64            `json:"flows_refused"`
	DatagramsIn  uint64            `json:"datagrams_in"`
	DatagramsOut uint64            `json:"datagrams_out"`
	Direct       uint64            `json:"direct"`
	Spills       uint64            `json:"spills"`
	Drops        map[string]uint64 `json:"drops"`
}

// servedDatagramsOf is the status of each udp service of cfg that serves a
// target; nil for none.
func servedDatagramsOf(services []tunnelcli.ServiceSpec) map[string]servedDatagrams {
	var m map[string]servedDatagrams
	for _, s := range services {
		if s.Datagrams == nil {
			continue
		}
		st := s.Datagrams.Stats()
		if m == nil {
			m = map[string]servedDatagrams{}
		}
		m[s.Name] = servedDatagrams{Flows: st.Live, FlowsTotal: st.Flows, FlowsRefused: st.Refused,
			DatagramsIn: st.Datagrams[0], DatagramsOut: st.Datagrams[1], Direct: st.Direct, Spills: st.Spills,
			Drops: connectcli.DropCounts(st.Drops)}
	}
	return m
}

type shareStatus struct {
	Service string `json:"service"`
	URL     string `json:"url"`
	State   string `json:"state"` // active, expired
}

type statusDocument struct {
	// Relay is what this process saw of the relay: ready (it accepted a
	// published service, or answered a connect: open), unreachable (the
	// last open did not reach it, and no service is ready) or unknown
	// (neither yet).
	Relay    string                     `json:"relay"`
	Services []serviceStatus            `json:"services"`
	Mappings []connectcli.MappingStatus `json:"mappings"`
}

// serviceStates are the supervised services' states.
type serviceStates struct {
	mu     sync.Mutex
	m      map[string]string
	e2ee   map[string]map[string]bool
	shares map[string][]shareStatus
}

func newServiceStates() *serviceStates {
	return &serviceStates{m: map[string]string{}, e2ee: map[string]map[string]bool{}, shares: map[string][]shareStatus{}}
}

// track marks name starting and wraps its started callback to mark it
// ready, with its tcp services' E2EE.
func (s *serviceStates) track(name string, started func([]Status, error)) func([]Status, error) {
	s.set(name, "starting")
	return func(rows []Status, err error) {
		if err == nil {
			s.set(name, "ready")
			s.mu.Lock()
			for _, r := range rows {
				if r.Share != "" {
					s.shares[name] = append(s.shares[name], shareStatus{Service: r.Service, URL: r.Share, State: "active"})
				}
				if r.E2EE == nil {
					continue
				}
				if s.e2ee[name] == nil {
					s.e2ee[name] = map[string]bool{}
				}
				s.e2ee[name][r.Service] = *r.E2EE
			}
			s.mu.Unlock()
		}
		started(rows, err)
	}
}

// shareExpired marks name's share url expired.
func (s *serviceStates) shareExpired(name, url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sh := range s.shares[name] {
		if sh.URL == url {
			s.shares[name][i].State = "expired"
		}
	}
}

// ended marks name failed when it ended by itself.
func (s *serviceStates) ended(name string, byItself bool) {
	if byItself {
		s.set(name, "failed")
	}
}

func (s *serviceStates) set(name, state string) {
	s.mu.Lock()
	s.m[name] = state
	s.mu.Unlock()
}

func statusDoc(f *File, states *serviceStates) statusDocument {
	doc := statusDocument{Services: []serviceStatus{}, Mappings: []connectcli.MappingStatus{}}
	states.mu.Lock()
	names := []string{}
	if f.Identity != nil {
		names = append(names, f.Agent)
	}
	for _, s := range f.Services {
		if f.Identity == nil {
			names = append(names, s.Name)
		}
	}
	doc.Relay = "unknown"
	for _, n := range names {
		row := serviceStatus{Name: n, Direction: "publish", State: states.m[n], E2EE: states.e2ee[n], Shares: slices.Clone(states.shares[n])}
		if f.Identity != nil {
			row.Datagrams = servedDatagramsOf(f.Identity.Services)
		}
		doc.Services = append(doc.Services, row)
		if states.m[n] == "ready" {
			doc.Relay = "ready"
		}
	}
	states.mu.Unlock()
	for _, m := range f.Connect {
		st := m.Status()
		doc.Mappings = append(doc.Mappings, st)
		switch {
		case st.State == "ready":
			doc.Relay = "ready"
		case st.LastError != nil && doc.Relay != "ready":
			if st.LastError.Code == "unreachable" {
				doc.Relay = "unreachable"
			} else {
				doc.Relay = "ready"
			}
		}
	}
	return doc
}
