// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// nf1 addresses served with no account (core/nf1anon):
// counts and bytes by bounded
// reasons, never by agent or source (an anonymous agent id is a fresh
// address's).

var (
	nf1AnonRegistrations = auto.NewGauge(prometheus.GaugeOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_registrations",
		Help:      "Anonymous nf1 registrations open on this replica (agents with no credential serving only capability addresses).",
	})
	nf1AnonRegistrationEvents = auto.NewCounterVec(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_registration_events_total",
		Help:      "Anonymous nf1 registrations by event: registered, refused (over a cap: limit; a proof that does not hold: proof), expired (its lifetime reached).",
	}, []string{"event"})
	nf1AnonRelayedBytes = auto.NewCounter(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_relayed_bytes_total",
		Help:      "Bytes the relayed legs of anonymous nf1 sessions carried, both ways (signalling: the bulk goes direct).",
	})
	nf1AnonCuts = auto.NewCounterVec(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_cut_total",
		Help:      "Relayed legs of anonymous nf1 sessions the relay cut with ERROR_REASON_ACCOUNT_REQUIRED, by reason: bytes (the leg's budget or the source's bucket), time (the leg's time limit).",
	}, []string{"reason"})

	// Addresses with no account that stay (core/nf1anon parked.go): a class
	// of their own.
	nf1Parked = auto.NewGauge(prometheus.GaugeOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_parked_registrations",
		Help:      "Addresses with no account that stay registered (nf1.parked.*), open on this replica: people's own computers waiting for their phones.",
	})
	nf1ParkedEvents = auto.NewCounterVec(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_parked_registration_events_total",
		Help:      "Registrations of addresses with no account that stay, by event: registered, refused (over a limit of the class), idle (nobody reached the address for nf1.parked.idle: let go).",
	}, []string{"event"})
	nf1ParkedRelayedBytes = auto.NewCounter(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_parked_relayed_bytes_total",
		Help:      "Bytes the relayed legs of sessions to addresses with no account that stay carried, both ways: small messages and a direct path's signalling, never a file.",
	})
	nf1ParkedCuts = auto.NewCounterVec(prometheus.CounterOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_parked_cut_total",
		Help:      "Relayed legs to addresses with no account that stay which the relay cut, by reason: bytes (the leg's budget or the key's bucket), time (the leg's time limit).",
	}, []string{"reason"})
)

// NF1Parked events.
const (
	NF1ParkedRegistered = "registered"
	NF1ParkedRefused    = "refused_limit"
	NF1ParkedIdle       = "idle"
)

// NF1Parked counts an event of an address with no account that stays; a
// registered one is open until NF1ParkedLeft.
func NF1Parked(event string) {
	nf1ParkedEvents.WithLabelValues(event).Inc()
	if event == NF1ParkedRegistered {
		nf1Parked.Inc()
	}
}

// NF1ParkedLeft counts the end of one's connection.
func NF1ParkedLeft() { nf1Parked.Dec() }

// NF1ParkedRelayed counts n bytes a relayed leg to one carried.
func NF1ParkedRelayed(n int) { nf1ParkedRelayedBytes.Add(float64(n)) }

// NF1ParkedCut counts a cut of a relayed leg to one, by reason (NF1AnonCutBytes,
// NF1AnonCutTime).
func NF1ParkedCut(reason string) { nf1ParkedCuts.WithLabelValues(reason).Inc() }

// NF1AnonRegistration events.
const (
	NF1AnonRegistered   = "registered"
	NF1AnonRefusedLimit = "refused_limit"
	NF1AnonRefusedProof = "refused_proof"
	NF1AnonExpired      = "expired"
	NF1AnonCutBytes     = "bytes"
	NF1AnonCutTime      = "time"
)

// NF1AnonRegistration counts an anonymous registration's event; a
// registered one is open until NF1AnonLeft.
func NF1AnonRegistration(event string) {
	nf1AnonRegistrationEvents.WithLabelValues(event).Inc()
	if event == NF1AnonRegistered {
		nf1AnonRegistrations.Inc()
	}
}

// NF1AnonLeft counts an anonymous registration's end (its connection's).
func NF1AnonLeft() { nf1AnonRegistrations.Dec() }

// NF1AnonRelayed counts n bytes an anonymous session's relayed leg carried.
func NF1AnonRelayed(n int) { nf1AnonRelayedBytes.Add(float64(n)) }

// NF1AnonCut counts a cut of an anonymous session's relayed leg by reason
// (NF1AnonCutBytes, NF1AnonCutTime).
func NF1AnonCut(reason string) { nf1AnonCuts.WithLabelValues(reason).Inc() }

// nf1AnonMonth reads the relay's monthly relayed-byte budget (NF1AnonMonth;
// nil: none, both gauges 0).
var nf1AnonMonth atomic.Pointer[func() (used, budget, free int64)]

func monthGauge(which int) float64 {
	f := nf1AnonMonth.Load()
	if f == nil {
		return 0
	}
	used, budget, free := (*f)()
	return float64([]int64{used, budget, free}[which])
}

var (
	_ = auto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_month_relayed_bytes",
		Help:      "Bytes the anonymous share mailbox relayed this UTC month, as its month budget counts them (nf1.anon.month_relay_bytes; restored from nf1.anon.month_relay_file at start, so up to a 64 MiB reservation more than relayed). 0: no limit is set.",
	}, func() float64 { return monthGauge(0) })
	_ = auto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_month_relay_budget_bytes",
		Help:      "The anonymous share mailbox's monthly relayed-byte budget (nf1.anon.month_relay_bytes): at or over it new shares are refused as not here (notice 19) and go to the next listed relay. 0: no budget.",
	}, func() float64 { return monthGauge(1) })
	_ = auto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: dispatcherNamespace,
		Name:      "nf1_anon_month_free_relay_bytes",
		Help:      "The free relay's limit of the same count (nf1.anon.month_free_relay_bytes): at or over it a new share without a Plus pass goes direct only (notice 21), until the month turns. 0: no limit.",
	}, func() float64 { return monthGauge(2) })
)

// NF1AnonMonth sets what the month budget gauges read (nil: none).
func NF1AnonMonth(f func() (used, budget, free int64)) {
	if f == nil {
		nf1AnonMonth.Store(nil)
		return
	}
	nf1AnonMonth.Store(&f)
}
