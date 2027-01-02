// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The issuer certificate (30 days, renewed only by hand: nfltr org issuer
// renew) warns from ExpiryWarn before it expires and fails from
// ExpiryFail, in every organisation; the checkpoint (7 days, renewed by an
// admin machine from 3 days old) warns once its renewal is overdue and
// fails from ExpiryFail.
func TestExpiryThresholds(t *testing.T) {
	until := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left       time.Duration
		warn, fail bool
	}{
		{ExpiryWarn + time.Minute, false, false},
		{ExpiryWarn, true, false},
		{ExpiryFail + time.Minute, true, false},
		{ExpiryFail, true, true},
		{0, true, true},
		{-time.Hour, true, true},
	} {
		w, err := IssuerExpiry(until, until.Add(-c.left))
		if (w != "") != c.warn || (err != nil) != c.fail {
			t.Errorf("issuer, %s left: warning %q, error %v; want warn %v fail %v", c.left, w, err, c.warn, c.fail)
		}
		if c.warn && !strings.Contains(w+errString(err), "nfltr org issuer renew") {
			t.Errorf("issuer, %s left: %q %v does not say what to renew", c.left, w, err)
		}
	}
	signed := until.Add(-7 * 24 * time.Hour)
	for _, c := range []struct {
		age        time.Duration
		warn, fail bool
	}{
		{3*24*time.Hour - time.Minute, false, false},
		{3 * 24 * time.Hour, true, false},
		{4*24*time.Hour - time.Minute, true, false},
		{4 * 24 * time.Hour, true, true},
		{8 * 24 * time.Hour, true, true},
	} {
		w, err := CheckpointExpiry(signed, until, signed.Add(c.age))
		if (w != "") != c.warn || (err != nil) != c.fail {
			t.Errorf("checkpoint, %s old: warning %q, error %v; want warn %v fail %v", c.age, w, err, c.warn, c.fail)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A running nfltr up logs the issuer certificate's warning at start and
// once a day (on an injected clock and day), never while it is far off.
func TestWarnIssuerExpiryOnceADay(t *testing.T) {
	until := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := until.Add(-ExpiryWarn - 2*time.Hour)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	day := make(chan time.Time)
	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		warnIssuerExpiry(ctx, func() (time.Time, bool) { return until, true }, clock, day, func() <-chan struct{} { return nil }, slog.New(slog.NewTextHandler(&log, nil)))
	}()
	warnings := func(want int) {
		t.Helper()
		for deadline := stalltest.NewDeadline(5 * time.Second); strings.Count(log.String(), "nfltr org issuer renew") != want; time.Sleep(10 * time.Millisecond) {
			if deadline.Passed() {
				t.Fatalf("want %d warnings:\n%s", want, log.String())
			}
		}
	}
	tick := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
		day <- now
	}
	tick(time.Hour) // 7 d 1 h left
	time.Sleep(50 * time.Millisecond)
	warnings(0)
	tick(2 * time.Hour) // 6 d 23 h left
	warnings(1)
	tick(24 * time.Hour)
	warnings(2)
	cancel()
	<-done
}

// The warner also logs at the moment the issuer certificate expires,
// with no day passing: a session refused from then has its reason in the
// log, with what renews it.
func TestWarnIssuerExpiryAtTheExpiry(t *testing.T) {
	until := time.Now().Add(300 * time.Millisecond)
	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		warnIssuerExpiry(ctx, func() (time.Time, bool) { return until, true }, time.Now, nil, func() <-chan struct{} { return nil }, slog.New(slog.NewTextHandler(&log, nil)))
	}()
	defer func() { cancel(); <-done }()
	for deadline := stalltest.NewDeadline(5 * time.Second); !strings.Contains(log.String(), "the issuer certificate has expired"); time.Sleep(20 * time.Millisecond) {
		if deadline.Passed() {
			t.Fatalf("no log at the expiry:\n%s", log.String())
		}
	}
	if !strings.Contains(log.String(), "nfltr org issuer renew") {
		t.Fatalf("the expiry's log names no renewal:\n%s", log.String())
	}
}
