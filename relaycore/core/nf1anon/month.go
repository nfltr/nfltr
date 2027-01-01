// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/platform/metrics"
	"github.com/spf13/viper"
)

// MonthBudget is the share relay's month of relayed bytes with its limits
// nf1.anon.month_relay_bytes and nf1.anon.month_free_relay_bytes, counted in
// nf1.anon.month_relay_file (nil, nil: none), its gauges set
// (spec/RelayBudget.tla). A limit without a file, a file without a limit, a
// free limit that the budget never lets the relay reach, or a file that does
// not read fails the relay's start, naming the setting to fix.
func MonthBudget(now func() time.Time) (*anonshare.Month, error) {
	return monthBudget(viper.GetViper(), now)
}

// monthBudget is MonthBudget from v.
func monthBudget(v *viper.Viper, now func() time.Time) (*anonshare.Month, error) {
	budget := v.GetInt64("nf1.anon.month_relay_bytes")
	free := v.GetInt64("nf1.anon.month_free_relay_bytes")
	path := v.GetString("nf1.anon.month_relay_file")
	switch {
	case budget < 0:
		return nil, fmt.Errorf("nf1.anon.month_relay_bytes is %d: set the bytes a month (or 0 for no budget)", budget)
	case free < 0:
		return nil, fmt.Errorf("nf1.anon.month_free_relay_bytes is %d: set the bytes a month (or 0 for no limit)", free)
	case budget > 0 && free >= budget:
		return nil, fmt.Errorf("nf1.anon.month_free_relay_bytes (%d) is not under nf1.anon.month_relay_bytes (%d), which refuses every share first: lower it, or raise or unset nf1.anon.month_relay_bytes", free, budget)
	case budget+free == 0 && path != "":
		return nil, errors.New("nf1.anon.month_relay_file is set but no limit is: set nf1.anon.month_free_relay_bytes or nf1.anon.month_relay_bytes, or unset nf1.anon.month_relay_file")
	case budget+free == 0:
		metrics.NF1AnonMonth(nil)
		return nil, nil
	case path == "": // in memory only, a restart would forget the month's bytes (spec/RelayBudget.tla restart-zero)
		return nil, errors.New("a month's limit is set (nf1.anon.month_relay_bytes or nf1.anon.month_free_relay_bytes) but nf1.anon.month_relay_file is not: set nf1.anon.month_relay_file to a file on the relay's disk (the month's relayed bytes, kept across restarts)")
	}
	if now == nil {
		now = time.Now
	}
	m, err := anonshare.OpenMonth(path, budget, free, now())
	if err != nil {
		return nil, fmt.Errorf("nf1.anon.month_relay_file: %w", err)
	}
	metrics.NF1AnonMonth(func() (used, budget, free int64) { return m.Used(now()), m.Budget, m.Free })
	return m, nil
}
