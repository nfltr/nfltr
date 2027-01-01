// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

// nf1.anon.month_relay_bytes and _file: off by default; one without the
// other, or a negative budget, fails the start naming the setting to fix
// (mutant month-no-file); both make a budget that a restart reads back.
func TestMonthBudgetSettings(t *testing.T) {
	t.Parallel()
	v := viper.New()
	path := filepath.Join(t.TempDir(), "month")
	now := func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }
	if m, err := monthBudget(v, now); m != nil || err != nil {
		t.Fatalf("the default: %v %v, want no budget", m, err)
	}
	for _, c := range []struct {
		bytes int64
		file  string
		want  string
	}{
		{1 << 40, "", "set nf1.anon.month_relay_file"},
		{0, path, "or unset nf1.anon.month_relay_file"},
		{-1, path, "or 0 for no budget"},
	} {
		v.Set("nf1.anon.month_relay_bytes", c.bytes)
		v.Set("nf1.anon.month_relay_file", c.file)
		if m, err := monthBudget(v, now); m != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("bytes %d, file %q: %v, want a refusal naming %q", c.bytes, c.file, err, c.want)
		}
	}
	for _, c := range []struct {
		free, bytes int64
		file, want  string
	}{
		{1 << 30, 0, "", "set nf1.anon.month_relay_file"},
		{-1, 0, path, "or 0 for no limit"},
		{1 << 30, 1 << 30, path, "lower it, or raise or unset nf1.anon.month_relay_bytes"}, // it would never act
	} {
		v.Set("nf1.anon.month_free_relay_bytes", c.free)
		v.Set("nf1.anon.month_relay_bytes", c.bytes)
		v.Set("nf1.anon.month_relay_file", c.file)
		if m, err := monthBudget(v, now); m != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("free %d, bytes %d, file %q: %v, want a refusal naming %q", c.free, c.bytes, c.file, err, c.want)
		}
	}
	v.Set("nf1.anon.month_relay_bytes", 0)
	if m, err := monthBudget(v, now); err != nil || m == nil || m.Budget != 0 || m.Free != 1<<30 {
		t.Fatalf("a free limit alone: %v %v", m, err)
	}
	v.Set("nf1.anon.month_relay_bytes", 1<<40)
	m, err := monthBudget(v, now)
	if err != nil || m == nil || m.Budget != 1<<40 {
		t.Fatalf("a budget and a file: %v %v", m, err)
	}
}
