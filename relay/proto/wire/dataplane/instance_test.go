// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dataplane

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestInstance: an instance goes through its header and an open's bytes as
// it is, a malformed one is none, and no way to print it shows it.
func TestInstance(t *testing.T) {
	t.Parallel()
	i := NewInstance()
	if i.IsZero() || i == NewInstance() {
		t.Fatal("two processes have one instance")
	}
	if got := ParseInstance([]string{i.Header()}); got != i {
		t.Error("the header does not name the instance")
	}
	if got, ok := InstanceOf(i.Bytes()); !ok || got != i {
		t.Error("the open's bytes do not name the instance")
	}
	if got, ok := InstanceOf(nil); !ok || !got.IsZero() || Instance.Bytes(Instance{}) != nil {
		t.Error("no bytes are not the instance that names none")
	}
	for _, b := range [][]byte{make([]byte, InstanceSize), i[:InstanceSize-1], append(i.Bytes(), 1)} {
		if _, ok := InstanceOf(b); ok {
			t.Errorf("%d malformed bytes are taken as an instance", len(b))
		}
	}
	for _, v := range [][]string{nil, {""}, {"zz"}, {i.Header()[2:]}, {i.Header(), i.Header()}, {strings.Repeat("0", 2*InstanceSize)}} {
		if !ParseInstance(v).IsZero() {
			t.Errorf("header values %q name an instance", v)
		}
	}
	for _, s := range []string{fmt.Sprint(i), fmt.Sprintf("%v", i), fmt.Sprintf("%+v", struct{ I Instance }{i}), fmt.Sprintf("%s", i)} {
		if strings.Contains(s, i.Header()[:8]) || strings.Contains(s, fmt.Sprint(i[0], i[1], i[2])) {
			t.Errorf("printing an instance shows it: %s", s)
		}
	}
}

// TestDrainFor: a drain goes through its header as it is, to the
// millisecond; anything that is no positive number states none, and none
// overflows a duration.
func TestDrainFor(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]time.Duration{
		0: 0, -time.Second: 0, time.Microsecond: time.Millisecond,
		2 * time.Minute: 2 * time.Minute, math.MaxInt64: math.MaxInt64 / time.Millisecond * time.Millisecond,
	} {
		var vals []string
		if kv := DrainForPairs(d); kv != nil {
			if len(kv) != 2 || kv[0] != DrainForHeader {
				t.Fatalf("DrainForPairs(%s) = %q", d, kv)
			}
			vals = kv[1:]
		}
		if got := DrainFor(vals); got != want {
			t.Errorf("a drain of %s is read as %s, want %s", d, got, want)
		}
	}
	for _, v := range []string{"", "x", "-1", "0", "1.5", "2m", "9223372036854775808"} {
		if got := DrainFor([]string{v}); got != 0 {
			t.Errorf("%q states a drain of %s", v, got)
		}
	}
	if got := DrainFor([]string{strconv.FormatInt(math.MaxInt64, 10)}); got <= 0 {
		t.Errorf("the largest number states %s", got)
	}
}
