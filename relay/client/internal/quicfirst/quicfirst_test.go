// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package quicfirst

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestChangedForgets: a change forgets the failures before it, and those
// told after it of dials begun before it; one of a dial begun since counts,
// and a dial TCP outran stays unanswered until it ends.
func TestChangedForgets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var f sync.Map
		began := time.Now()
		ended := Outrun(&f, "net")
		time.Sleep(time.Second)
		if Failed(&f, "net", began); !FailedRecently(&f, "net") {
			t.Fatal("a failure is not remembered")
		}
		if Answered(&f, "net", "relay"); !HasAnswered(&f, "net", "relay") || HasAnswered(&f, "net", "other") || HasAnswered(&f, "other", "relay") {
			t.Error("an answer is one relay's on one network")
		}
		if Changed(&f); FailedRecently(&f, "net") {
			t.Error("a change kept the failure before it")
		}
		if HasAnswered(&f, "net", "relay") {
			t.Error("a change kept the answer before it")
		}
		if Failed(&f, "net", began); FailedRecently(&f, "net") {
			t.Error("the end of a dial from before the change counts")
		}
		if !Unanswered(&f, "net") {
			t.Error("the change answered a dial still under way")
		}
		ended()
		if Unanswered(&f, "net") {
			t.Error("a dial that ended is unanswered")
		}
		began = time.Now()
		time.Sleep(time.Second)
		if Failed(&f, "net", began); !FailedRecently(&f, "net") {
			t.Error("a failure since the change is not remembered")
		}
	})
}
