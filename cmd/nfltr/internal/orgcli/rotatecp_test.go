// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// nfltr org rotate signs the member log's checkpoint with the new root
// (its batch asked for it): a checkpoint signed before the rotation is no
// longer valid on a machine (orgid: "the root rotated: fail closed until a
// newer one"), and with none newer every machine admitted no one
// (smoke-test-org-enrol's rotate: "holds no checkpoint").
func TestRotateSignsTheCheckpoint(t *testing.T) {
	h, _ := fileHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	h.setNow(h.clock().Add(time.Hour))
	if code, _, errs := h.run(bothKeys(t, rec), "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	st := iss.MemberLogState()
	cp, err := orglog.ParseCheckpoint(iss.Checkpoint())
	if err != nil {
		t.Fatal(err)
	}
	ch := iss.MemberLog()
	last, err := orglog.Parse(ch[len(ch)-1])
	if err != nil {
		t.Fatal(err)
	}
	if last.Op != orglog.OpRotate || cp.Head != last.ID() || cp.By != st.Root {
		t.Fatalf("checkpoint of head %s by %s; want the rotate entry %s (%s) by the new root %s", cp.Head, cp.By, last.ID(), last.Op, st.Root)
	}
}

// Two rotations back to back, at the same clock second, both take (a
// root's NotBefore has whole seconds; the second was refused as "a
// replayed rotation"), each naming its next step.
func TestRotateTwiceInOneSecond(t *testing.T) {
	h, _ := fileHarness(t)
	rec := filepath.Join(h.tmp, "recovery.key")
	h.ok("init", "--groups", "web", "--recovery-out", rec)
	h.setNow(h.clock().Add(time.Hour))
	for i := 1; i <= 2; i++ {
		if code, out, errs := h.run(bothKeys(t, rec), "rotate", "--recovery-key-file", "-"); code != 0 || !strings.Contains(out, "nfltr org status") {
			t.Fatalf("rotate %d in the same second: exit %d\n%s%s", i, code, out, errs)
		}
	}
}
