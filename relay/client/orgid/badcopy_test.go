// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// brokenCopy is line with its signature replaced: the same signed bytes,
// so the same entry id, and a signature that does not verify.
func brokenCopy(t *testing.T, line []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	check(t, json.Unmarshal(line, &m))
	bad := `"` + base64.StdEncoding.EncodeToString([]byte("no signature")) + `"`
	out := bytes.Replace(line, m["sig"], []byte(bad), 1)
	a, err := orglog.Parse(line)
	check(t, err)
	b, err := orglog.Parse(out)
	check(t, err)
	if a.ID() != b.ID() || bytes.Equal(out, line) {
		t.Fatal("the copy is not another line of the same id")
	}
	return out
}

// A copy of the root's removal with a broken signature, taken first (from
// a session peer, or as the relay's copy of the log mailbox), is refused
// and not kept: the verifier takes the real removal, refuses the machine,
// takes the root's next checkpoint, writes the real line and not the copy,
// and a restart reads the same (MemberLog.tla SignedHeld).
func TestBrokenCopyOfARemovalIsNotKept(t *testing.T) {
	t.Parallel()
	for way, take := range map[string]func(*Verifier, [][]byte) (bool, error){"a peer's": (*Verifier).HoldLog, "a sequenced": (*Verifier).TakeLog} {
		o, l, ana := cpOrg(t)
		cp := l.checkpointAt(t0)
		if took, err := o.ver.TakeCheckpoint(cp, t0); !took {
			t.Fatalf("checkpoint: %v", err)
		}
		at := t0.Add(time.Minute)
		if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err != nil {
			t.Fatal(err)
		}
		l.remove(ana)
		removal := l.lines()[len(l.lines())-1]
		poison := brokenCopy(t, removal)
		if changed, err := take(o.ver, [][]byte{poison}); changed || err == nil {
			t.Fatalf("%s broken copy: changed %v, %v; want it refused", way, changed, err)
		}
		if _, err := o.ver.TakeLog(l.lines()); err != nil {
			t.Fatal(err)
		}
		if _, err := o.ver.Check(ana, o.iss, Peer{}, at); err == nil {
			t.Errorf("after %s broken copy the verifier still admits ana-1, whose removal it was then given", way)
		}
		if took, err := o.ver.TakeCheckpoint(l.checkpointAt(t0.Add(time.Hour)), t0.Add(time.Hour)); !took {
			t.Errorf("after %s broken copy the root's checkpoint of the head is refused: %v", way, err)
		}
		file := o.ver.LogFileBytes()
		if bytes.Contains(file, poison) || !bytes.Contains(file, removal) {
			t.Fatalf("after %s broken copy log.jsonl holds the copy, or not the removal", way)
		}
		// A restart: a new verifier reads the file back.
		fresh, err := NewVerifier(o.root, o.rec, Fingerprint(o.root), Fingerprint(o.rec))
		check(t, err)
		if _, err := TakeLogFile(fresh, file, nil); err != nil {
			t.Fatal(err)
		}
		check(t, fresh.TakeCRL(o.crl(t, t0), o.iss, t0))
		if took, err := fresh.TakeCheckpoint(cp, t0); !took {
			t.Fatalf("the restarted verifier's checkpoint: %v", err)
		}
		if _, err := fresh.Check(ana, o.iss, Peer{}, at); err == nil {
			t.Errorf("after %s broken copy and a restart the removed machine is admitted", way)
		}
	}
}
