// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// raw is a signed line of an op this release does not know, as a newer one
// would write it, on f's head.
func (f *fx) raw(s crypto.Signer, op string) []byte {
	f.t.Helper()
	line := f.sign(s, OpPersonAdd, PersonAdd{Email: "x@example.com"})
	return bytes.Replace(line, []byte(`"op":"person-add"`), []byte(`"op":"`+op+`"`), 1)
}

// TestUnknownKindStopsTheLog: a holder that meets an entry of a kind it
// does not know keeps the state before it, takes nothing after it, and says
// to update; it goes on once it can read the entry.
func TestUnknownKindStopsTheLog(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	head, n := f.log.Head()
	was := len(f.log.State().Persons)
	unknown := f.raw(kRoot, "recovery-replace")

	// What the issuer, which knows the entry, sequences next follows it.
	made := strings.Repeat("ab", 32) // the id a newer nfltr gives the entry
	later := f.on(made, n+1, kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	err := f.log.Merge(unknown, later)
	if !errors.Is(err, ErrNewer) || !errors.Is(err, ErrEntry) || !strings.Contains(err.Error(), "nfltr update") || !strings.Contains(err.Error(), "recovery-replace") {
		t.Fatalf("an entry of an unknown kind: %v, want ErrNewer, naming it and the update", err)
	}
	if h, m := f.log.Head(); h != head || m != n {
		t.Fatalf("the head moved to %d %s, want %d %s", m, h, n, head)
	}
	st := f.log.State()
	if len(st.Persons) != was || !admits(f, kAna) {
		t.Fatalf("persons %v, want the state before the unknown entry", st.Persons)
	}
	if err := f.log.Append(unknown, t0); !errors.Is(err, ErrNewer) {
		t.Fatalf("Append: %v, want ErrNewer", err)
	}
	v3 := bytes.Replace(f.sign(kRoot, OpPersonAdd, PersonAdd{Email: "x@example.com"}), []byte(`{"v":1,`), []byte(`{"v":3,`), 1)
	if err := f.log.Merge(v3); !errors.Is(err, ErrNewer) {
		t.Fatalf("an entry of version 3: %v, want ErrNewer", err)
	}

	// Read again without its gap, the log goes on.
	next := f.sign(kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
	after := f.on(id(t, next), n+1, kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"})
	if err := f.log.Merge(after); err != nil {
		t.Fatal(err)
	}
	if err := f.log.Merge(next, after); err != nil {
		t.Fatal(err)
	}
	if h, _ := f.log.Head(); h != id(t, after) {
		t.Fatal("the log did not go on once the missing entry was read")
	}
}

// TestReplay: the whole of a log this rule takes, and the first line it
// refuses of one that holds a use of an ended invite, with how many build
// on it; the log is not changed.
func TestReplay(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"testdata/old-org.jsonl", "testdata/old-org-revoked.jsonl"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		lines, _ := SplitFile(b)
		if head, refused, err := Replay(lines); err != nil || len(refused) != 0 || head != uint64(len(lines)) {
			t.Errorf("%s: head %d of %d, refused %v, %v", name, head, len(lines), refused, err)
		}
	}

	f := newOrg(t)
	made := oneShots[0].make(f, kAdmin, exp)
	f.must(kRoot, OpCodeCancel, CodeCancel{Code: id(t, made)})
	_, n := f.log.Head()
	join := oneShots[0].use(f, t0)
	later := f.on(id(t, join), n+1, kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
	last := f.on(id(t, later), n+2, kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"})
	lines := append(f.log.Chain(), join, later, last)
	head, refused, err := Replay(lines)
	if err != nil || head != n || len(refused) != 1 {
		t.Fatalf("head %d, refused %v, %v; want %d and the join alone", head, refused, err, n)
	}
	var ce *CodeError
	if r := refused[0]; r.Line != int(n)+1 || r.N != n+1 || r.Op != OpJoin || r.After != 2 || !errors.As(r.Err, &ce) || ce.Why != CodeCancelled {
		t.Fatalf("refused %+v, want the join on line %d, cancelled, 2 after it", r, n+1)
	}

	// A fork's second entry, and a line of a newer release.
	head, refused, err = Replay(append(f.log.Chain(), f.raw(kRoot, "new-kind"), f.dated(t0.Add(time.Minute), kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"}), f.sign(kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"})))
	if err != nil || head != n+1 || len(refused) != 2 || !errors.Is(refused[0].Err, ErrNewer) || refused[1].Op != OpPersonAdd {
		t.Fatalf("head %d, refused %v, %v", head, refused, err)
	}
	for _, lines := range [][][]byte{nil, {[]byte("x")}, {join}} {
		if _, _, err := Replay(lines); err == nil {
			t.Errorf("Replay of %q: no error", lines)
		}
	}
}
