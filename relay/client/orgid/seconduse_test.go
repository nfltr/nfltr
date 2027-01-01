// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A serving machine takes a peer's log lines in every member session's head
// exchange (Identity.TakeGossip: KeepGossip). One line, a second use of an
// invite's one-shot key signed beside the first with a lower id, is held
// and refused: the machine's chain stays the one the issuer sequenced, its
// checkpoint stands, it admits whom it admitted, it takes the
// organisation's next checkpoint, and an admin machine that took the same
// line renews over the organisation's head. The fork is reported once, by
// its signer (orglog.ErrFork).
func TestGossipedSecondUseOfAnInviteEndsAdmission(t *testing.T) {
	t.Parallel()
	o, l, ana := cpOrg(t)
	invKey, malKey := newKey(t), newKey(t)
	invPub, err := orglog.EncodeKey(invKey.Public())
	check(t, err)
	malPub, err := orglog.EncodeKey(malKey.Public())
	check(t, err)
	invite := l.sign(o.rootKey, orglog.OpInvite, orglog.Invite{Key: invPub, Email: "mal@acme.com", Expires: t0.Add(24 * time.Hour).Format(time.RFC3339), Groups: []string{"ci"}})
	join := l.sign(invKey, orglog.OpJoin, orglog.Join{Key: malPub, Machine: "mal-1"})
	carol, _ := o.person(t, "carol-1", "carol@acme.com", "ci")
	l.add(carol)
	l.sign(o.rootKey, orglog.OpPersonRemove, orglog.PersonRemove{Email: "mal@acme.com"}) // mal is out, person and machine

	at := t0.Add(time.Minute)
	if _, err := o.ver.TakeLog(l.lines()); err != nil {
		t.Fatal(err)
	}
	if took, err := o.ver.TakeCheckpoint(short(t, l, t0, nil), at); err != nil || !took {
		t.Fatalf("TakeCheckpoint: %v %v", took, err)
	}
	for _, c := range []struct {
		name string
		err  error
	}{{"ana-1", admit(o, ana, at)}, {"carol-1", admit(o, carol, at)}} {
		if c.err != nil {
			t.Fatalf("setup: %s: %v", c.name, c.err)
		}
	}

	// mal, removed, signs a second join with the invite's key on the
	// invite's entry, until its id is below the first join's.
	inv, err := orglog.Parse(invite)
	check(t, err)
	first, err := orglog.Parse(join)
	check(t, err)
	evilKey := newKey(t)
	evil, err := orglog.EncodeKey(evilKey.Public())
	check(t, err)
	body, err := orglog.Body(orglog.Join{Key: evil, Machine: "mal-2"})
	check(t, err)
	var second []byte
	for i := 0; second == nil; i++ {
		line, err := orglog.Sign(invKey, orglog.Entry{V: 1, Org: inv.Org, N: inv.N + 1, Prev: inv.ID(), Op: orglog.OpJoin,
			At: t0.Add(time.Duration(i) * time.Second).Format(time.RFC3339), Body: body})
		check(t, err)
		if e, err := orglog.Parse(line); err == nil && e.ID() < first.ID() {
			second = line
		}
	}

	// The line arrives as a peer's gossip (what Identity.TakeGossip runs).
	dir := t.TempDir()
	_, _, changed, err := KeepGossip(dir, o.ver, [][]byte{second}, nil, nil, nil, at)
	if !changed || !errors.Is(err, orglog.ErrFork) || !strings.Contains(err.Error(), "mal-1") && !strings.Contains(err.Error(), "an invite's or add code's key") {
		t.Fatalf("KeepGossip: changed %v, %v; want the line held and the fork reported (orglog.ErrFork, naming its signer)", changed, err)
	}
	if kept, _ := os.ReadFile(filepath.Join(dir, LogFile)); !bytes.Contains(kept, second) {
		t.Fatal("the line is not in the machine's log file")
	}
	if err := admit(o, ana, at); err != nil {
		t.Errorf("after one gossiped line the machine refuses ana-1, a member since before the invite: %v", err)
	}
	if err := admit(o, carol, at); err != nil {
		t.Errorf("after one gossiped line the machine refuses carol-1: %v", err)
	}

	// Taken again, the line reports nothing new.
	if _, _, changed, err := KeepGossip(dir, o.ver, [][]byte{second}, nil, nil, nil, at); changed || err != nil {
		t.Errorf("the same line again: changed %v, %v", changed, err)
	}
	if err := o.ver.LogForks(); !errors.Is(err, orglog.ErrFork) {
		t.Errorf("LogForks: %v, want the fork still named", err)
	}

	// The organisation's own next checkpoint (the sequencer's head) is
	// taken: the machine's chain is that one.
	if took, err := o.ver.TakeCheckpoint(short(t, l, at, nil), at); err != nil || !took {
		t.Errorf("the root's checkpoint of the organisation's head is refused: took %v, %v", took, err)
	}

	// An admin machine (here the root's) that took the same line signs its
	// renewal over the head it holds: the organisation's, not the fork's.
	later := at.Add(time.Minute)
	renewal, err := o.ver.SignCheckpoint(o.rootKey, later)
	check(t, err)
	rc, err := orglog.ParseCheckpoint(renewal)
	check(t, err)
	if head, n := l.log.Head(); rc.Head != head || rc.N != n {
		t.Fatalf("the renewal names entry %d %s, the organisation's head is %d %s", rc.N, rc.Head[:12], n, head[:12])
	}
	if took, err := o.ver.TakeCheckpoint(renewal, later); err != nil || !took {
		t.Fatalf("the renewal: took %v, %v", took, err)
	}
	if err := admit(o, ana, later); err != nil {
		t.Errorf("ana-1 after the renewal: %v", err)
	}
	if err := admit(o, carol, later); err != nil {
		t.Errorf("carol-1, whom the root added, after the renewal: %v", err)
	}
	evilID, err := orglog.KeyID(evilKey.Public())
	check(t, err)
	o.ver.mu.Lock()
	_, admitted := o.ver.log.State().Admits(evilID)
	o.ver.mu.Unlock()
	if admitted {
		t.Error("the log admits the second use's key")
	}
}

func admit(o *testOrg, leaf *x509.Certificate, at time.Time) error {
	_, err := o.ver.Check(leaf, o.iss, Peer{}, at)
	return err
}

// A machine following its organisation logs a competing entry it holds
// once, and a new one once more: the head exchange that brought it has no
// logger (WarnForks).
func TestWarnForksLogsEachNewForkOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var held error
		set := func(err error) { mu.Lock(); held = err; mu.Unlock() }
		var out bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&out, nil))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			WarnForks(ctx, time.Minute, func() error { mu.Lock(); defer mu.Unlock(); return held }, logger)
		}()
		count := func() int { return strings.Count(out.String(), "org: member log: ") }
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if count() != 0 {
			t.Fatalf("no fork held, logged: %s", out.String())
		}
		set(fmt.Errorf("%w: entry 3 aaaa", orglog.ErrFork))
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if count() != 1 || !strings.Contains(out.String(), "entry 3 aaaa") {
			t.Fatalf("one fork held for three checks, logged %d times: %s", count(), out.String())
		}
		set(fmt.Errorf("%w: entry 3 aaaa; entry 5 bbbb", orglog.ErrFork))
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if count() != 2 || !strings.Contains(out.String(), "entry 5 bbbb") {
			t.Fatalf("a second fork, logged %d times: %s", count(), out.String())
		}
		cancel()
		<-done
	})
}

// The sequencer's own channel handing a second entry on a parent (a
// hostile relay, or an issuer that sequenced both) changes nothing: the
// first one handed stays, the second is held, refused and reported.
func TestSequencedSecondEntryIsRefusedAndReported(t *testing.T) {
	t.Parallel()
	o, l, ana := cpOrg(t)
	at := t0.Add(time.Minute)
	if took, err := o.ver.TakeCheckpoint(short(t, l, t0, nil), at); err != nil || !took {
		t.Fatalf("TakeCheckpoint: %v %v", took, err)
	}
	head, n := l.log.Head()
	last, err := orglog.Parse(l.lines()[len(l.lines())-1])
	check(t, err)
	bea, _ := o.person(t, "bea-1", "bea@acme.com", "ci")
	l.add(bea)
	if _, err := o.ver.TakeLog(l.lines()); err != nil {
		t.Fatal(err)
	}
	evil, err := orglog.EncodeKey(newKey(t).Public())
	check(t, err)
	body, err := orglog.Body(orglog.MachineAdd{Key: evil, Machine: "root-2", Person: "ana@acme.com"})
	check(t, err)
	second, err := orglog.Sign(o.rootKey, orglog.Entry{V: 1, Org: last.Org, N: n + 1, Prev: head, Op: orglog.OpMachineAdd, At: at.Format(time.RFC3339), Body: body})
	check(t, err)
	if _, err := o.ver.TakeLog([][]byte{second}); err != nil {
		t.Fatalf("TakeLog: %v", err)
	}
	if err := o.ver.LogForks(); !errors.Is(err, orglog.ErrFork) || !strings.Contains(err.Error(), "the root") {
		t.Fatalf("LogForks: %v, want the root's second entry named", err)
	}
	if h := o.ver.gossipOf(nil).Head; h != mustHead(l) {
		t.Errorf("the chain's head moved to %s", h[:12])
	}
	for name, leaf := range map[string]*x509.Certificate{"ana-1": ana, "bea-1": bea} {
		if err := admit(o, leaf, at); err != nil {
			t.Errorf("%s after the second entry: %v", name, err)
		}
	}
}

func mustHead(l *memberLog) string { h, _ := l.log.Head(); return h }

// A member moved out of a group by the root signs a sibling of an earlier
// entry of its own, with a lower id, and hands the verifier that line and
// an older checkpoint still within its life. The verifier keeps the
// root's move: the member's certificate naming the old group is refused
// as before, from a peer or on the sequencer's channel.
func TestMembersSiblingKeepsTheRootsMove(t *testing.T) {
	t.Parallel()
	for way, take := range map[string]func(*Verifier, [][]byte) (bool, error){"a peer's": (*Verifier).HoldLog, "a sequenced": (*Verifier).TakeLog} {
		o, l, _ := cpOrg(t)
		bob, bobKey := o.person(t, "bob-1", "bob@acme.com", "ci", "web")
		l.add(bob)
		old := l.checkpointAt(t0.Add(-time.Hour))
		code := func() orglog.Code {
			k, err := orglog.EncodeKey(newKey(t).Public())
			check(t, err)
			return orglog.Code{Key: k, Person: "bob@acme.com", Names: []string{"*"}, May: orglog.Powers(), Groups: []string{"ci"}, Expires: t0.Add(time.Hour).Format(time.RFC3339)}
		}
		// Two entries of bob-1's on one head: the log takes the one with
		// the higher id, and the other, the lower, is the sibling.
		line, sib := l.on(bobKey, orglog.OpCode, code()), l.on(bobKey, orglog.OpCode, code())
		a, err := orglog.Parse(line)
		check(t, err)
		b, err := orglog.Parse(sib)
		check(t, err)
		if a.ID() < b.ID() {
			line, sib = sib, line
		}
		check(t, l.log.Append(line, t0))
		bobID, err := orglog.KeyID(bob.PublicKey)
		check(t, err)
		l.sign(o.rootKey, orglog.OpMachineMove, orglog.MachineMove{Key: bobID, Groups: []string{"ci"}}) // out of web
		if _, err := o.ver.TakeLog(l.lines()); err != nil {
			t.Fatal(err)
		}
		if took, err := o.ver.TakeCheckpoint(l.checkpointAt(t0), t0); !took {
			t.Fatalf("the newest checkpoint: %v", err)
		}
		at := t0.Add(time.Minute)
		if _, err := o.ver.Check(bob, o.iss, Peer{}, at); err == nil {
			t.Fatal("setup: the verifier admits bob-1's certificate in web after the move")
		}
		if _, err := take(o.ver, [][]byte{sib}); err != nil {
			t.Fatal(err)
		}
		_, _ = o.ver.TakeCheckpoint(old, at)
		if id, err := o.ver.Check(bob, o.iss, Peer{}, at); err == nil {
			t.Errorf("after %s sibling line the verifier admits bob-1's certificate in groups %v", way, id.Groups)
		}
		if err := o.ver.LogForks(); !errors.Is(err, orglog.ErrFork) || !strings.Contains(err.Error(), "bob-1") {
			t.Errorf("after %s sibling line: LogForks %v, want bob-1's entry named", way, err)
		}
	}
}
