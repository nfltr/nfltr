// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func cpLine(t testing.TB, s crypto.Signer, c Checkpoint) []byte {
	t.Helper()
	line, err := SignCheckpoint(s, c)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func cpCheck(l *Log, line []byte) error {
	c, err := ParseCheckpoint(line)
	if err != nil {
		return err
	}
	return l.CheckCheckpoint(c)
}

// TestCheckpointSigners: the root and a delegated admin sign checkpoints;
// the issuer, a machine, a one-shot key, an undelegated admin and the
// rotated-out root do not (MemberLog.tla CheckpointSigner, mutant
// cp-any-signer).
func TestCheckpointSigners(t *testing.T) {
	f := newOrg(t)
	c := NewCheckpoint(f.log, nil, Numbers{}, t0)
	for name, s := range map[string]crypto.Signer{"root": kRoot, "admin": kAdmin} {
		if err := cpCheck(f.log, cpLine(t, s, c)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, s := range map[string]crypto.Signer{"issuer": kIss, "machine": kAna, "recovery": kRec1} {
		if err := cpCheck(f.log, cpLine(t, s, c)); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: %v, want ErrCheckpoint", name, err)
		}
	}
	admin := cpLine(t, kAdmin, c)
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	if err := cpCheck(f.log, admin); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("an undelegated admin's checkpoint, signed before: %v, want ErrCheckpoint", err)
	}
	root := cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0))
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	if err := cpCheck(f.log, root); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("the rotated-out root's checkpoint: %v, want ErrCheckpoint", err)
	}
	if err := cpCheck(f.log, cpLine(t, kRoot2, NewCheckpoint(f.log, nil, Numbers{}, t0))); err != nil {
		t.Errorf("the new root's checkpoint: %v", err)
	}
}

// TestCheckpointNamesAHeldHead: a checkpoint is taken only when the log
// holds the head it names, at its n, valid and on its chosen chain
// (MemberLog.tla CpTakes, CpValid); another organisation's is refused.
func TestCheckpointNamesAHeldHead(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	c := NewCheckpoint(f.log, nil, Numbers{}, t0)
	if c.Head != h || c.N != n || c.Issuers != "0" || c.Life != int64(MaxCheckpointLife/time.Second) {
		t.Fatalf("NewCheckpoint = %+v", c)
	}
	behind := genesisOnly(t)
	if err := cpCheck(behind.log, cpLine(t, kRoot, c)); !errors.Is(err, ErrCheckpoint) || !strings.Contains(err.Error(), "does not hold") {
		t.Errorf("a head the log lacks: %v", err)
	}
	forged := f.sign(kIss, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "x-1", Person: "ana@example.com"})
	_ = f.log.Merge(forged) // held, never valid (the issuer signs no entry)
	fc := c
	fc.Head, fc.N = id(t, forged), n+1
	if err := cpCheck(f.log, cpLine(t, kRoot, fc)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("a head held but not valid: %v", err)
	}
	wrongN := c
	wrongN.N++
	if err := cpCheck(f.log, cpLine(t, kRoot, wrongN)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("a head at another n: %v", err)
	}
	other := c
	other.Org = strings.Repeat("a", 64)
	if err := cpCheck(f.log, cpLine(t, kRoot, other)); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("another organisation's: %v", err)
	}
	// a fork: the admin's add on an older head comes after the root's
	// removal and is refused; a checkpoint naming it names a valid entry of
	// another branch: it checks, and taking it (Anchor) moves the chain.
	pa, pn := f.log.Head()
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kBob)})
	side := f.on(pa, pn, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com"})
	if err := f.log.Merge(side); err != nil {
		t.Fatal(err)
	}
	if hd, _ := f.log.Head(); hd == id(t, side) {
		t.Fatal("the admin's later fork moved the chain off the root's removal")
	}
	sc := c
	sc.Head, sc.N = id(t, side), pn+1
	scp, err := ParseCheckpoint(cpLine(t, kRoot, sc))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.log.CheckCheckpoint(scp); err != nil {
		t.Fatalf("a checkpoint naming a valid entry of another branch: %v", err)
	}
	if err := f.log.Anchor(scp); err != nil {
		t.Fatal(err)
	}
	if hd, _ := f.log.Head(); hd != id(t, side) || !admits(f, kNew) {
		t.Error("the chain is not the one the checkpoint names")
	}
	if admits(f, kBob) {
		t.Error("the root's removal of bob-1, now off the chain, no longer denies")
	}
	// a head that ends no chain of valid entries: its parent is not held.
	g := newOrg(t)
	gap := g.on(strings.Repeat("b", 64), pn+3, kRoot, OpPersonAdd, PersonAdd{Email: "gap@example.com"})
	if err := g.log.Hold(gap); err != nil {
		t.Fatal(err)
	}
	gc := c
	gc.Head, gc.N = id(t, gap), pn+4
	if err := cpCheck(g.log, cpLine(t, kRoot, gc)); !errors.Is(err, ErrCheckpoint) || !strings.Contains(err.Error(), "no chain of valid entries") {
		t.Errorf("a checkpoint naming an entry after a gap: %v", err)
	}
}

// TestCheckpointHeadOnChain: the log's chain extends the head its
// checkpoint names, whatever arrives after and whatever arrived before
// (MemberLog.tla CheckpointOnChain, mutant cp-off-chain). Two admins sign
// on one head; the log takes one, the root signs on it and checkpoints
// that head. The sibling arrives, whichever id is lower: the chain stays,
// and the checkpoint still checks. A log that took the sibling first is
// moved by the checkpoint; an undelegated admin's checkpoint moves none.
func TestCheckpointHeadOnChain(t *testing.T) {
	for _, lowerFirst := range []bool{true, false} {
		f := newOrg(t)
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "ad2@example.com"})
		f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin2), Person: "ad2@example.com", Machine: "ad-2"})
		before := f.log.Lines()
		first := f.sign(kAdmin, OpPersonAdd, PersonAdd{Email: "x@example.com"})
		late := f.sign(kAdmin2, OpPersonAdd, PersonAdd{Email: "y@example.com"})
		if (id(t, first) < id(t, late)) != lowerFirst {
			first, late = late, first
		}
		if err := f.log.Append(first, t0); err != nil {
			t.Fatal(err)
		}
		f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"db"}})
		cp := cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0))
		c, err := ParseCheckpoint(cp)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.log.Anchor(c); err != nil {
			t.Fatal(err)
		}
		// a later head on the same chain: the checkpoint's head stays on it.
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "z@example.com"})
		head, _ := f.log.Head()
		if err := f.log.Merge(late); err != nil {
			t.Fatal(err)
		}
		if h, _ := f.log.Head(); h != head {
			t.Fatalf("lower id first %v: the sibling that came later moved the head", lowerFirst)
		}
		if err := cpCheck(f.log, cp); err != nil {
			t.Fatalf("the checkpoint after the sibling arrived: %v", err)
		}
		if g := f.log.State().Machines[kid(t, kAna)].Groups; !slices.Equal(g, []string{"db"}) {
			t.Fatalf("the move the checkpoint covers no longer applies: ana's groups %v", g)
		}
		// A holder the sibling reached first, then the sequencer's chain:
		// it refuses that chain until the checkpoint names it.
		v := New(f.log.org)
		if err := v.Merge(append(slices.Clone(before), late)...); err != nil {
			t.Fatal(err)
		}
		if err := v.Merge(f.log.Lines()...); err != nil {
			t.Fatal(err)
		}
		if h, _ := v.Head(); h != id(t, late) {
			t.Fatal("setup: the holder left the entry it took first with no checkpoint")
		}
		if err := v.Anchor(c); err != nil {
			t.Fatal(err)
		}
		if h, _ := v.Head(); h != head {
			t.Fatal("the checkpoint did not move the holder to the chain it names")
		}
		// The sibling's signer checkpoints its own branch, then the root
		// undelegates it: its checkpoint moves no log that holds the
		// undelegation.
		side := cpLine(t, kAdmin2, Checkpoint{V: 2, Org: f.log.org, Head: id(t, late), N: c.N - 1, Issuers: "0", At: at, Life: 3600})
		if e, _ := Parse(late); e.By != kid(t, kAdmin2) {
			side = cpLine(t, kAdmin, Checkpoint{V: 2, Org: f.log.org, Head: id(t, late), N: c.N - 1, Issuers: "0", At: at, Life: 3600})
		}
		sc, err := ParseCheckpoint(side)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.log.CheckCheckpoint(sc); err != nil {
			t.Fatalf("setup: an admin's checkpoint of its own branch: %v", err)
		}
		f.must(kRoot, OpUndelegate, Undelegate{Key: sc.By})
		head, _ = f.log.Head()
		if err := f.log.Anchor(sc); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("an undelegated admin's checkpoint: %v, want ErrCheckpoint", err)
		}
		if h, _ := f.log.Head(); h != head {
			t.Fatal("an undelegated admin's checkpoint moved the chain")
		}
	}
}

// TestCheckpointCanonical: one checkpoint has one byte form; its life is
// at most MaxCheckpointLife; its at is UTC to the second; its signature is
// over CheckpointPrefix, never a log entry's.
func TestCheckpointCanonical(t *testing.T) {
	f := newOrg(t)
	c := NewCheckpoint(f.log, big.NewInt(3), Numbers{}, t0)
	line := cpLine(t, kRoot, c)
	p, err := ParseCheckpoint(line)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Line(), line) || !p.Time().Equal(t0) || !p.Until().Equal(t0.Add(MaxCheckpointLife)) || p.IssuersNumber().Int64() != 3 {
		t.Fatalf("parsed %+v", p)
	}
	for name, mut := range map[string]func(*Checkpoint){
		"life too long": func(c *Checkpoint) { c.Life++ },
		"life zero":     func(c *Checkpoint) { c.Life = 0 },
		"local time":    func(c *Checkpoint) { c.At = "2026-11-30T10:00:00+01:00" },
		"issuers -1":    func(c *Checkpoint) { c.Issuers = "-1" },
		"issuers 03":    func(c *Checkpoint) { c.Issuers = "03" },
	} {
		m := c
		mut(&m)
		if _, err := ParseCheckpoint(cpLine(t, kRoot, m)); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: %v, want ErrCheckpoint", name, err)
		}
	}
	spaced := bytes.Replace(line, []byte(`,"n"`), []byte(`, "n"`), 1)
	if _, err := ParseCheckpoint(spaced); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("re-encoded: %v", err)
	}
	tampered := bytes.Replace(line, []byte(`"issuers":"3"`), []byte(`"issuers":"0"`), 1)
	if err := cpCheck(f.log, tampered); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("issuers changed after signing: %v", err)
	}
	// an entry's signature over the same fields is no checkpoint's
	if _, err := Parse(line); err == nil {
		t.Error("a checkpoint parsed as a log entry")
	}
}

// The numbers a checkpoint names are within [0, MaxNumber], and one above is
// named as MaxNumber; the form before v2.1.142 is told from a broken line.
func TestCheckpointNumbers(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	c := NewCheckpoint(f.log, nil, Numbers{Rules: MaxNumber + 1, Version: MaxNumber + 2}, t0)
	p, err := ParseCheckpoint(cpLine(t, kRoot, c))
	if err != nil || p.Numbers != (Numbers{Rules: MaxNumber, Version: MaxNumber}) {
		t.Fatalf("above the highest: %+v %v", p, err)
	}
	for _, n := range []Numbers{{Rules: -1}, {Version: -1}, {Rules: MaxNumber + 1}, {Version: MaxNumber + 1}} {
		c.Numbers = n
		if _, err := ParseCheckpoint(cpLine(t, kRoot, c)); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%+v: %v, want refused", n, err)
		}
	}
	c.Numbers, c.V = Numbers{}, 1
	if _, err := ParseCheckpoint(cpLine(t, kRoot, c)); !errors.Is(err, ErrOldCheckpoint) {
		t.Errorf("the form before: %v", err)
	}
}

// TestLaterCheckpointIsRefused: a checkpoint is one form and no more: a field
// or a version that this release does not know may bound what the checkpoint
// allows, so it is refused, not passed over.
func TestLaterCheckpointIsRefused(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	line := cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0))
	if err := cpCheck(f.log, line); err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string][]byte{
		"a later field":   append(bytes.Clone(line[:len(line)-1]), `,"later":1}`...),
		"a later version": bytes.Replace(line, []byte(`"v":2`), []byte(`"v":3`), 1),
	} {
		if _, err := ParseCheckpoint(l); bytes.Equal(l, line) || !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: %v, want ErrCheckpoint", name, err)
		}
	}
}
