// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The highest numbers of the root's lists a machine was shown
// (spec/rootheld/RulesFloor.tla): it goes by no older list, whatever the
// issuer and the relay sign. Each test names the model's mutant it stops.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// naming is the root's checkpoint of l's head at at that names n.
func naming(t testing.TB, l *memberLog, at time.Time, n orglog.Numbers) []byte {
	t.Helper()
	line, err := orglog.SignCheckpoint(l.o.rootKey, orglog.NewCheckpoint(l.log, nil, n, at.Truncate(time.Second)))
	check(t, err)
	return line
}

// newestOrg is machine web of an organisation whose status, a minute old,
// lets cli use pg by rules 1, run in a bubble.
type newestOrg struct {
	*testOrg
	dir   string
	web   *Identity
	chain []*x509.Certificate
	rule  []Rule
	given int // the statuses given, a second apart
}

func newNewestOrg(t *testing.T) *newestOrg {
	t.Helper()
	now := time.Now()
	n := &newestOrg{testOrg: newTestOrg(t, now), rule: []Rule{{Who: "group:db", Where: "group:web", Service: "pg"}}}
	d := t.TempDir()
	n.dir = filepath.Join(d, "web")
	n.enrolDir(t, n.dir, "web", now, "web")
	cli := n.enrolDir(t, filepath.Join(d, "cli"), "cli", now, "db")
	n.chain = []*x509.Certificate{cli, n.iss}
	n.web = load(t, n.dir)
	if err := n.takeRules(t, n.web, 1, true); err != nil {
		t.Fatal(err)
	}
	if err := n.admits(n.web); err != nil {
		t.Fatalf("not admitted by the rule: %v", err)
	}
	return n
}

// takeRules gives m the issuer's status of now with the root's rules num.
func (n *newestOrg) takeRules(t *testing.T, m *Identity, num int64, allowed bool) error {
	t.Helper()
	n.given++ // a later status than any before
	p := Policy{Number: num}
	if allowed {
		p.Rules = n.rule
	}
	sp, now := n.policy(t, p), time.Now().Add(time.Duration(n.given)*time.Second)
	_, err := m.TakeStatus(n.status(t, now, now.Add(crlLife), &sp), now)
	return err
}

func (n *newestOrg) admits(m *Identity) error {
	_, err := m.CheckClient(n.chain, []string{"pg"}, time.Now())
	return err
}

func behindRules(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "older") && !strings.Contains(err.Error(), "holds only") {
		t.Fatalf("%s: %v, want refused as older than the newest shown", what, err)
	}
}

// older-rules: the issuer keeps the removal back and goes on signing the
// rules before it as the newest. The next checkpoint names the removal's
// number: the open session is checked again and refused, no later status
// with the old rules is taken, and the newer rules end it.
func TestCheckpointEndsOlderRules(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		changed := n.web.Changed()
		if _, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, time.Now(), orglog.Numbers{Rules: 2})); err != nil {
			t.Fatal(err)
		}
		select {
		case <-changed:
		default:
			t.Fatal("open sessions are not checked again")
		}
		behindRules(t, "the held rules", n.admits(n.web))
		if _, err := n.web.CheckShell(Checked{Name: "cli", Groups: []string{"db"}}, "pg", time.Now()); err == nil {
			t.Fatal("a shell by older rules")
		}
		if err := n.web.Verifier().Behind(&n.web.rules); err == nil {
			t.Fatal("the machine does not say it is behind")
		}
		behindRules(t, "the liar's next status", n.takeRules(t, n.web, 1, true))
		check(t, n.takeRules(t, n.web, 2, true)) // the root's newest, whoever brings them
		if err := n.admits(n.web); err != nil {
			t.Fatalf("by the newest rules: %v", err)
		}
		if err := n.web.Verifier().Behind(&n.web.rules); err != nil {
			t.Fatal(err)
		}
	})
}

// newest-cp-only, floor-in-memory: a checkpoint that is not the newest one,
// so not kept, names the highest number. It counts at once and after a
// restart, when nothing else on disk says it.
func TestEveryCheckpointsNumberIsKept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		at := time.Now()
		if _, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, at, orglog.Numbers{Rules: 1})); err != nil {
			t.Fatal(err)
		}
		earlier := naming(t, n.ml, at.Add(-time.Minute), orglog.Numbers{Rules: 3, Version: 7})
		if _, err := n.web.TakeGossip(nil, nil, earlier); err != nil {
			t.Fatal(err)
		}
		behindRules(t, "the held rules", n.admits(n.web))
		again := load(t, n.dir)
		if got, want := again.Verifier().Newest(), (orglog.Numbers{Rules: 3, Version: 7}); got != want {
			t.Fatalf("after a restart: %+v, want %+v", got, want)
		}
		behindRules(t, "a status after the restart", n.takeRules(t, again, 2, true))
	})
}

// A checkpoint that names a CRL of issuers this machine lacks is not taken
// yet: its number counts already, or a relay that keeps that CRL back would
// keep the rules too.
func TestNumberOfACheckpointNotTakenYetCounts(t *testing.T) {
	t.Parallel()
	o, l, _ := cpOrg(t)
	c := orglog.NewCheckpoint(l.log, big.NewInt(1), orglog.Numbers{Rules: 4}, t0)
	line, err := orglog.SignCheckpoint(l.o.rootKey, c)
	check(t, err)
	if took, err := o.ver.TakeCheckpoint(line, t0); took || err == nil {
		t.Fatalf("taken without the CRL of issuers it names: %v %v", took, err)
	}
	if got := o.ver.Newest().Rules; got != 4 {
		t.Fatalf("newest rules %d, want 4", got)
	}
}

// list-no-floor: rules the root signed count also in a status that lapsed.
func TestNumberOfALapsedStatusCounts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		sp, now := n.policy(t, Policy{Number: 2}), time.Now()
		if took, err := n.web.TakeStatus(n.status(t, now.Add(-2*RulesLife), now, &sp), now); took || err == nil {
			t.Fatalf("a lapsed status: %v %v", took, err)
		}
		behindRules(t, "the held rules", n.admits(n.web))
		behindRules(t, "after a restart", n.takeRules(t, load(t, n.dir), 1, true))
	})
}

// Two processes of one machine share the file: neither writes back a lower
// number than the other was shown, and each learns the other's at its next
// Reload.
func TestProcessesShareTheHighestNumber(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		at := time.Now()
		if _, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, at, orglog.Numbers{Rules: 1})); err != nil {
			t.Fatal(err)
		}
		other := load(t, n.dir) // is shown 5 by a checkpoint it does not keep: the marks alone say it
		if _, err := other.TakeGossip(nil, nil, naming(t, n.ml, at.Add(-time.Minute), orglog.Numbers{Rules: 5})); err != nil {
			t.Fatal(err)
		}
		check(t, n.takeRules(t, n.web, 2, true)) // this process was not shown 5, and writes the file
		if got := load(t, n.dir).Verifier().Newest().Rules; got != 5 {
			t.Fatalf("the file says rules %d, want 5", got)
		}
		changed := n.web.Changed()
		if _, err := n.web.Reload(time.Now()); err != nil {
			t.Fatal(err)
		}
		behindRules(t, "after a Reload", n.admits(n.web))
		select {
		case <-changed:
		default:
			t.Fatal("open sessions are not checked again")
		}
	})
}

// A rotation begins the numbers again: the new root signs its own lists.
func TestRotationForgetsTheOldRootsNumbers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		if _, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, time.Now(), orglog.Numbers{Rules: 9, Version: 9})); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		root := n.rotate(t, time.Now())
		if _, err := n.web.TakeRotation(root.Raw); err != nil {
			t.Fatal(err)
		}
		if got := n.web.Verifier().Newest(); got != (orglog.Numbers{}) {
			t.Fatalf("after the rotation: %+v", got)
		}
		check(t, KeepMarks(n.dir, n.web.Verifier(), &n.web.rules))
		b, err := os.ReadFile(filepath.Join(n.dir, MarksFile))
		check(t, err)
		if strings.Contains(string(b), `"rules":9`) {
			t.Fatalf("the old root's numbers written under the new root: %s", b)
		}
	})
}

// An admin's stolen key names the highest number there is. The root signs
// above it, every member takes that, and an honest checkpoint of it stands.
func TestTheRootSignsAboveAnyCheckpoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newNewestOrg(t)
		if _, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, time.Now(), orglog.Numbers{Rules: orglog.MaxNumber})); err != nil {
			t.Fatal(err)
		}
		behindRules(t, "the held rules", n.admits(n.web))
		check(t, n.takeRules(t, n.web, orglog.MaxNumber+1, true))
		if err := n.admits(n.web); err != nil {
			t.Fatalf("by the root's next rules: %v", err)
		}
		time.Sleep(time.Second)
		if took, err := n.web.TakeGossip(nil, nil, naming(t, n.ml, time.Now(), n.web.Verifier().Newest())); !took || err != nil {
			t.Fatalf("the checkpoint of them: %v %v", took, err)
		}
		if err := n.admits(n.web); err != nil {
			t.Fatalf("under the checkpoint of them: %v", err)
		}
	})
}

// no-number-taken: the form nfltr signed before v2.1.142, with its own
// prefix, is refused whole, and a machine that holds nothing else admits no
// one and says which machine to update. The new form without the numbers is
// refused too.
func TestCheckpointWithoutNumbersRefused(t *testing.T) {
	t.Parallel()
	o, l, ana := cpOrg(t)
	c := orglog.NewCheckpoint(l.log, nil, orglog.Numbers{}, t0)
	by, err := orglog.KeyID(l.o.rootKey.Public())
	check(t, err)
	form := func(v int, prefix string) []byte {
		body := map[string]any{"v": v, "org": c.Org, "head": c.Head, "n": c.N, "issuers": c.Issuers, "at": c.At, "life": c.Life, "by": by}
		line := func() string {
			b := `{"v":` + jsonOf(t, body["v"])
			for _, k := range []string{"org", "head", "n", "issuers", "at", "life", "by", "sig"} {
				if f, ok := body[k]; ok {
					b += `,"` + k + `":` + jsonOf(t, f)
				}
			}
			return b + "}"
		}
		body["sig"] = base64.StdEncoding.EncodeToString(rootSign(t, l.o.rootKey, []byte(prefix+line())))
		return []byte(line())
	}
	if _, err := o.ver.TakeCheckpoint(form(1, "nfltr-org-checkpoint-v1\x00"), t0); !errors.Is(err, orglog.ErrOldCheckpoint) {
		t.Fatalf("the old form: %v, want ErrOldCheckpoint", err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0); err == nil || !strings.Contains(err.Error(), "before v2.1.142") || !strings.Contains(err.Error(), "admin machine") {
		t.Fatalf("a machine offered only the old form: %v", err)
	}
	if _, err := o.ver.TakeCheckpoint(form(2, orglog.CheckpointPrefix), t0); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("the new form without the numbers: %v", err)
	}
	if took, err := o.ver.TakeCheckpoint(naming(t, l, t0, orglog.Numbers{}), t0); !took || err != nil {
		t.Fatalf("one that says none are signed: %v %v", took, err)
	}
	if _, err := o.ver.Check(ana, o.iss, Peer{}, t0); err != nil {
		t.Fatal(err)
	}
}

func rootSign(t *testing.T, k *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	check(t, err)
	return sig
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return string(b)
}

// An admin machine's checkpoint names what its machine was shown.
func TestSignedCheckpointNamesTheNewest(t *testing.T) {
	t.Parallel()
	o, l, _ := cpOrg(t)
	n := orglog.Numbers{Rules: 6, Version: 8}
	if _, err := o.ver.TakeCheckpoint(naming(t, l, t0, n), t0); err != nil {
		t.Fatal(err)
	}
	line, err := o.ver.SignCheckpoint(l.o.rootKey, t0.Add(time.Hour))
	check(t, err)
	c, err := orglog.ParseCheckpoint(line)
	check(t, err)
	if c.Numbers != n {
		t.Fatalf("names %+v, want %+v", c.Numbers, n)
	}
}
