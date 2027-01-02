// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// The words are BIP-39's of the key's seed: its published vectors.
func TestRecoveryWordsAreBIP39(t *testing.T) {
	t.Parallel()
	for seed, want := range map[string]string{
		strings.Repeat("00", 32): strings.Repeat("abandon ", 23) + "art",
		strings.Repeat("ff", 32): strings.Repeat("zoo ", 23) + "vote",
		strings.Repeat("80", 32): "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
	} {
		b, _ := hex.DecodeString(seed)
		if got := strings.Join(recoveryWords(ed25519.NewKeyFromSeed(b)), " "); got != want {
			t.Errorf("%s: %s", seed[:4], got)
		}
	}
}

// Words written from a key's file sign as that file does; one wrong word, two
// swapped or one missing are refused, and no refusal repeats a word.
func TestRecoveryWordsSignAsTheFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file, paper := filepath.Join(dir, "r.key"), filepath.Join(dir, "words.txt")
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if err := orgissuer.WriteKey(file, orgissuer.PEMRecovery, key, true); err != nil {
		t.Fatal(err)
	}
	read := func(text string) ([]ed25519.PrivateKey, error) {
		if err := os.WriteFile(paper, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return readRecoveryKeys([]string{file, paper}, env{})
	}
	words := recoveryWords(key)
	numbered := ""
	for i, w := range words {
		numbered += " " + string(rune('0'+i%10)) + ". " + strings.ToUpper(w) + "\n"
	}
	for _, text := range []string{strings.Join(words, " "), numbered} {
		ks, err := read(text)
		if err != nil || len(ks) != 2 {
			t.Fatalf("read %d keys: %v", len(ks), err)
		}
		msg := []byte("a root")
		if !bytes.Equal(ed25519.Sign(ks[0], msg), ed25519.Sign(ks[1], msg)) || !ed25519.Verify(key.Public().(ed25519.PublicKey), msg, ed25519.Sign(ks[1], msg)) {
			t.Fatal("the words sign as another key than the file's")
		}
	}
	refused := 0
	for i := range words {
		wrong, swapped := slices.Clone(words), slices.Clone(words)
		wrong[i] = "notaword"
		if _, err := read(strings.Join(wrong, " ")); err == nil || strings.Contains(err.Error(), "notaword") {
			t.Fatalf("word %d wrong: %v", i+1, err)
		}
		j := (i + 1) % len(words)
		if words[i] == words[j] {
			continue
		}
		swapped[i], swapped[j] = swapped[j], swapped[i]
		ks, err := read(strings.Join(swapped, " "))
		if err != nil {
			refused++
		} else if ks[1].Equal(key) { // an 8-bit checksum misses one in 256: never as this key
			t.Fatalf("words %d and %d swapped are the same key", i+1, j+1)
		}
	}
	if refused < 20 {
		t.Errorf("%d of 24 swaps refused", refused)
	}
	if _, err := read(strings.Join(words[1:], " ")); err == nil {
		t.Error("23 words were a key")
	}
}

// answers runs nfltr org init --json against answer, and returns the lines it
// wrote and its exit status.
func (h *harness) answers(answer func(steps.Line) (steps.Answer, bool)) ([]steps.Line, string, int) {
	h.t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errb bytes.Buffer
	e := h.env
	e.stdin, e.stdout, e.stderr = inR, outW, &errb
	rc := make(chan int, 1)
	go func() { rc <- run([]string{"init", "--json"}, e); _ = outW.Close() }()
	var ls []steps.Line
	for d := json.NewDecoder(outR); ; {
		var l steps.Line
		if err := d.Decode(&l); err != nil {
			if !errors.Is(err, io.EOF) {
				h.t.Errorf("not JSON lines: %v", err)
			}
			break
		}
		ls = append(ls, l)
		if l.Ask == "" {
			continue
		}
		a, ok := answer(l)
		if !ok {
			_ = inW.Close()
			continue
		}
		b, _ := json.Marshal(a)
		_, _ = inW.Write(append(b, '\n'))
	}
	_ = inW.Close()
	return ls, errb.String(), <-rc
}

func rightWords(l steps.Line) [][]string {
	var out [][]string
	for _, k := range l.Keys {
		var ws []string
		for _, at := range k.Check {
			ws = append(ws, strings.Fields(k.Words)[at-1])
		}
		out = append(out, ws)
	}
	return out
}

func jsonHarness(t *testing.T) *harness {
	h, _ := fileHarness(t)
	h.setNow(time.Now())
	return h
}

func last(ls []steps.Line) steps.Line { return ls[len(ls)-1] }

// The passphrase and the words come over the pipe; words that are wrong are
// asked again, right ones put the keys away: their files go, the yes is kept.
func TestInitJSONPutsTheKeysAway(t *testing.T) {
	t.Parallel()
	h := jsonHarness(t)
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	tries := 0
	ls, errs, rc := h.answers(func(l steps.Line) (steps.Answer, bool) {
		switch l.Ask {
		case steps.AskNewPassphrase:
			if l.Min != minPassphrase {
				t.Errorf("min %d", l.Min)
			}
			return steps.Answer{Secret: goodPass}, true
		case steps.AskRecovery:
			tries++
			if l.Wrong != (tries > 1) || len(l.Keys) != 2 || len(l.Keys[0].Check) != checkWords {
				t.Errorf("try %d: wrong %v, %d keys", tries, l.Wrong, len(l.Keys))
			}
			if orgissuer.RecoverySafe(h.env.dir) || !fileExists(rec) || !fileExists(rec+".2") {
				t.Error("put away before the words were right")
			}
			w := rightWords(l)
			switch tries {
			case 1:
				w[1][2] = "zoo zoo"
			case 2:
				w[0], w[1] = w[1], w[0]
			}
			return steps.Answer{Words: w}, true
		}
		t.Errorf("asked %q", l.Ask)
		return steps.Answer{}, false
	})
	if rc != 0 || !last(ls).Done || last(ls).Later || tries != 3 {
		t.Fatalf("rc %d, %d tries, last %+v\n%s", rc, tries, last(ls).Error, errs)
	}
	if !orgissuer.RecoverySafe(h.env.dir) || fileExists(rec) || fileExists(rec+".2") || fileExists(filepath.Join(h.env.dir, checkedFile)) {
		t.Fatal("the keys are not put away")
	}
	if strings.Contains(errs, goodPass) {
		t.Fatal("stderr has the passphrase")
	}
	ls, _, rc = h.answers(func(l steps.Line) (steps.Answer, bool) {
		t.Errorf("asked %q again", l.Ask)
		return steps.Answer{}, false
	})
	if rc != 0 || !last(ls).Done || last(ls).Later {
		t.Fatalf("run again: rc %d %+v", rc, last(ls))
	}
}

// Later, or a program that goes away, keeps both files and no yes; the next
// run asks for the words only.
func TestInitJSONLater(t *testing.T) {
	t.Parallel()
	h := jsonHarness(t)
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	for _, c := range []struct {
		name string
		a    steps.Answer
		ok   bool
		rc   int
	}{{"later", steps.Answer{Later: true}, true, 0}, {"gone", steps.Answer{}, false, 1}} {
		asked := []string{}
		ls, _, rc := h.answers(func(l steps.Line) (steps.Answer, bool) {
			asked = append(asked, l.Ask)
			if l.Ask == steps.AskNewPassphrase {
				return steps.Answer{Secret: goodPass}, true
			}
			return c.a, c.ok
		})
		l := last(ls)
		if rc != c.rc || c.ok && (!l.Done || !l.Later) || !c.ok && l.Error != steps.Cancelled {
			t.Fatalf("%s: rc %d %+v", c.name, rc, l)
		}
		if want := map[bool]int{true: 2, false: 1}[c.ok]; len(asked) != want {
			t.Fatalf("%s: asked %q", c.name, asked)
		}
		if orgissuer.RecoverySafe(h.env.dir) || !fileExists(rec) || !fileExists(rec+".2") {
			t.Fatalf("%s: the keys count as put away", c.name)
		}
	}
}

// A run that stopped once the words were right is finished by the next, which
// asks nothing and removes only the keys that were checked.
func TestInitJSONFinishesTheRemoval(t *testing.T) {
	t.Parallel()
	h := jsonHarness(t)
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	var ids []string
	h.answers(func(l steps.Line) (steps.Answer, bool) {
		if l.Ask == steps.AskNewPassphrase {
			return steps.Answer{Secret: goodPass}, true
		}
		ks, err := recoveryFromWords(l.Keys[0].Words + " " + l.Keys[1].Words)
		if err != nil {
			t.Fatal(err)
		}
		ids = []string{keyID(ks[0]), keyID(ks[1])}
		return steps.Answer{Later: true}, true
	})
	if err := os.WriteFile(filepath.Join(h.env.dir, checkedFile), []byte("checked\n"+strings.Join(ids, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := errors.Join(os.Remove(rec), orgissuer.WriteKey(rec, orgissuer.PEMRecovery, other, true)); err != nil {
		t.Fatal(err)
	}
	ls, _, rc := h.answers(func(l steps.Line) (steps.Answer, bool) { t.Errorf("asked %q", l.Ask); return steps.Answer{}, false })
	if rc != 0 || last(ls).Later || !orgissuer.RecoverySafe(h.env.dir) || fileExists(rec+".2") {
		t.Fatalf("rc %d %+v", rc, last(ls))
	}
	if !fileExists(rec) {
		t.Fatal("removed a key that nobody checked")
	}
}

// Keys that the person moved off by hand: a yes is enough, a no leaves it.
func TestInitJSONKeysMovedByHand(t *testing.T) {
	t.Parallel()
	h := jsonHarness(t)
	h.answers(func(l steps.Line) (steps.Answer, bool) {
		return steps.Answer{Secret: goodPass, Later: true}, true
	})
	if err := os.RemoveAll(filepath.Join(h.home, "nfltr-recovery")); err != nil {
		t.Fatal(err)
	}
	for _, yes := range []bool{false, true} {
		ls, _, rc := h.answers(func(l steps.Line) (steps.Answer, bool) {
			if l.Ask != steps.AskRecoveryGone {
				t.Errorf("asked %q", l.Ask)
			}
			return steps.Answer{Yes: yes}, true
		})
		if rc != 0 || last(ls).Later == yes || orgissuer.RecoverySafe(h.env.dir) != yes {
			t.Fatalf("yes %v: rc %d %+v", yes, rc, last(ls))
		}
	}
}

// A passphrase that is too short, or a program that goes away at it, makes
// nothing.
func TestInitJSONRefusedLeavesNothing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a    steps.Answer
		ok   bool
		want string
	}{{steps.Answer{Secret: "short"}, true, steps.Passphrase}, {steps.Answer{}, false, steps.Cancelled}} {
		h := jsonHarness(t)
		ls, errs, rc := h.answers(func(steps.Line) (steps.Answer, bool) { return c.a, c.ok })
		if rc != 1 || last(ls).Error != c.want {
			t.Fatalf("rc %d %+v, want %s\n%s", rc, last(ls), c.want, errs)
		}
		initMadeNothing(t, h, filepath.Join(h.home, "nfltr-recovery", recoveryFile))
	}
}

// The account's organisation is on another machine, or the relay cannot say:
// told apart, and nothing is made.
func TestInitJSONAccountHasAnOrganisation(t *testing.T) {
	t.Parallel()
	for want, answer := range map[string]func(out any) error{
		steps.OtherOrg: func(out any) error { return json.Unmarshal([]byte(`{"account":"ana","org_id":"o-other"}`), out) },
		steps.Offline:  func(any) error { return errors.New("no route") },
	} {
		h := jsonHarness(t)
		h.env.self = func() (string, error) { return "mac", nil }
		h.env.relay = func() (relayAPI, error) {
			return relayFunc(func(_, _ string, out any) error { return answer(out) }), nil
		}
		ls, _, rc := h.answers(func(l steps.Line) (steps.Answer, bool) { t.Errorf("asked %q", l.Ask); return steps.Answer{}, false })
		if rc != 1 || last(ls).Error != want {
			t.Errorf("rc %d %+v, want %s", rc, last(ls), want)
		}
		initMadeNothing(t, h, filepath.Join(h.home, "nfltr-recovery", recoveryFile))
	}
}
