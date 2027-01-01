// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr org init --json: init for a program that asks its person itself
// (package steps). It makes, resumes and refuses what init does; only the
// recovery keys go further: their words are typed back before they count as
// safe, and then their files here are removed.

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// checkedFile lists the recovery keys whose words were right, until their
// files are removed and the owner's yes is noted: a run that stopped between
// is finished by the next.
const checkedFile = "recovery-checked"

// checkWords is how many words of each key are typed back.
const checkWords = 3

// talkEnv is e with t in the terminal's place.
func talkEnv(e env, t *steps.Talk) env {
	e.talk, e.stdin, e.stdout = t, strings.NewReader(""), io.Discard
	e.confirm = nil
	if r, ok := e.roots[orgpki.RootFile].(fileRoot); ok {
		// Create asks twice; the program that asks compared the two itself.
		var made []byte
		r.passphrase = func(prompt string) ([]byte, error) {
			if made != nil {
				again := made
				made = nil
				return again, nil
			}
			fresh := strings.HasPrefix(prompt, newPassphrase)
			l := steps.Line{Ask: steps.AskPassphrase}
			if fresh {
				l = steps.Line{Ask: steps.AskNewPassphrase, Min: minPassphrase}
			}
			a, err := t.Ask(l)
			if err != nil {
				return nil, err
			}
			if fresh {
				made = []byte(a.Secret)
			}
			return []byte(a.Secret), nil
		}
		e.roots = map[string]rootKeys{orgpki.RootSecureEnclave: e.roots[orgpki.RootSecureEnclave], orgpki.RootFile: r}
	}
	return e
}

// initEnd is how an init --json that failed with err ends.
func initEnd(err error) error {
	switch {
	case errors.Is(err, secureenclave.ErrCancelled):
		return steps.Error(steps.Cancelled, err)
	case errors.Is(err, errPassphrase):
		return steps.Error(steps.Passphrase, err)
	}
	return err
}

// putAwayRecovery has the owner put both recovery keys away: true once they
// did, false for later.
func putAwayRecovery(recOut string, e env) (bool, error) {
	if orgissuer.RecoverySafe(e.dir) {
		return true, nil
	}
	checked := filepath.Join(e.dir, checkedFile)
	ids, err := os.ReadFile(checked) // #nosec G304 -- this command's own note in the organisation's directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if len(ids) == 0 {
		ids = []byte("checked\n") // for keys that are here no more
		here := recoveryHere(recOut, e)
		if len(here) > 0 {
			right, err := askWords(here, e)
			if err != nil || right == nil {
				return false, err
			}
			ids = append(ids, strings.Join(right, "\n")+"\n"...)
		}
		if len(here) < 2 {
			a, err := e.talk.Ask(steps.Line{Ask: steps.AskRecoveryGone})
			if err != nil || !a.Yes {
				return false, err
			}
		}
		if err := atomicfile.Write(checked, ids, 0o600); err != nil {
			return false, err
		}
	}
	teststep.Here("org-init/recovery-checked")
	for _, p := range recoveryHere(recOut, e) {
		if ks, err := readRecoveryKeys([]string{p}, e); err != nil || !slices.Contains(strings.Fields(string(ids)), keyID(ks[0])) {
			continue // another key's file, or none: not ours to remove
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if err := noteRecoverySafe(e); err != nil {
		return false, err
	}
	if err := os.Remove(checked); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// askWords asks for words of each key in files until they are right, and
// returns the keys' ids (nil: later).
func askWords(files []string, e env) ([]string, error) {
	l := steps.Line{Ask: steps.AskRecovery}
	var ids []string
	for i, f := range files {
		ks, err := readRecoveryKeys([]string{f}, e)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(f) // #nosec G304 -- the owner's own recovery key file
		if err != nil {
			return nil, err
		}
		check, err := places(checkWords)
		if err != nil {
			return nil, err
		}
		l.Keys = append(l.Keys, steps.Key{N: i + 1, Words: strings.Join(recoveryWords(ks[0]), " "), PEM: string(data), Check: check})
		ids = append(ids, keyID(ks[0]))
	}
	for {
		a, err := e.talk.Ask(l)
		if err != nil || a.Later {
			return nil, err
		}
		if wordsRight(l.Keys, a.Words) {
			return ids, nil
		}
		l.Wrong = true
	}
}

func wordsRight(keys []steps.Key, typed [][]string) bool {
	if len(typed) != len(keys) {
		return false
	}
	right := 1
	for i, k := range keys {
		words := strings.Fields(k.Words)
		if len(typed[i]) != len(k.Check) {
			return false
		}
		for j, at := range k.Check {
			w := strings.ToLower(strings.TrimSpace(typed[i][j]))
			right &= subtle.ConstantTimeCompare([]byte(w), []byte(words[at-1]))
		}
	}
	return right == 1
}

// places is n different places of a key's words, in order.
func places(n int) ([]int, error) {
	var out []int
	for len(out) < n {
		at, err := rand.Int(rand.Reader, big.NewInt(recoveryWordCount))
		if err != nil {
			return nil, err
		}
		if p := int(at.Int64()) + 1; !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

// noteRecoverySafe keeps the owner's yes.
func noteRecoverySafe(e env) error {
	if err := atomicfile.Write(filepath.Join(e.dir, orgissuer.RecoverySafeFile), []byte(e.now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return fmt.Errorf("your answer was not saved: %w; run nfltr org init again", err)
	}
	return nil
}

// recoverySafe is init's last question, at a terminal or to a program.
func recoverySafe(recOut string, again bool, e env) error {
	if e.talk == nil {
		return askRecoverySafe(recOut, again, e)
	}
	safe, err := putAwayRecovery(recOut, e)
	*e.putAway = safe
	return err
}
