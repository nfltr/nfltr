// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

// offerOf is a source of size bytes that says from and once.
func offerOf(t *testing.T, size int, from string, once bool) *Source {
	t.Helper()
	s, err := NewSource([]string{tree(t, size)})
	must(t, err)
	s.Manifest.From, s.Manifest.Once = from, once
	return s
}

// lookAt is Look on a session of s's, and what its sender's serve returned.
func lookAt(t *testing.T, s *Source, o Serving) (m Manifest, sum string, err error, served result) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		served.a, served.sent, served.err = s.ServeWith(a, o)
		_ = a.Close()
	}()
	m, sum, err = Look(b)
	_ = b.Close()
	<-done
	return m, sum, err, served
}

// TestLookAsksForNothing: a look reads the offer, who sends it and whether it
// is for one receiver, in one frame or many, and its sender is asked for
// nothing: no claim, no byte, no answer.
func TestLookAsksForNothing(t *testing.T) {
	t.Parallel()
	s := offerOf(t, 1<<20, "nas", true)
	want, err := s.Sum()
	must(t, err)
	m, sum, err, served := lookAt(t, s, Serving{Asking: func(string) *Refusal { t.Error("a look claimed"); return nil }})
	if err != nil || m.From != "nas" || !m.Once || len(m.Entries) != len(s.Manifest.Entries) || sum != want {
		t.Fatalf("looked at %+v, sum %q (want %q), %v", m, sum, want, err)
	}
	if served.err == nil || served.a.OK || served.sent != 0 {
		t.Fatalf("the sender of a look: %+v", served)
	}
}

// TestFromIsReadable: a sender's name for itself is shown to a person: what a
// terminal or a page would obey is not in it, nor more than MaxFrom bytes.
func TestFromIsReadable(t *testing.T) {
	t.Parallel()
	for from, want := range map[string]string{
		"nas":                          "nas",
		"  büro \t":                    "büro",
		"nas\x1b[2J\r\nfrom: bank":     "nas[2Jfrom: bank",
		"nas\u202egnp.exe":             "nasgnp.exe",
		strings.Repeat("é", MaxFrom):   strings.Repeat("é", MaxFrom/2),
		strings.Repeat("x", MaxFrom+9): strings.Repeat("x", MaxFrom),
	} {
		b, err := json.Marshal(head{Version: Version, From: from})
		must(t, err)
		if m, err := parseOffer([][]byte{b}, 9); err != nil || m.From != want {
			t.Errorf("%q is read as %q, %v; want %q", from, m.From, err, want)
		}
	}
}

// TestRefusalHasItsWord: a refusal in place of the offer, and one of the want,
// reach the receiver with their word; one without a word is a refusal too.
func TestRefusalHasItsWord(t *testing.T) {
	t.Parallel()
	s := offerOf(t, 1<<20, "", true)
	why := &Refusal{Message: "this link was already used", Word: "claimed"}
	for name, serve := range map[string]func(net.Conn) (Answer, int64, error){
		"the offer": func(c net.Conn) (Answer, int64, error) { return Answer{}, 0, RefuseWith(c, why) },
		"the want": func(c net.Conn) (Answer, int64, error) {
			return s.ServeWith(c, Serving{Asking: func(string) *Refusal { return why }, File: func(int, int64) { t.Error("a byte went") }})
		},
	} {
		dir := t.TempDir()
		_, rr := pipeSession(t, Receiving{Dir: dir}, serve)
		if !errors.Is(rr.err, ErrRefused) || RefusedWord(rr.err) != "claimed" || !strings.Contains(rr.err.Error(), why.Message) {
			t.Errorf("%s refused: %+v, word %q", name, rr, RefusedWord(rr.err))
		}
		if _, err := os.Stat(filepath.Join(dir, "tree")); err == nil {
			t.Errorf("%s refused, and a file is there", name)
		}
	}
	_, rr := pipeSession(t, Receiving{Dir: t.TempDir()}, func(c net.Conn) (Answer, int64, error) { return Answer{}, 0, Refuse(c, "busy") })
	if !errors.Is(rr.err, ErrRefused) || RefusedWord(rr.err) != "" {
		t.Errorf("refused without a word: %+v, word %q", rr, RefusedWord(rr.err))
	}
	if RefusedWord(errors.New("else")) != "" {
		t.Error("an error that is no refusal has a word")
	}
}

// TestEachSessionBringsTheClaim: every session of a receive brings the same
// claim, before a byte goes, for an offer to one receiver, and for no other
// offer.
func TestEachSessionBringsTheClaim(t *testing.T) {
	t.Parallel()
	for _, once := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			s := offerOf(t, 64*maxData, "", once)
			var mu sync.Mutex
			var claims []string
			var wg sync.WaitGroup
			dst := t.TempDir()
			a, err := ReceiveFrom(t.Context(), nil, Receiving{Dir: dst, K: 4, run: 4, Claim: func() (string, error) { return "mine", nil }, Open: func(context.Context) (Session, error) {
				a, b := net.Pipe()
				wg.Go(func() {
					_, _, _ = s.ServeWith(a, Serving{Asking: func(claim string) *Refusal {
						mu.Lock()
						defer mu.Unlock()
						claims = append(claims, claim)
						return nil
					}})
					_ = a.Close()
				})
				return one{b}, nil
			}})
			wg.Wait()
			if err != nil || !a.OK {
				t.Fatalf("once %v: %+v, %v", once, a, err)
			}
			if len(claims) < 4 {
				t.Fatalf("once %v: %d sessions, want 4 or more", once, len(claims))
			}
			for _, c := range claims {
				if (c == "mine") != once || !once && c != "" {
					t.Fatalf("once %v: a session brought the claim %q", once, c)
				}
			}
		})
	}
}
