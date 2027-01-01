// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// scoped has the root make a code for the one name db-1 in group db that
// names no power.
func (f *logFleet) scoped(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, ck, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	k, err := orglog.EncodeKey(pub)
	check(t, err)
	f.append(t, f.log, orglog.OpCode, orglog.Code{Key: k, Person: "owner@example.com", Names: []string{"db-1"}, Groups: []string{"db"}, Expires: f.clk.Now().Add(time.Hour).Format(time.RFC3339)})
	return ck
}

// head is the position of the member log the issuer published.
func (f *logFleet) head(t *testing.T) uint64 {
	t.Helper()
	l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
	check(t, err)
	_, n := l.Head()
	return n
}

// TestJoinByCodeReviewsTheSignedScopeFirst: a joining machine reads what
// its code makes of it from the signed code entry before it signs
// anything: a name outside the code's names is refused there, and the
// review's no stops the join; in both the code key signed nothing (the
// log did not move, the code keeps its use). CodeScope.tla ScopeOnly.
func TestJoinByCodeReviewsTheSignedScopeFirst(t *testing.T) {
	t.Parallel()
	f := newLogFleet(t)
	code := f.scoped(t)
	eventually(t, "the issuer publishes the code", func() bool {
		l, err := ReadLog(f.ctx, f.relay, f.org.id, f.org.rootKey.Public(), 0)
		if err != nil || l == nil {
			return false
		}
		return len(l.State().Codes()) > 0
	})
	at := f.head(t)
	dir := filepath.Join(t.TempDir(), "machine")
	asked := 0
	review := func(c orglog.CodeInfo) error { asked++; return nil }

	_, err := JoinByCodeReviewed(f.ctx, f.relay, dir, f.org.pins, f.org.id, code, "web-9", review, hang, f.clk.Now)
	var ce *orglog.CodeError
	if !errors.As(err, &ce) || ce.Why != orglog.CodeName || asked != 0 {
		t.Fatalf("a name outside the code's names: %v (reviewed %d times), want the code's refusal before any review", err, asked)
	}
	if n := f.head(t); n != at {
		t.Fatalf("the log moved from %d to %d on a refused name: something was signed", at, n)
	}

	no := errors.New("not what I expected")
	var saw orglog.CodeInfo
	_, err = JoinByCodeReviewed(f.ctx, f.relay, dir, f.org.pins, f.org.id, code, "db-1", func(c orglog.CodeInfo) error { saw = c; return no }, hang, f.clk.Now)
	if !errors.Is(err, no) {
		t.Fatalf("a review that says no: %v, want its error", err)
	}
	if !slices.Equal(saw.Names, []string{"db-1"}) || !slices.Equal(saw.Groups, []string{"db"}) || len(saw.May) != 0 || saw.Uses != 1 || !saw.ByRoot {
		t.Fatalf("the review saw %+v, want the signed scope: db-1, group db, no power, one machine, the root's", saw)
	}
	if n := f.head(t); n != at {
		t.Fatalf("the log moved from %d to %d on a review's no: something was signed", at, n)
	}

	j, err := JoinByCodeReviewed(f.ctx, f.relay, dir, f.org.pins, f.org.id, code, "db-1", review, hang, f.clk.Now)
	check(t, err)
	if j.Cert.Subject.CommonName != "db-1" || asked != 1 {
		t.Fatalf("joined as %s after %d reviews, want db-1 after one", j.Cert.Subject.CommonName, asked)
	}
}
