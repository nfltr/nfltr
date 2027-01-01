// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// stampBox is hostedOver whose hosted signer holds a version (nil: none)
// and stamps the CRL asked for unless refuse.
type stampBox struct {
	*hostedOver
	version []byte
	refuse  bool
	asked   []int64
}

func (b *stampBox) OrgHostedVersion(context.Context, string) ([]byte, error) { return b.version, nil }

func (b *stampBox) OrgHostedAskStamp(_ context.Context, org string, n int64) (orghosted.StampAnswer, error) {
	b.asked = append(b.asked, n)
	if b.refuse {
		return orghosted.StampAnswer{}, errors.New("the relay holds the issuer's CRL 1, not yet 2")
	}
	body, _ := json.Marshal(orghosted.Stamp{OrgID: org, Number: n, At: time.Now()})
	return orghosted.StampAnswer{Stamp: orghosted.SignedStamp{Body: body}}, nil
}

// removeSetup is a hosted organisation (the root's machine) with ana
// joined, its relay b.
func removeSetup(t *testing.T, version []byte) (*harness, *stampBox) {
	t.Helper()
	h, relay, _, _ := approveSetup(t)
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b := &stampBox{hostedOver: &hostedOver{approveRelay: relay, delegate: pub}, version: version}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return b, nil }
	h.ok("delegate")
	_, invite, _ := h.people("invite", "ana@example.com")
	if code, out, errs := join(h.device(t), invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	h.env.relay = func() (relayAPI, error) { return &fakeRelay{}, nil }
	h.keys.onePerOpen = true
	old, oldRetry := stampWait, stampRetry
	stampWait, stampRetry = 50*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { stampWait, stampRetry = old, oldRetry })
	return h, b
}

// remove-before-stamp (the hosted signer's spec, HostedRemove.tla
// RemoveReturns): in a hosted organisation people remove fails, "not yet
// in effect", naming the command to run, until the relay's hosted signer
// stamps the removal's CRL; run again, it asks for the stamp only (no new
// act, no root signature) and succeeds once stamped.
func TestPeopleRemoveWaitsForTheStamp(t *testing.T) {
	h, b := removeSetup(t, []byte(`{}`))
	b.refuse = true
	code, _, errs := h.people("remove", "ana@example.com")
	if code == 0 || !strings.Contains(errs, "NOT YET IN EFFECT") || !strings.Contains(errs, "run: nfltr people remove ana@example.com") {
		t.Fatalf("remove before the stamp: %d %s", code, errs)
	}
	if len(b.asked) == 0 || b.asked[0] < 1 {
		t.Fatalf("asked for stamps %v", b.asked)
	}
	n, opened := b.asked[0], len(h.keys.summaries)
	b.refuse = false
	code, out, errs := h.people("remove", "ana@example.com")
	if code != 0 || !strings.Contains(out, "in effect: the relay's hosted signer stamped the issuer's CRL") {
		t.Fatalf("remove again once stamped: %d %q %s", code, out, errs)
	}
	if b.asked[len(b.asked)-1] != n || len(h.keys.summaries) != opened {
		t.Fatalf("run again: asked %v (want %d), root opened %d more times", b.asked, n, len(h.keys.summaries)-opened)
	}
	if _, err := os.Stat(filepath.Join(h.env.dir, removalsPending)); !os.IsNotExist(err) {
		t.Fatalf("the pending removal is still kept: %v", err)
	}
}

// Not hosted on the relay (it holds no version): no stamp asked for.
func TestPeopleRemoveUnhostedAsksNoStamp(t *testing.T) {
	h, b := removeSetup(t, nil)
	if code, out, errs := h.people("remove", "ana@example.com"); code != 0 || len(b.asked) != 0 || strings.Contains(out, "in effect:") {
		t.Fatalf("remove: %d %q %s, asked %v", code, out, errs, b.asked)
	}
}
