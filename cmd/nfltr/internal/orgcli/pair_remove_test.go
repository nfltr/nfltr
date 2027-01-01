// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Removing a phone app key that paired computers (relay-core
// spec/PairQr.tla Lose,
// Replace): nfltr access approvers --remove-key KEY takes --lost or
// --replaced, lists the computers only that key vouches for, refuses
// --replaced while there are any (naming them and the take-over step),
// asks one confirmation naming them for --lost (no terminal: --yes), and
// names the re-pair step after it.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
)

// pairComputer has the root carry app's pair act of a new computer named
// host for person into the member log (OpPair), as the phone's member
// connection does.
func (h *harness) pairComputer(t *testing.T, app softPasskey, person, host string) {
	t.Helper()
	ctx, cancel := stalltest.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	v, err := readAccess(ctx, h.env)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := orglog.EncodeKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sid := make([]byte, 16)
	_, _ = rand.Read(sid)
	act := orglog.PairAct{Org: "", Person: person, Key: mk, Sid: base64.RawURLEncoding.EncodeToString(sid), Exp: h.clock().Add(5 * time.Minute).Format(time.RFC3339)}
	var root *ecdsa.PrivateKey
	for _, k := range h.keys.keys {
		root = k
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	l, err := orgenrol.ReadLog(ctx, mb, v.policy.OrgID, v.pins.Root.PublicKey, 0)
	if err != nil || l == nil {
		t.Fatalf("the member log: %v", err)
	}
	act.Org = orgpki.LogID(l)
	sig, err := orglog.SignPairAct(app.key, act)
	if err != nil {
		t.Fatal(err)
	}
	if err := orgenrol.Append(ctx, mb, v.policy.OrgID, l, func(prev string, n uint64) ([]byte, error) {
		return orgpki.SignLogEntry(root, orgpki.LogID(l), prev, n, orglog.OpPair, orglog.Pair{Act: act, Machine: host, Approver: app.id(t), Sig: sig}, h.clock())
	}, orgenrol.AnswerWait); err != nil {
		t.Fatalf("the pair entry: %v", err)
	}
}

// removeKey runs nfltr access approvers --remove-key with args; confirm
// nil is no terminal, else its answer. It returns the exit code, the
// output and the question asked.
func (h *harness) removeKey(confirm *bool, args ...string) (code int, out, asked string) {
	var o, errb syncBuf
	e := h.env
	e.stdout, e.stderr = &o, &errb
	e.confirm = nil
	if confirm != nil {
		e.confirm = func(p string) (bool, error) { asked = p; return *confirm, nil }
	}
	return runAccess(append([]string{"approvers", "--remove-key"}, args...), e), o.String() + errb.String(), asked
}

func TestRemoveAppKeyLostOrReplaced(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "db-1/web", "alice@example.com")
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	srv := httptest.NewServer(approvalsHandler(db.env, time.Minute)) // a hang bound
	defer srv.Close()
	enrol := func(app softPasskey) {
		t.Helper()
		code, out, _ := h.enrolWith(t, []string{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--wait", "20s", "--scope", "db-1/web"}, testOrigin, true, func(_ string, secret []byte) {
			post(t, srv.URL+"/api/enrol", app.appOffer(t, secret, testOrigin))
		})
		if code != 0 {
			t.Fatalf("enrol the app's key: exit %d %q", code, out)
		}
	}
	old, spare := newSoftPasskey(t), newSoftPasskey(t)
	enrol(old)
	enrol(spare)
	h.pairComputer(t, old, "alice@example.com", "alice-laptop")
	signed := len(h.keys.summaries)
	no, yes := false, true

	// Refused before anything is signed: no way named, both named, or
	// lost/replaced/--yes without --remove-key.
	for _, args := range [][]string{{old.id(t)}, {old.id(t), "--lost", "--replaced"}} {
		if code, out, _ := h.removeKey(&yes, args...); code != 2 || !strings.Contains(out, "--lost") || !strings.Contains(out, "--replaced") {
			t.Errorf("--remove-key %v: exit %d %q, want a refusal naming --lost and --replaced", args, code, out)
		}
	}
	for _, args := range [][]string{
		{"approvers", "db-1/web", "alice@example.com", "--lost"},
		{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--lost"},
	} {
		if code, _, errs := h.access(args...); code != 2 || !strings.Contains(errs, "go with --remove-key KEYID") {
			t.Errorf("%v: exit %d %q, want a usage refusal naming --remove-key", args, code, errs)
		}
	}
	if code, out, _ := h.removeKey(&yes, spare.id(t), "--replaced", "--yes"); code != 2 || !strings.Contains(out, "--yes goes with --lost") {
		t.Errorf("--replaced --yes: exit %d %q", code, out)
	}

	// Replaced while alice-laptop has no other sponsor: refused, naming
	// it and the take-over step.
	if code, out, _ := h.removeKey(&yes, old.id(t), "--replaced"); code == 0 || !strings.Contains(out, "alice-laptop") || !strings.Contains(out, "Settings > Phones > Take over") || !strings.Contains(out, "nothing was signed") {
		t.Errorf("--replaced with a computer it alone vouches for: exit %d %q", code, out)
	}
	// Lost: no terminal and no --yes refused, naming --yes; the terminal's
	// question names alice-laptop, and no is refused.
	if code, out, _ := h.removeKey(nil, old.id(t), "--lost"); code == 0 || !strings.Contains(out, "alice-laptop") || !strings.Contains(out, "--yes") || !strings.Contains(out, "nothing was signed") {
		t.Errorf("--lost with no terminal: exit %d %q", code, out)
	}
	if code, out, asked := h.removeKey(&no, old.id(t), "--lost"); code == 0 || !strings.Contains(asked, "alice-laptop") || !strings.Contains(out, "nothing was signed") {
		t.Errorf("--lost answered no: exit %d %q, asked %q", code, out, asked)
	}
	if len(h.keys.summaries) != signed {
		t.Fatalf("a refusal opened the root: %q", h.keys.summaries[signed:])
	}

	// Lost with --yes: the computer ends, the next step names the
	// re-approve and the no-phone way.
	code, out, _ := h.removeKey(nil, old.id(t), "--lost", "--yes")
	if code != 0 || !strings.Contains(out, "alice-laptop") || !strings.Contains(out, "Next: on another phone of alice@example.com's, Re-approve") || !strings.Contains(out, "nfltr machines add") {
		t.Fatalf("--lost --yes: exit %d %q", code, out)
	}
	v, err := readAccess(t.Context(), h.env)
	if err != nil {
		t.Fatal(err)
	}
	l, err := orgpki.PinMemberLog(v.pins.Root.PublicKey, h.memberLines(t))
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(machinesOf(l.State()), func(m orglog.Machine) bool { return m.Machine == "alice-laptop" }) {
		t.Error("alice-laptop is admitted after its only phone was removed as lost")
	}

	// Replaced with nothing it alone vouches for: removed, its line
	// says no computer depended on it.
	if code, out, _ := h.removeKey(nil, spare.id(t), "--replaced"); code != 0 || !strings.Contains(out, "no computer depended on it alone") {
		t.Errorf("--replaced with no computer: exit %d %q", code, out)
	}
}

// machinesOf is the machines st admits.
func machinesOf(st *orglog.State) []orglog.Machine {
	var out []orglog.Machine
	for id := range st.Machines {
		if m, ok := st.Admits(id); ok {
			out = append(out, m)
		}
	}
	return out
}
