// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

// What this machine asked of customers' organisations and what became of
// it, as its own files know it: a customer's status is its own and is
// never read here (TakeCustomer), so a request that waits, and a grant
// that ended, which the relay then no longer holds, are said from this
// record (nfltr access grants, a refused session).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// CrossRequestsFile, beside CustomersFile, lists this machine's requests
// to customers, "<organisation> <request> <CrossAsk JSON>" a line: the
// boxes a customer's approver answers it in with a direct grant, which no
// issuer carries (orgenrol.CrossDirect). A later line of the same request
// adds what was learned of it since (an answer, a grant's end). A line of
// an older nfltr has no JSON.
const CrossRequestsFile = "cross-requests"

// CrossAsk is one request of this machine to another organisation (nfltr
// access request --org) and its answer, once this machine learned it.
type CrossAsk struct {
	Org      string    `json:"org"`
	ID       string    `json:"id"`
	Where    string    `json:"where,omitempty"` // the customer's machine; "": a line that says nothing of the request
	Service  string    `json:"service,omitempty"`
	ForS     int64     `json:"for_s,omitempty"` // how long, in seconds
	Reason   string    `json:"reason,omitempty"`
	Approver string    `json:"approver,omitempty"` // whom the customer's invite names; "" when asked by its id
	At       time.Time `json:"at,omitzero"`

	Unsent  bool      `json:"unsent,omitempty"` // refused by the issuer, or never posted: nobody will answer it
	Denied  time.Time `json:"denied,omitzero"`  // when this machine read the denial
	Until   time.Time `json:"until,omitzero"`   // its grant's end
	Revoked time.Time `json:"revoked,omitzero"` // when the customer revoked its grant
	Back    time.Time `json:"back,omitzero"`    // when this machine gave it back (nfltr access revoke), answered or not
}

// CrossAsk states (CrossAsk.State).
const (
	AskWaiting = "waiting" // no approver answered yet
	AskGranted = "granted" // its grant is in force
	AskEnded   = "ended"   // its grant reached its end
	AskRevoked = "revoked"
	AskDenied  = "denied"
	AskLapsed  = "lapsed" // nobody answered within orgpki.OrderLife
	AskUnsent  = "unsent"
	AskBack    = "given back"
)

// State is a's state at now.
func (a CrossAsk) State(now time.Time) string {
	switch {
	case !a.Back.IsZero():
		return AskBack
	case !a.Revoked.IsZero():
		return AskRevoked
	case !a.Until.IsZero() && now.Before(a.Until):
		return AskGranted
	case !a.Until.IsZero():
		return AskEnded
	case !a.Denied.IsZero():
		return AskDenied
	case a.Unsent:
		return AskUnsent
	case now.Before(a.Void()):
		return AskWaiting
	}
	return AskLapsed
}

// Void is when a lapses with no answer.
func (a CrossAsk) Void() time.Time { return a.At.Add(orgpki.OrderLife) }

// Target is what a asked for, <machine>/<service>.
func (a CrossAsk) Target() string { return a.Where + "/" + a.Service }

// Again is the command that asks for a's service again.
func (a CrossAsk) Again() string {
	return "nfltr access request " + a.Target() + " --org " + a.Org + " --reason WHY"
}

// Approve is the line a's approver types. It gives whoever holds it
// nothing: the issuer takes the answer of an approver of the service only
// (relay org/orgpki grantAnswer), and a serving machine checks the signer
// again (relay client/orgid).
func (a CrossAsk) Approve() string { return "nfltr access approve " + a.ID }

// Approvals are the Approve lines of this machine's requests that wait at
// now for a's service of a's organisation, a's own among them.
func Approvals(a CrossAsk, now time.Time) []string { return approvals(CrossAsks(orgDir()), a, now) }

func approvals(asks []CrossAsk, a CrossAsk, now time.Time) []string {
	var lines []string
	for _, b := range asks {
		if b.Org == a.Org && b.Target() == a.Target() && b.State(now) == AskWaiting {
			lines = append(lines, b.Approve())
		}
	}
	return lines
}

// SendApprover is what a person who waits is told to pass on: each of
// lines (CrossAsk.Approve) on a line of its own, ready to paste.
func SendApprover(lines ...string) string {
	return "send the approver this, to run on their machine:\n  " + strings.Join(lines, "\n  ") + "\n"
}

// Waits says whom a waits on, since when, and what they run.
func (a CrossAsk) Waits() string {
	who := "an approver organisation " + a.Org + " named for " + a.Target()
	if a.Approver != "" {
		who = a.Approver + " of organisation " + a.Org
	}
	return fmt.Sprintf("waiting on approver (%s) since %s; they answer with %s, until %s", who, stampUTC(a.At), a.Approve(), stampUTC(a.Void()))
}

// Refused is why a session to a's service has no grant at now and the one
// next step; "" when the record does not say (a grant it holds in force:
// what refused the session, a revoke not yet listed, is not in it).
func (a CrossAsk) Refused(now time.Time) string {
	switch a.State(now) {
	case AskWaiting:
		return fmt.Sprintf("request %s is %s; nfltr access grants shows the answer", a.ID, a.Waits())
	case AskEnded:
		return fmt.Sprintf("grant ended %s; run %s to ask again", stampUTC(a.Until), a.Again())
	case AskRevoked:
		return fmt.Sprintf("organisation %s revoked the grant at %s; run %s to ask again", a.Org, stampUTC(a.Revoked), a.Again())
	case AskBack:
		return fmt.Sprintf("this machine gave request %s back at %s; run %s to ask again", a.ID, stampUTC(a.Back), a.Again())
	case AskDenied:
		return fmt.Sprintf("the approver of organisation %s denied request %s; run %s to ask again", a.Org, a.ID, a.Again())
	case AskLapsed:
		return fmt.Sprintf("nobody answered request %s by %s; run %s to ask again", a.ID, stampUTC(a.Void()), a.Again())
	}
	return ""
}

func stampUTC(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// AddCrossRequest records a in dir's CrossRequestsFile, durably (the file
// and dir fsynced) when it returns nil: a request before it is sent, so
// its answer is always looked for, and again what is learned of it.
func AddCrossRequest(dir string, a CrossAsk) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return orgaudit.AppendLines(orgaudit.OS, filepath.Join(dir, CrossRequestsFile), []byte(a.Org+" "+a.ID+" "+string(b)+"\n"))
}

// CrossAsks are the requests in dir's CrossRequestsFile, in the order they
// were made, each as its last line says.
func CrossAsks(dir string) []CrossAsk {
	data, err := os.ReadFile(filepath.Join(dir, CrossRequestsFile)) // #nosec G304 -- the machine's own directory
	if err != nil {
		return nil
	}
	var asks []CrossAsk
	for s := bufio.NewScanner(bytes.NewReader(data)); s.Scan(); {
		f := strings.SplitN(strings.TrimSpace(s.Text()), " ", 3)
		if len(f) < 2 {
			continue
		}
		var a CrossAsk
		if len(f) == 3 && json.Unmarshal([]byte(f[2]), &a) != nil {
			a = CrossAsk{}
		}
		a.Org, a.ID = f[0], f[1]
		i := slices.IndexFunc(asks, func(b CrossAsk) bool { return b.Org == a.Org && b.ID == a.ID })
		switch {
		case i < 0:
			asks = append(asks, a)
		case a.Where != "":
			asks[i] = a
		}
	}
	return asks
}

// crossRequests are the requests to organisation org in dir's
// CrossRequestsFile.
func crossRequests(dir, org string) []string {
	var ids []string
	for _, a := range CrossAsks(dir) {
		if a.Org == org {
			ids = append(ids, a.ID)
		}
	}
	return ids
}

// GrantEnd is when the serving machine ends a grant until until: the
// whole second, as the certificate that carries it says it.
func GrantEnd(until time.Time) time.Time { return until.UTC().Truncate(time.Second) }

// recordAnswers keeps in dir's CrossRequestsFile what customer org's relay
// copy now says of this machine's requests: the denied ones and the grants
// (their end, their revoke). The relay holds a denial for an hour and a
// grant until its end; the record outlives both.
func recordAnswers(dir, org string, denied []string, grants []CustomerGrant, now time.Time) error {
	for _, a := range CrossAsks(dir) {
		if a.Org != org || a.Where == "" {
			continue
		}
		was := a
		if a.Denied.IsZero() && slices.Contains(denied, a.ID) {
			a.Denied = now.UTC()
		}
		for _, g := range grants {
			if g.ID == a.ID {
				a.Until, a.Revoked = GrantEnd(g.Until), g.Revoked.UTC()
			}
		}
		if a == was {
			continue
		}
		if err := AddCrossRequest(dir, a); err != nil {
			return err
		}
	}
	return nil
}

// GiveBack records at now that this machine gives a back and forgets the
// grants of it that m holds: no session of this machine presents one from
// here on, whatever the customer's organisation answers.
func GiveBack(m *orgid.Identity, dir string, a CrossAsk, now time.Time) error {
	if a.Back.IsZero() {
		a.Back = now.UTC()
		if err := AddCrossRequest(dir, a); err != nil {
			return err
		}
	}
	return m.DropDirectGrant(a.Org, a.ID)
}

// givenBack is whether this machine gave request id of organisation org
// back.
func givenBack(asks []CrossAsk, org, id string) bool {
	return slices.ContainsFunc(asks, func(a CrossAsk) bool { return a.Org == org && a.ID == id && !a.Back.IsZero() })
}

// AskOf is this machine's request for name to organisation org ("": to
// any) that says why it holds no grant for it at now: one granted, else
// one that waits, else the last made. False when it made none the record
// describes.
func AskOf(org string, name svcname.Name, now time.Time) (CrossAsk, bool) {
	return askOf(CrossAsks(orgDir()), org, name, now)
}

func askOf(asks []CrossAsk, org string, name svcname.Name, now time.Time) (best CrossAsk, ok bool) {
	rank := func(a CrossAsk) int {
		switch a.State(now) {
		case AskGranted:
			return 2
		case AskWaiting:
			return 1
		}
		return 0
	}
	for _, a := range asks {
		if a.Where != name.Where || a.Service != name.Service || org != "" && a.Org != org || a.State(now) == AskUnsent {
			continue
		}
		if !ok || rank(a) > rank(best) || rank(a) == rank(best) && !a.At.Before(best.At) {
			best, ok = a, true
		}
	}
	return best, ok
}
