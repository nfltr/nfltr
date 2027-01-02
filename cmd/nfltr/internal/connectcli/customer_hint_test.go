// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
)

// A vendor's engineer with no grant in force (before the approval, after
// a revoke) is refused not_found, by this nfltr ("no machine of your
// account") or by the relay ("no grant in force of that organisation");
// on a machine that asked a customer (nfltr access request --org) the
// refusal names the request that asks again.
func TestNotFoundNamesTheCustomerRequest(t *testing.T) {
	//serial: replaces the package's customerOrgs for the test
	refused := &nfnet.Error{Code: nfnet.CodeNotFound, Message: "refused: no grant in force of that organisation names this machine's organisation and that machine"}
	for _, c := range []struct {
		name      string
		customers []string
		target    string
		want      string // "" none
	}{
		{"one customer", []string{"o-cust"}, "web/svc", "nfltr access request web/svc --org o-cust --reason WHY"},
		{"two customers", []string{"o-a", "o-b"}, "web/svc", "nfltr access request web/svc --org ID --reason WHY (ID: o-a or o-b;"},
		{"no customer", nil, "web/svc", ""},
		{"an nf1 address", []string{"o-cust"}, "nf1abc/svc", ""},
	} {
		customerOrgs = func() []string { return c.customers }
		ev := errorEvent(c.target, refused, nfnet.CodeUnreachable)
		if got := strings.Contains(ev.Message, "nfltr access request"); got != (c.want != "") || c.want != "" && !strings.Contains(ev.Message, c.want) {
			t.Errorf("%s: %q, want %q", c.name, ev.Message, c.want)
		}
	}
	customerOrgs = func() []string { return []string{"o-cust"} }
	// The serving machine's refusal (a revoke the issuer has not yet put
	// on the CRL): exit 10's message, which names this organisation's
	// request, names the customer's too.
	o := SessionOptions{Target: transportcli.Dest{Name: svcname.Name{Where: "web", Service: "svc"}}}
	if ev := o.errorEvent(&nfnet.Error{Code: nfnet.CodeE2EEClientRefused}, nfnet.CodeUnreachable); !strings.Contains(ev.Message, "nfltr access request web/svc --org o-cust") {
		t.Errorf("e2ee_client_refused: %q, want the customer's request", ev.Message)
	}
	if ev := errorEvent("web/svc", errors.New("x"), nfnet.CodeUnreachable); strings.Contains(ev.Message, "access request") {
		t.Errorf("an unreachable relay names a request: %q", ev.Message)
	}
	customerOrgs = func() []string { return nil }
	// A vendor's engineer who dials before asking: the name is nobody's
	// here, and the message gives the command that asks the customer.
	unknown := &nfnet.Error{Code: nfnet.CodeNotFound, Reason: relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND.String(), Message: "web/svc: no machine of your account"}
	if ev := errorEvent("web/svc", unknown, nfnet.CodeUnreachable); !strings.Contains(ev.Message, "nfltr access request INVITE") || !strings.Contains(ev.Message, "nfltr access request web/svc --org ID --reason WHY") {
		t.Errorf("an unknown name before any request: %q, want the request that asks the customer", ev.Message)
	}
}

// A session cut because the serving organisation revoked the access says
// so and gives the command that asks again; any other cut names none.
func TestRevokedSessionNamesTheRequest(t *testing.T) {
	//serial: replaces the package's customerOrgs for the test
	defer func(f func() []string) { customerOrgs = f }(customerOrgs)
	cut := &nfnet.Error{Code: nfnet.CodeReset, Reason: relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED.String(), Message: "session ended: the organisation serving it revoked this access"}
	for _, c := range []struct {
		customers []string
		want      string
	}{
		{[]string{"o-cust"}, "revoked this access; to ask again: nfltr access request web/svc --org o-cust --reason WHY"},
		{[]string{"o-a", "o-b"}, "nfltr access request web/svc --org ID --reason WHY (ID: o-a or o-b)"},
		{nil, "nfltr access request web/svc --for 1h --reason WHY"},
	} {
		customerOrgs = func() []string { return c.customers }
		if ev := errorEvent("web/svc", cut, nfnet.CodeReset); ev.Code != "reset" || !strings.Contains(ev.Message, c.want) {
			t.Errorf("customers %v: %+v, want %q", c.customers, ev, c.want)
		}
		if ev := errorEvent("web/svc", &nfnet.Error{Code: nfnet.CodeReset}, nfnet.CodeReset); strings.Contains(ev.Message, "access request") {
			t.Errorf("another cut names a request: %q", ev.Message)
		}
	}
}

// A vendor's engineer refused while a request waits is told whom it waits
// on, never to ask again (a third open request is refused); once the
// grant ended, when it ended and the command that asks again.
func TestRefusalSaysWhatBecameOfTheRequest(t *testing.T) {
	//serial: replaces the package's crossAsk and customerOrgs for the test
	defer func(f func(string, string, time.Time) (transportcli.CrossAsk, bool), g func() []string) {
		crossAsk, customerOrgs = f, g
	}(crossAsk, customerOrgs)
	customerOrgs = func() []string { return []string{"o-cust", "o-two"} }
	ask := transportcli.CrossAsk{Org: "o-cust", ID: "r-1", Where: "web", Service: "svc", Approver: "ann@cust.example", At: time.Now().Add(-time.Minute)}
	crossAsk = func(org, target string, _ time.Time) (transportcli.CrossAsk, bool) {
		return ask, target == "web/svc" && (org == "" || org == "o-cust")
	}
	const again = "nfltr access request web/svc --org o-cust --reason WHY"
	none := &nfnet.Error{Code: nfnet.CodeNotFound, Message: "this machine holds no grant of organisation o-cust for web/svc"}
	refused := &nfnet.Error{Code: nfnet.CodeE2EEClientRefused, Message: "refused"}
	to := func(org string) SessionOptions {
		return SessionOptions{Target: transportcli.Dest{Org: org, Name: svcname.Name{Where: "web", Service: "svc"}}}
	}
	for _, org := range []string{"o-cust", ""} { // --org, and the bare name
		if m := to(org).errorEvent(none, nfnet.CodeUnreachable).Message; !strings.Contains(m, "request r-1 is waiting on approver (ann@cust.example of organisation o-cust) since ") || strings.Contains(m, "nfltr access request") {
			t.Errorf("--org %q while it waits: %q, want whom it waits on and no request to make", org, m)
		}
	}
	if m := to("").errorEvent(refused, nfnet.CodeUnreachable).Message; strings.Contains(m, "r-1") {
		t.Errorf("the own organisation's web refused this machine: %q names the customer's request", m)
	}
	ask.Until = time.Now().Add(-time.Second)
	ended := "grant ended " + ask.Until.UTC().Format(time.RFC3339) + "; run " + again
	for _, err := range []error{none, refused} {
		if m := to("o-cust").errorEvent(err, nfnet.CodeUnreachable).Message; !strings.Contains(m, ended) {
			t.Errorf("after the grant's end: %q, want %q", m, ended)
		} else if strings.Contains(m, "nfltr access allow") || strings.Contains(m, "--for 4h") {
			t.Errorf("after the grant's end: %q names commands of the own organisation", m)
		}
	}
	cut := &nfnet.Error{Code: nfnet.CodeReset, Reason: relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED.String(), Message: "session ended: the access it was opened on reached its end"}
	for _, ahead := range []time.Duration{-time.Second, endSkew / 2} { // the serving machine's clock runs before this one
		ask.Until = time.Now().Add(ahead)
		if m := to("o-cust").errorEvent(cut, nfnet.CodeReset).Message; !strings.Contains(m, "reached its end; grant ended ") || !strings.Contains(m, "; run "+again) {
			t.Errorf("a session cut at the grant's end (%v from now): %q", ahead, m)
		}
	}
	// Not this grant's end: a certificate's, or the own organisation's.
	ask.Until = time.Now().Add(time.Hour)
	if m := to("o-cust").errorEvent(cut, nfnet.CodeReset).Message; strings.Contains(m, "; grant ended") || !strings.Contains(m, "open it again") {
		t.Errorf("a session cut before the grant's end: %q", m)
	}
	ask.Until = time.Now().Add(-time.Second)
	if m := to("").errorEvent(cut, nfnet.CodeReset).Message; strings.Contains(m, "o-cust") || !strings.Contains(m, "open it again") || !strings.Contains(m, "nfltr access request web/svc --for 1h") {
		t.Errorf("a session in the own organisation: %q", m)
	}
	// A grant in force that the customer's side refused: the record does
	// not say why, the request that asks again does.
	ask.Until = time.Now().Add(time.Hour)
	if m := to("o-cust").errorEvent(refused, nfnet.CodeUnreachable).Message; !strings.Contains(m, again) {
		t.Errorf("refused on a grant in force: %q, want %q", m, again)
	}
}

// A target given with --org that nothing else says how to reach still names
// the request that asks for it, and names it once.
func TestRefusalWithOrgNamesTheRequest(t *testing.T) {
	//serial: replaces the package's crossAsk for the test
	defer func(f func(string, string, time.Time) (transportcli.CrossAsk, bool)) { crossAsk = f }(crossAsk)
	crossAsk = func(string, string, time.Time) (transportcli.CrossAsk, bool) { return transportcli.CrossAsk{}, false }
	none := &nfnet.Error{Code: nfnet.CodeNotFound, Message: "this machine holds no grant of organisation o-cust"}
	for _, n := range []svcname.Name{{Where: "web", Service: "svc"}, {Service: "svc"}} {
		o := SessionOptions{Target: transportcli.Dest{Org: "o-cust", Name: n}}
		m := o.errorEvent(none, nfnet.CodeUnreachable).Message
		if strings.Count(m, "nfltr access request "+o.target()+" --org o-cust --reason WHY") != 1 {
			t.Errorf("%s: %q, want the request that asks for it, once", o.target(), m)
		}
	}
}

// A machine whose organisation rotated its root and that has not renewed
// is refused by every serving machine whatever its grants: the refusal
// names the command that renews it, not one that asks for access (found
// by the demo smoke: a vendor's engineer after the vendor's rotation).
func TestRefusalOnAMachineBehindItsRootNamesTheRenewal(t *testing.T) {
	//serial: replaces the package's rootBehind for the test
	old := rootBehind
	t.Cleanup(func() { rootBehind = old })
	for _, org := range []string{"", "o-cust"} {
		o := SessionOptions{Target: transportcli.Dest{Org: org, Name: svcname.Name{Where: "web", Service: "svc"}}}
		rootBehind = func(*orgid.Identity) bool { return true }
		m := o.errorEvent(&nfnet.Error{Code: nfnet.CodeE2EEClientRefused}, nfnet.CodeUnreachable).Message
		if !strings.Contains(m, "web/svc: refused") || !strings.Contains(m, "nfltr daemon install") || strings.Contains(m, "nfltr access ") {
			t.Errorf("org %q, behind its root: %s", org, m)
		}
		rootBehind = func(*orgid.Identity) bool { return false }
		if m := o.errorEvent(&nfnet.Error{Code: nfnet.CodeE2EEClientRefused}, nfnet.CodeUnreachable).Message; strings.Contains(m, "nfltr daemon install") {
			t.Errorf("org %q, at its root: %s", org, m)
		}
	}
}
