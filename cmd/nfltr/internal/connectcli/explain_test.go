// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestRefusedRelayCertificateNamesThePin: a session to a relay whose
// certificate is not trusted fails with an error event naming the
// --cert-sha256 that trusts it, once.
func TestRefusedRelayCertificateNamesThePin(t *testing.T) {
	t.Parallel()
	cert := relaytrusttest.New(t).Kinds[2].Cert // self-signed
	srv := relaytrusttest.Serve(t, cert)
	d, err := nfnet.NewDialer(transportcli.DialConfig(relaytrusttest.Addr(srv), true, "", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = d.E2EEPolicy(ctx)
	ev := errorEvent("agent/ssh", err, nfnet.CodeUnreachable)
	if want := "--cert-sha256 " + relaytrust.Fingerprint(cert.Leaf.Raw); strings.Count(ev.Message, want) != 1 {
		t.Fatalf("message %q does not say %q once", ev.Message, want)
	}
}

// TestSessionOnGRPCAddressNamesTheHTTPAddress: a session opened against a
// bare gRPC server (not a relay, whose one port serves HTTP too) fails
// saying which address it reached and what it needs, not with the HTTP/2
// bytes the gRPC server answered.
func TestSessionOnGRPCAddressNamesTheHTTPAddress(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	go func() { _ = s.Serve(l) }()
	defer s.Stop()
	d, err := nfnet.NewDialer(transportcli.DialConfig(l.Addr().String(), false, "", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = d.DialTarget(ctx, nfnet.Target{Kind: nfnet.AgentTarget, Agent: "agent", Service: "ssh"}, nfnet.DialOptions{Plain: true})
	ev := errorEvent("agent/ssh", err, nfnet.CodeUnreachable)
	if ev.Code != nfnet.CodeUnreachable.String() {
		t.Fatalf("code %s (%v), want unreachable", ev.Code, err)
	}
	for _, want := range []string{l.Addr().String(), "did not answer HTTP", "the relay's address"} {
		if !strings.Contains(ev.Message, want) {
			t.Errorf("message %q does not say %q", ev.Message, want)
		}
	}
	if strings.Contains(ev.Message, `\x00`) {
		t.Errorf("message %q quotes the gRPC server's bytes", ev.Message)
	}
}

// TestModeMismatchNamesPlain: the relay's organisation mode answers say
// their way out in nfltr's flags, not the SDK's option names.
func TestModeMismatchNamesPlain(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]string{
		relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE.String(): "--plain (plain: true on a connect: mapping)",
		relayv1.ErrorReason_ERROR_REASON_E2EE_REQUIRED.String():    "without --plain",
	} {
		e := &nfnet.Error{Code: nfnet.CodeE2EEPinMismatch, Reason: reason, Message: "no (relay): the service is something; DialOptions.Plain or Plain"}
		if got := explain(e); !strings.HasPrefix(got, "no (relay): the service is ") || !strings.Contains(got, want) || strings.Contains(got, "DialOptions") {
			t.Errorf("%s: %q, want %q and no SDK option", reason, got, want)
		}
	}
}

// TestPathEventNamesThePeer: a direct path event carries the peer's
// address (the NAT lab's group_dial row reads it); a relayed one none.
func TestPathEventNamesThePeer(t *testing.T) {
	t.Parallel()
	peer := netip.MustParseAddrPort("203.0.113.7:41641")
	if ev := pathEvent("web/db", nfnet.Event{Kind: "path", Path: "direct", Peer: peer}); ev.Peer != peer.String() {
		t.Errorf("direct path event peer = %q, want %q", ev.Peer, peer)
	}
	if ev := pathEvent("web/db", nfnet.Event{Kind: "path", Path: "relayed", Reason: "direct_lost"}); ev.Peer != "" {
		t.Errorf("relayed path event peer = %q, want none", ev.Peer)
	}
	// the punch round's attempts (punch_attempts reads them)
	if ev := pathEvent("web/db", nfnet.Event{Kind: "path", Path: "relayed", Reason: "no_answer", Attempts: 3}); ev.Attempts != 3 {
		t.Errorf("path event attempts = %d, want 3", ev.Attempts)
	}
	// which session moved: a cp runs up to 4 at once
	if ev := pathEvent("web/db", nfnet.Event{Kind: "path", Path: "direct", Session: "s-1"}); ev.Session != "s-1" {
		t.Errorf("path event session = %q, want s-1", ev.Session)
	}
}

// A refused machine is one plain line naming the sign-in command for the
// relay in use once, and no certificate (a message such as
// "the relay refused this machine's certificate ...: 401" named none).
func TestRefusedMachineNamesTheSignInOnce(t *testing.T) {
	t.Parallel()
	e := &nfnet.Error{Code: nfnet.CodeAuth, Message: nfnet.ErrMachineRefused.Error(), Err: fmt.Errorf("%w: dataplane: relay answered the upgrade with 401", nfnet.ErrMachineRefused)}
	got := errorEvent("rig.home9/echo", e, nfnet.CodeUnreachable).Message
	if want := nfnet.ErrMachineRefused.Error() + ": sign in again: " + machinecli.EnrolFix(); got != want {
		t.Fatalf("message %q, want %q", got, want)
	}
}

// A refused machine is told the relay's reason, with the sign-in command:
// from the name lookup's answer (nfltr-relay's
// authMiddleware's 401 status JSON), or a gRPC status; one naming none
// keeps the words above.
func TestRefusedMachineSaysTheRelaysReason(t *testing.T) {
	t.Parallel()
	for reason, want := range map[relayv1.ErrorReason]string{
		relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED:      "the relay no longer accepts this machine: it was revoked: sign in again: ",
		relayv1.ErrorReason_ERROR_REASON_MACHINE_EXPIRED:      "the relay no longer accepts this machine: its certificate expired more than 90 days ago (the machine was offline) and no longer renews: sign in again: ",
		relayv1.ErrorReason_ERROR_REASON_MACHINE_NOT_ENROLLED: "the relay knows no enrolled machine for this credential: sign in to enrol it: ",
	} {
		st, _ := status.New(codes.Unauthenticated, "words").WithDetails(&errdetails.ErrorInfo{Reason: reason.String()})
		for name, cause := range map[string]error{
			"lookup": &presenceclient.Error{HTTPStatus: 401, Reason: reason.String(), Message: "words"},
			"grpc":   st.Err(),
		} {
			e := &nfnet.Error{Code: nfnet.CodeAuth, Message: nfnet.ErrMachineRefused.Error(), Err: fmt.Errorf("%w: %w", nfnet.ErrMachineRefused, cause)}
			if got := errorEvent("rig.home9/echo", e, nfnet.CodeUnreachable).Message; got != want+machinecli.EnrolFix() {
				t.Errorf("%s %s: %q, want %q", reason, name, got, want+machinecli.EnrolFix())
			}
		}
	}
}

// A session the relay refuses for want of an accepted sign-in (a machine
// revoked while its nfltr forward runs) names what shows why: "authentication
// required" alone left the person guessing.
func TestUnauthenticatedSessionNamesStatus(t *testing.T) {
	t.Parallel()
	refused := &nfnet.Error{Code: nfnet.CodeAuth, Reason: relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String(), Message: "authentication required (hop 0, trace 1)"}
	if got := errorEvent("web-1/web", refused, nfnet.CodeUnreachable).Message; !strings.Contains(got, "revoked") || !strings.HasSuffix(got, "nfltr status shows which, and the way back") {
		t.Fatalf("the refusal: %q", got)
	}
}

// A person the organisation refused is told how to ask and who decides;
// an nf1 address's
// refusal is not a person's.
func TestRefusalNamesAccessRequest(t *testing.T) {
	t.Parallel()
	refused := &nfnet.Error{Code: nfnet.CodeE2EEClientRefused, Message: "the service refused this machine's organisation certificate"}
	if got := errorEvent("db-1/pg", refused, nfnet.CodeReset).Message; !strings.Contains(got, "nfltr access request db-1/pg --for 1h") || !strings.Contains(got, "approvers decide") {
		t.Fatalf("the refusal: %q", got)
	}
	if got := errorEvent("nf1abc", refused, nfnet.CodeReset).Message; strings.Contains(got, "access request") {
		t.Fatalf("an nf1 refusal names a request: %q", got)
	}
}

// A service that is not online (its machine offline, or the service not
// served there) names how to serve it there and what is online
// (a misuse audit found the error named no command).
func TestOfflineNamesServeAndServices(t *testing.T) {
	t.Parallel()
	offline := &nfnet.Error{Code: nfnet.CodeNotFound, Reason: relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE.String(), Message: "agent box not connected (relay)"}
	want := "agent box not connected (relay); serve it there: nfltr serve nosvc --forward <host:port> on box; what is online: nfltr services"
	if got := errorEvent("box/nosvc", offline, nfnet.CodeUnreachable).Message; got != want {
		t.Fatalf("offline: %q, want %q", got, want)
	}
	if got := errorEvent("nf1abc", offline, nfnet.CodeUnreachable).Message; strings.Contains(got, "nfltr serve") {
		t.Fatalf("an nf1 address names nfltr serve: %q", got)
	}
}

// A cp to a machine's inbox that is not online names the command its
// owner runs there: nfltr inbox on (never nfltr serve --forward).
func TestOfflineInboxNamesInboxOn(t *testing.T) {
	t.Parallel()
	offline := &nfnet.Error{Code: nfnet.CodeNotFound, Reason: relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE.String(), Message: "agent box not connected (relay)"}
	want := "agent box not connected (relay); laptop does not receive files (its inbox is off, or its nfltr up is not running): on laptop run: nfltr inbox on; what is online: nfltr services"
	if got := errorEvent("laptop/inbox", offline, nfnet.CodeUnreachable).Message; got != want {
		t.Fatalf("offline inbox: %q, want %q", got, want)
	}
	// one that is switched off as the session comes
	closed := &nfnet.Error{Code: nfnet.CodeReset, Reason: relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED.String(), Message: "session ended: the service is closed"}
	if got := errorEvent("laptop/inbox", closed, nfnet.CodeReset).Message; !strings.Contains(got, "on laptop run: nfltr inbox on") {
		t.Fatalf("an inbox that closed: %q, want nfltr inbox on named", got)
	}
	if got := errorEvent("laptop/web", closed, nfnet.CodeReset).Message; strings.Contains(got, "nfltr inbox") || strings.Contains(got, "nfltr serve") {
		t.Fatalf("another service that closed: %q, want no word of the inbox", got)
	}
}

// A session the far end or its path cut without a reason (its nfltr
// restarted) says so and what to do; a cut with another cause keeps it.
func TestResetSaysTheFarEndEndedTheSession(t *testing.T) {
	t.Parallel()
	want := "session reset: site-1/console's end closed it, or the connection to it was lost (its nfltr stopped or restarted, or the network changed): open it again; what is online: nfltr services"
	for _, err := range []error{
		pathswitch.ErrReset, // a session's read, typed here (resetError)
		&nfnet.Error{Code: nfnet.CodeReset, Message: "session reset: " + pathswitch.ErrReset.Error(), Err: pathswitch.ErrReset},
	} {
		if got := errorEvent("site-1/console", resetError(err), nfnet.CodeReset); got.Code != "reset" || got.Message != want {
			t.Errorf("%v:\ngot  %q\nwant %q", err, got.Message, want)
		}
	}
	if got := errorEvent("nf1abc", resetError(pathswitch.ErrReset), nfnet.CodeReset).Message; strings.Contains(got, "nfltr services") || !strings.HasSuffix(got, "open it again") {
		t.Errorf("an address: %q", got)
	}
	drained := &nfnet.Error{Code: nfnet.CodeReset, Reason: nfnet.ReasonDrainDeadline, Message: "session cut at a leaving relay's drain deadline (hop 1): open a new session", Err: pathswitch.ErrReset}
	if got := errorEvent("site-1/console", drained, nfnet.CodeReset).Message; got != drained.Message {
		t.Errorf("a cut with a reason: %q", got)
	}
	forgotten := "session ended: the machine serving it no longer holds it (its nfltr restarted, or the session was without a path for too long): open it again"
	for target, want := range map[string]string{"site-1/console": forgotten + "; what is online: nfltr services", "nf1abc": forgotten} {
		if got := errorEvent(target, &nfnet.Error{Code: nfnet.CodeReset, Reason: nfnet.ReasonSessionForgotten, Message: forgotten, Err: agent.ErrSessionForgotten}, nfnet.CodeReset); got.Code != "reset" || got.Reason != "session_forgotten" || got.Message != want {
			t.Errorf("a forgotten session: %+v, want %q", got, want)
		}
	}
	left := "session ended: the process serving it is gone: open it again"
	if got := errorEvent("site-1/console", &nfnet.Error{Code: nfnet.CodeReset, Reason: nfnet.ReasonHolderGone, Message: left, Err: agent.ErrHolderGone}, nfnet.CodeReset); got.Reason != "holder_gone" || got.Message != left+"; what is online: nfltr services" {
		t.Errorf("a session whose process is gone: %+v", got)
	}
	unsure := &nfnet.Error{Code: nfnet.CodeReset, Message: NotConfirmed + " (cut)", Err: pathswitch.ErrReset}
	if got := errorEvent("site-1/console", unsure, nfnet.CodeReset).Message; got != unsure.Message {
		t.Errorf("a delivery not confirmed: %q", got)
	}
	if got := errorEvent("site-1/console", resetError(errors.New("broken pipe")), nfnet.CodeReset).Message; got != "session reset: broken pipe" {
		t.Errorf("another cause: %q", got)
	}
}
