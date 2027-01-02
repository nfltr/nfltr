// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package connectcli is the outbound side of the connect sidecar:
// `nfltr pipe` (one session
// on stdio), the connect: mappings of `nfltr up` (a local endpoint per
// remote service) and their status endpoint. Sessions open through the
// relay SDK (github.com/nfltr/nfltr/relay/client/nfnet); this package adds
// endpoints, events, exit codes, status and parent-death handling, and no
// policy.
package connectcli

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/democlock"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/machinecred"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/client/termtext"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"golang.org/x/term"
)

// Codes beyond the SDK's (nfnet.Code): the CLI's own.
const (
	CodeParentGone   = "parent_gone"
	CodeRemoteFailed = "remote_failed" // a serve --exec command that did not exit 0
)

// ExitCodes are `nfltr pipe`'s exit status per error code (an nfnet
// Code's String is its event code and its number the exit status); 0 is a
// session that ended with both directions closed.
var ExitCodes = map[string]int{
	nfnet.CodeUsage.String():             int(nfnet.CodeUsage),
	nfnet.CodeAuth.String():              int(nfnet.CodeAuth),
	nfnet.CodeNotFound.String():          int(nfnet.CodeNotFound),
	nfnet.CodeRefused.String():           int(nfnet.CodeRefused),
	nfnet.CodeUnreachable.String():       int(nfnet.CodeUnreachable),
	nfnet.CodeReset.String():             int(nfnet.CodeReset),
	nfnet.CodeE2EEPinMismatch.String():   int(nfnet.CodeE2EEPinMismatch),
	CodeParentGone:                       8,
	nfnet.CodeBalanceExhausted.String():  int(nfnet.CodeBalanceExhausted),
	nfnet.CodeE2EEClientRefused.String(): int(nfnet.CodeE2EEClientRefused),
	CodeRemoteFailed:                     11,
	nfnet.CodeDirectRequired.String():    int(nfnet.CodeDirectRequired),
}

// errorEvent is a failure's error event: an *nfnet.Error's code, reason
// and message; another error is fallback's.
func errorEvent(target string, err error, fallback nfnet.Code) Event {
	return errorEventIn("", target, err, fallback)
}

// errorEventIn is errorEvent of a target of another organisation, org
// (--org); "" is errorEvent's, a name of this machine's own.
func errorEventIn(org, target string, err error, fallback nfnet.Code) Event {
	e, ok := errors.AsType[*nfnet.Error](err)
	if !ok {
		e = &nfnet.Error{Code: fallback, Message: err.Error()}
	}
	if e.Code == nfnet.CodeReset && e.Reason == "" && e.Message == "session reset: "+pathswitch.ErrReset.Error() { // the bare reset: a message that says more (NotConfirmed) stays
		return Event{Event: "error", Target: target, Code: e.Code.String(), Message: farEndCut(target)}
	}
	if e.OnPass { // it names who passed the access on, and what to do
		return Event{Event: "error", Target: target, Code: e.Code.String(), Reason: e.Reason, Message: e.Message}
	}
	return Event{Event: "error", Target: target, Code: e.Code.String(), Reason: e.Reason, Message: explain(e) + signInHint(e.Reason) + accessHint(e.Code, target) + offlineHint(e.Reason, target) + customerHint(e.Code, e.Reason, org, target) + endedHint(e.Reason, org, target), Approve: approvals(e.Code, org, target)}
}

// farEndCut is the message of a session cut without a reason: the far end
// went (its nfltr stopped or restarted) or the connection to it did, and
// this end cannot tell which.
func farEndCut(target string) string {
	msg := "session reset: " + target + "'s end closed it, or the connection to it was lost (its nfltr stopped or restarted, or the network changed): open it again"
	return msg + onlineHint(target)
}

// onlineHint is where to see what is online: "" for an nf1 address (served
// by whoever holds its secret).
func onlineHint(target string) string {
	if strings.HasPrefix(target, "nf1") {
		return ""
	}
	return "; what is online: nfltr services"
}

// signInHint is where a person learns why the relay takes no session of this
// machine: "" for another reason.
func signInHint(reason string) string {
	if reason != relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String() {
		return ""
	}
	return ": the relay no longer accepts this machine (revoked, or its certificate ended): nfltr status shows which, and the way back"
}

// offlineHint is how a service that is not online gets served, and where
// to see what is: "" for another reason, or an nf1 address (served by
// whoever holds its secret).
func offlineHint(reason, target string) string {
	machine, svc, ok := strings.Cut(target, "/")
	switch reason {
	case relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE.String(), relayv1.ErrorReason_ERROR_REASON_UNKNOWN_SERVICE.String():
	case relayv1.ErrorReason_ERROR_REASON_TARGET_REFUSED.String():
		if svc != "inbox" { // an inbox that is switched off as the session comes
			return ""
		}
	default:
		return ""
	}
	if strings.HasPrefix(target, "nf1") {
		return ""
	}
	if !ok {
		machine, svc = "MACHINE", target
	}
	if svc == "inbox" { // nfltr inbox on: nfltr up serves <machine>/inbox
		return "; " + machine + " does not receive files (its inbox is off, or its nfltr up is not running): on " + machine + " run: nfltr inbox on; what is online: nfltr services"
	}
	return "; serve it there: nfltr serve " + svc + " --forward <host:port> on " + machine + "; what is online: nfltr services"
}

// accessHint is how a person the organisation refused asks for the
// service, and who decides: its approvers, else the
// owner. "" for another code, or an nf1 address (its refusal is the
// secret's, not a person's).
func accessHint(code nfnet.Code, target string) string {
	if code != nfnet.CodeE2EEClientRefused || strings.HasPrefix(target, "nf1") {
		return ""
	}
	if !strings.Contains(target, "/") {
		target = "MACHINE/SERVICE"
	}
	return "; to ask for it: nfltr access request " + target + " --for 1h --reason WHY (the service's approvers decide, or the organisation's owner; nfltr access grants shows the answer)"
}

// customerOrgs are the organisations this machine asked for access (a
// vendor's engineer: nfltr access request --org); tests stub it.
var customerOrgs = transportcli.CustomerOrgs

// crossAsk is this machine's own record of its request for a target to
// organisation org ("" any); tests stub it.
var crossAsk = func(org, target string, now time.Time) (transportcli.CrossAsk, bool) {
	where, service, ok := strings.Cut(target, "/")
	if !ok {
		return transportcli.CrossAsk{}, false
	}
	return transportcli.AskOf(org, svcname.Name{Where: where, Service: service}, now)
}

// crossApprovals are the lines that answer the requests waiting beside a;
// tests stub it.
var crossApprovals = transportcli.Approvals

// askBehind is this machine's request for target that says why code
// refused it (customerHint). A name of the own organisation that its
// machine refused is that machine's refusal, whatever a customer's of the
// same name was asked.
func askBehind(code nfnet.Code, org, target string, now time.Time) (transportcli.CrossAsk, bool) {
	if code != nfnet.CodeNotFound && (code != nfnet.CodeE2EEClientRefused || org == "") {
		return transportcli.CrossAsk{}, false
	}
	return crossAsk(org, target, now)
}

// approvals are the lines the approvers type for the requests a refusal
// waits on; none when it waits on no request.
func approvals(code nfnet.Code, org, target string) []string {
	now := democlock.Now()
	if a, ok := askBehind(code, org, target, now); ok && a.State(now) == transportcli.AskWaiting {
		return crossApprovals(a, now)
	}
	return nil
}

// customerOf is d's organisation (--org) when it is another than own's, the
// session's identity; else "".
func customerOf(d transportcli.Dest, own *orgid.Identity) string {
	if own != nil && d.Org == own.OrgID() {
		return ""
	}
	return d.Org
}

// askedOrgs are the organisations a hint names: org when the user named
// it (--org), else those this machine asked.
func askedOrgs(org string) []string {
	if org != "" {
		return []string{org}
	}
	return customerOrgs()
}

// customerHint is why a vendor's engineer refused for want of a grant in
// force (not_found from this nfltr or the relay, or e2ee_client_refused
// from the serving machine) has none, as this machine's record of its
// requests says it (one waits on its approver: nothing to ask again; the
// grant ended, was revoked, was denied), and the command that asks the
// customer again; on a machine that asked no customer, how one who dials
// a name nobody here has (reason AGENT_NOT_FOUND) asks first. "" for
// another code, or an nf1 address.
func customerHint(code nfnet.Code, reason, org, target string) string {
	if code != nfnet.CodeNotFound && code != nfnet.CodeE2EEClientRefused || strings.HasPrefix(target, "nf1") || !strings.Contains(target, "/") {
		return ""
	}
	now := democlock.Now()
	if a, ok := askBehind(code, org, target, now); ok && a.Refused(now) != "" {
		return "; " + a.Refused(now)
	}
	orgs := askedOrgs(org)
	switch len(orgs) {
	case 0:
		if reason != relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND.String() {
			return ""
		}
		return "; if " + target + " is a customer's, ask for it with the invite they sent you: nfltr access request INVITE (or by their organisation's id: nfltr access request " + target + " --org ID --reason WHY)"
	case 1:
		return "; if " + target + " is your customer's, ask for it: nfltr access request " + target + " --org " + orgs[0] + " --reason WHY (their approvers decide; nfltr access grants shows the answer)"
	}
	return "; if " + target + " is a customer's, ask for it: nfltr access request " + target + " --org ID --reason WHY (ID: " + strings.Join(orgs, " or ") + "; their approvers decide; nfltr access grants shows the answer)"
}

// endSkew is how far this machine's clock may run behind the serving
// machine's for a grant that machine ended to count as ended here.
const endSkew = time.Minute

// endedHint is the next step once the access an open session had was
// revoked by the serving organisation or reached its end: how to ask
// again, the customer (nfltr access request --org) on a machine that asked
// one, else this organisation. An end this machine's record does not know
// as its grant's may be a certificate's, which renews by itself: open it
// again. A session the serving machine forgot opens again: where to see that
// the machine is back. "" for another reason.
func endedHint(reason, org, target string) string {
	ask := "nfltr access request " + target
	switch orgs := askedOrgs(org); len(orgs) {
	case 0:
		ask += " --for 1h --reason WHY"
	case 1:
		ask += " --org " + orgs[0] + " --reason WHY"
	default:
		ask += " --org ID --reason WHY (ID: " + strings.Join(orgs, " or ") + ")"
	}
	switch reason {
	case nfnet.ReasonSessionForgotten, nfnet.ReasonHolderGone:
		return onlineHint(target)
	case relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED.String():
		return "; to ask again: " + ask
	case relayv1.ErrorReason_ERROR_REASON_ACCESS_ENDED.String():
		if org == "" { // the own organisation's: a bare name is never a customer's
			ask = "nfltr access request " + target + " --for 1h --reason WHY"
		} else if a, ok := crossAsk(org, target, democlock.Now().Add(endSkew)); ok && a.State(democlock.Now().Add(endSkew)) == transportcli.AskEnded {
			return "; " + a.Refused(democlock.Now().Add(endSkew))
		}
		return "; open it again, and if that is refused its grant ended: ask again with " + ask
	}
	return ""
}

// explain is err's message in nfltr's flags: the --cert-sha256 that trusts a
// relay certificate err refused; for an organisation mode mismatch (the
// relay's answer, by its reason) the way out as --plain, where the SDK
// names its own option.
func explain(err error) string {
	if errors.Is(err, nfnet.ErrMachineRefused) { // one line, the relay's reason and the relay in use's sign-in command once
		return refusalReason(err).Line(machinecli.RevokedFix())
	}
	if e, ok := errors.AsType[*nfnet.Error](err); ok {
		if hint := modeHint(e.Reason); hint != "" {
			msg, _, _ := strings.Cut(e.Error(), ": the service is ")
			return msg + hint
		}
	}
	cv, ok := errors.AsType[*tls.CertificateVerificationError](err)
	if !ok || len(cv.UnverifiedCertificates) == 0 {
		return err.Error()
	}
	return err.Error() + ": --cert-sha256 " + relaytrust.Fingerprint(cv.UnverifiedCertificates[0].Raw)
}

// refusalReason is the reason the relay named for refusing this machine:
// a session's (machinecred.ReasonOf), else the name lookup's answer.
func refusalReason(err error) machinecred.Reason {
	if r := machinecred.ReasonOf(err); r != machinecred.ReasonUnknown {
		return r
	}
	if pe, ok := errors.AsType[*presenceclient.Error](err); ok {
		return machinecred.ReasonNamed(pe.Reason)
	}
	return machinecred.ReasonUnknown
}

// modeHint is the way out of an organisation mode mismatch, by the
// relay's reason (connect conformance TestE2EE exit 7); "" for another.
func modeHint(reason string) string {
	switch reason {
	case relayv1.ErrorReason_ERROR_REASON_E2EE_UNAVAILABLE.String():
		return ": the service is not in organisation mode; --plain (plain: true on a connect: mapping) reaches a plain service on purpose"
	case relayv1.ErrorReason_ERROR_REASON_E2EE_REQUIRED.String():
		return ": the service is in organisation mode; open it from a machine enrolled in its organisation (nfltr join), without --plain"
	case relayv1.ErrorReason_ERROR_REASON_ACCOUNT_REQUIRED.String(): // nf1-anon: direct paths only
		return "; ways out: the serving machine serves it with an account (nfltr login), so its relay carries the session; or both ends on networks where a direct path forms (IPv6, or NATs that allow hole punching: two symmetric or filtering NATs do not)"
	}
	return ""
}

// Event is one JSON line on stderr.
type Event struct {
	Event      string   `json:"event"`            // open, close, error, listening, waiting (for a direct path), path; flow_open, flow_close (a udp: listen's); progress (cp); receiving, received, receive_failed (serve --recv)
	Source     string   `json:"source,omitempty"` // a flow's source address at the udp: listen
	Mapping    string   `json:"mapping,omitempty"`
	Target     string   `json:"target,omitempty"`
	Listen     string   `json:"listen,omitempty"`
	Session    string   `json:"session,omitempty"`
	E2EE       *bool    `json:"e2ee,omitempty"`
	Code       string   `json:"code,omitempty"`
	Reason     string   `json:"reason,omitempty"` // why, beyond code: the refusal's ErrorReason, or a reset's: drain_deadline, session_forgotten, holder_gone
	Message    string   `json:"message,omitempty"`
	Approve    []string `json:"approve,omitempty"`     // error: the line an approver types for each request of this machine it waits on
	BytesIn    *int64   `json:"bytes_in,omitempty"`    // received from the remote
	BytesOut   *int64   `json:"bytes_out,omitempty"`   // sent to it
	Total      *int64   `json:"total,omitempty"`       // progress, receiving: the transfer's file bytes
	Transfer   string   `json:"transfer,omitempty"`    // receiving, received, receive_failed (serve --recv): the transfer's id
	Path       string   `json:"path,omitempty"`        // open, path: the session's path, direct or relayed (a path event's Reason: why)
	Peer       string   `json:"peer,omitempty"`        // ... direct: the agent's address it learned
	Attempts   int      `json:"attempts,omitempty"`    // ... the punch round's attempts behind it (at most 3)
	ExitStatus *int     `json:"exit_status,omitempty"` // remote_failed: the exec command's status (-1: killed)
	Time       string   `json:"time"`

	landed bool // cp's close: the far end answered, end to end, that all of it landed (cpCloseEvent)
}

// Event formats.
const (
	FormatJSON = "json" // one Event per line
	FormatText = "text" // log lines
	FormatNone = "none" // errors, what a person waits for and what became of an upload, as text: a person's terminal
	FormatSSH  = "ssh"  // FormatNone's without the upload: nfltr ssh at a terminal, where ssh's exit status says how it went
)

// StderrTerminalEnv set to 1 tells a pipe that what reads its stderr
// passes it on to a terminal: nfltr ssh sets it on the ssh it runs, whose
// stderr it reads for the refusal's next step.
const StderrTerminalEnv = "NFLTR_STDERR_TERMINAL"

// StderrFormat is the event format of pipe, cp and perf for their stderr
// f: errors only, as text, on a terminal (a person reads it, e.g. through ssh's
// ProxyCommand, where open and path lines land in the shell), else one JSON
// event per line (the sidecar contract: a program reads a pipe or file).
// Under nfltr ssh at a terminal it is FormatSSH.
func StderrFormat(f *os.File) string {
	if os.Getenv(StderrTerminalEnv) == "1" {
		return FormatSSH
	}
	if term.IsTerminal(int(f.Fd())) {
		return FormatNone
	}
	return FormatJSON
}

// Events writes events to W in Format; safe for concurrent use.
type Events struct {
	W      io.Writer
	Format string
	mu     sync.Mutex
}

// Emit writes ev, stamped now.
func (e *Events) Emit(ev Event) {
	ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.mu.Lock()
	defer e.mu.Unlock()
	switch e.Format {
	case FormatJSON:
		enc := json.NewEncoder(e.W) // one line; <target> stays readable
		enc.SetEscapeHTML(false)
		_ = enc.Encode(ev)
	case FormatNone, FormatSSH:
		ev.Message = termtext.Long(ev.Message) // the relay's or the far end's words are in it
		switch ev.Event {
		case "error":
			fmt.Fprintf(e.W, "nfltr: %s: %s\n", ev.Code, ev.Message) //ownwords: filtered above
			if len(ev.Approve) > 0 {
				fmt.Fprint(e.W, "nfltr: "+transportcli.SendApprover(ev.Approve...)) //ownwords: this machine's own request ids
			}
		case "waiting", "progress": // a person waits: say why, or how far cp is
			fmt.Fprintf(e.W, "nfltr: %s\n", ev.Message) //ownwords: filtered above
		case "close": // silence after an upload reads as delivered: say when nothing confirmed it
			if ev.landed { // cp's: the far end's own count
				fmt.Fprintf(e.W, "nfltr: delivered: %s\n", ev.Message) //ownwords: filtered above
			}
			if ev.Message == SentUnconfirmed && e.Format != FormatSSH { // ssh ends the input as it exits, before its SIGHUP: no upload
				fmt.Fprintf(e.W, "nfltr: %s\n", ev.Message) //ownwords: filtered above
			}
		}
	default:
		log.New(e.W, "", log.LstdFlags).Print(termtext.Long(textLine(ev)))
		if len(ev.Approve) > 0 {
			fmt.Fprint(e.W, transportcli.SendApprover(ev.Approve...)) //ownwords: this machine's own request ids
		}
	}
}

func textLine(ev Event) string {
	s := ev.Event
	if ev.Mapping != "" {
		s = "connect " + ev.Mapping + ": " + s
	}
	if ev.Session != "" {
		s += " " + ev.Session
	}
	if ev.Source != "" {
		s += " from " + ev.Source
	}
	if ev.Target != "" {
		s += " -> " + ev.Target
	}
	if ev.Path != "" {
		s += " " + ev.Path
	}
	if ev.Listen != "" {
		s += " on " + ev.Listen
	}
	if ev.Code != "" {
		s += " [" + ev.Code + "] " + ev.Message
	}
	if ev.Reason != "" {
		s += " (" + ev.Reason + ")"
	}
	if ev.Event == "close" && (ev.Message == SentUnconfirmed || ev.Message == SentConfirmed) {
		s += ": " + ev.Message
	}
	if ev.BytesIn != nil && ev.BytesOut != nil {
		s += fmt.Sprintf(" (in %d B, out %d B)", *ev.BytesIn, *ev.BytesOut)
	}
	if ev.E2EE != nil && ev.Event == "open" {
		s += " (" + cliutil.E2EEStatus(*ev.E2EE) + ")"
	}
	return s
}

// pathEvent is a session's path change as an event (Session: which one).
func pathEvent(target string, pe nfnet.Event) Event {
	ev := Event{Event: "path", Target: target, Session: pe.Session, Path: pe.Path, Reason: pe.Reason, Attempts: pe.Attempts}
	if pe.Peer.IsValid() {
		ev.Peer = pe.Peer.String()
	}
	return ev
}
