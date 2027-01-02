// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr access request|grants|approve|deny|revoke|approvers: just-in-time,
// time-limited, approved access to one service (relay spec/grant/Grant.tla, spec/proverif/svc_access.pv).
// A member machine asks for WHERE/SERVICE for a duration; an approver the
// root's policy names for that service (nfltr access approvers on the root's
// machine) approves or denies it on their own machine, which signs the whole
// request with its key; the issuer checks the approver against the policy,
// answers each request once and signs a grant certificate for the
// requester's key, which rides the issuer's status to the requester's
// machine. The requester's sessions present it after their certificate; the
// serving machine admits by it for that service until it ends, and ends the
// session then, or when the issuer's CRL lists it (a revoke, the removal of
// its person). The relay carries every act and can forge none.

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// memberView is the organisation's status as the relay holds it, checked
// under the root this member machine pins, with the machine's identity
// (its key signs the machine's grant acts).
type memberView struct {
	dir  string // the machine's organisation directory
	id   *orgid.Identity
	pins orgpki.Pins
	mb   orgenrol.Mailbox
	raw  []byte // the relay's signed status message
	st   orgpki.Status
}

func readMember(ctx context.Context, e env) (memberView, error) {
	v, err := readSelf(e)
	if err != nil {
		return memberView{}, err
	}
	sr, ok := v.mb.(statusReader)
	if !ok {
		return memberView{}, errors.New("this relay client holds no organisation status")
	}
	if v.raw, err = sr.OrgStatus(ctx, v.pins.OrgID); err != nil {
		return memberView{}, err
	}
	if v.st, err = checkStatus(v.raw, v.pins); err != nil {
		return memberView{}, err
	}
	if err := v.takeLog(ctx); err != nil {
		return memberView{}, err
	}
	return v, nil
}

// takeLog takes the member log the issuer last published into this
// machine's (log.jsonl), as its agent's keeper does (orgenrol followLog):
// a machine that runs no agent still judges authority (an approver the
// root named after it joined) by the newest log. The relay's copy counts
// only once pinned to the root this machine trusts (orgpki.PinMemberLog)
// and merged into the log it holds (orgid TakeLog: an entry its signer
// may not sign admits nothing): the relay can withhold, not admit.
func (v memberView) takeLog(ctx context.Context) error {
	msg, err := orgenrol.PulledLog(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, 0)
	if err != nil {
		return fmt.Errorf("the member log could not be refreshed from the relay (%v): this machine judges no approver by the copy it joined with; run it again once the relay answers", err)
	}
	if msg.Lines == nil { // an issuer that publishes no log: the machine's own copy
		return nil
	}
	if _, err = orgpki.PinMemberLog(v.pins.Root.PublicKey, msg.Lines); err == nil {
		_, err = v.id.TakeSequenced(msg.Lines, msg.Checkpoint)
		if errors.Is(err, orglog.ErrFork) {
			err = nil // a refused competing entry: this machine's copy stands
		}
	}
	if err != nil {
		return fmt.Errorf("the relay's member log does not verify to this organisation's root (%v): this machine kept its own copy; tell the organisation's owner", err)
	}
	return nil
}

// memberDir is this machine's organisation directory (orgmachine.Dir of the
// config directory).
func memberDir(e env) string { return filepath.Join(e.dir, "machine") }

// readSelf is memberView without the status: this machine's identity,
// pins and relay.
func readSelf(e env) (memberView, error) {
	v := memberView{dir: memberDir(e)}
	var err error
	if v.id, err = orgid.Load(v.dir); err != nil {
		return memberView{}, err
	}
	v.pins = orgpki.Pins{OrgID: v.id.OrgID(), Root: v.id.Verifier().Root()}
	if v.mb, err = e.mailbox(); err != nil {
		return memberView{}, err
	}
	return v, nil
}

// send signs a with this machine's key and posts it to the issuer.
func (v memberView) send(ctx context.Context, e env, a orgpki.GrantAct, wait time.Duration) (orgpki.GrantAnswer, error) {
	r, err := v.signed(e, a)
	if err != nil {
		return orgpki.GrantAnswer{}, err
	}
	ans, err := orgenrol.SendGrant(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), v.pins.OrgID, r, wait)
	if errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "the signer's certificate is expired, revoked or retired") {
		return ans, fmt.Errorf("%w; %s", err, revokedWayBack(memberDir(e)))
	}
	return ans, err
}

// keep takes the status for this machine (status.json): its sessions
// present the grants it carries for this machine's key at once, without
// waiting for the agent's next read.
func (v memberView) keep(now time.Time) error {
	m, err := orgmachine.Open(v.dir)
	if err != nil {
		return err
	}
	_, err = m.TakeStatus(v.raw, now)
	return err
}

// parseArgs parses fs from args, flags before or after the positional
// ones, which it returns.
func parseArgs(fs *flag.FlagSet, args []string, e env) ([]string, error) {
	fs.SetOutput(e.stderr)
	return cliutil.ParseInterspersed(fs, args)
}

func grantFlags(name string) (*flag.FlagSet, *time.Duration) {
	fs := flag.NewFlagSet("nfltr access "+name, flag.ContinueOnError)
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up) to answer")
	return fs, wait
}

func cmdAccessRequest(args []string, e env) error {
	fs, wait := grantFlags("request")
	dur := fs.Duration("for", time.Hour, "how long the access lasts once approved, as 4h or 2d (at most 168h; at most a day when approved on a machine, as another organisation's always is)")
	reason := fs.String("reason", "", "why, for the approver (a ticket, an incident)")
	org := fs.String("org", "", "a customer's organisation id (its owner's nfltr org status --json): ask its approvers for its machine WHERE, as a vendor's engineer")
	group := fs.String("group", "", "with --org: ask for this organisation's group GROUP, which this machine is in, instead of its person (its members then use the grant)")
	introQR := fs.String("qr", "", "the text of the QR an approver's phone shows (connect by QR): ask that approver, in this organisation; a QR works once, 15 minutes")
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return err
	}
	var in intro
	if *introQR != "" { // checked before the relay is opened
		if *org != "" || *group != "" || len(pos) == 1 && strings.HasPrefix(pos[0], invitePrefix) {
			return usageError{errors.New("--qr asks an approver of this organisation: drop --org, --group and the invite, or drop --qr to ask another organisation")}
		}
		if in, err = parseIntro(*introQR, e.now()); err != nil {
			return usageError{err}
		}
	}
	approver := ""                                                // whom a customer's invite names
	if len(pos) == 1 && strings.HasPrefix(pos[0], invitePrefix) { // a customer's invite (nfltr access invite): checked before the relay is opened
		if *org != "" {
			return usageError{errors.New("--org: the invite names the organisation; drop it")}
		}
		inv, err := parseInvite(pos[0], e.now())
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "invite of organisation %s: %s/%s, approved by %s\n", inv.Org, inv.Where, inv.Service, inv.Approver)
		*org, pos[0], approver = inv.Org, inv.Where+"/"+inv.Service, inv.Approver
	}
	where, service, ok := strings.Cut(strings.Join(pos[:min(len(pos), 1)], ""), "/")
	if len(pos) != 1 || !ok {
		return usageError{errors.New("usage: nfltr access request WHERE/SERVICE [--for 1h] [--reason TEXT] | nfltr access request INVITE")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	if *group != "" && *org == "" {
		return usageError{errors.New("--group asks a customer's organisation (--org) for a group of this one")}
	}
	if *org != "" { // the customer's issuer answers: this organisation's status is not read
		v, err := readSelf(e)
		if err != nil {
			return err
		}
		return crossRequest(ctx, e, v, *org, where, service, *group, *dur, *reason, approver, *wait)
	}
	v, err := readMember(ctx, e)
	if err != nil {
		return err
	}
	if in.Nonce != "" && in.Org != v.pins.OrgID {
		return usageError{fmt.Errorf("--qr: the QR is organisation %s's and this machine is in %s: connect by QR works within one organisation; ask %s's approvers with nfltr access request %s/%s --org %s", in.Org, v.pins.OrgID, in.Org, where, service, in.Org)}
	}
	place, err := accessView{st: v.st}.principal(where, false)
	if err != nil {
		return usageError{err}
	}
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	a := orgpki.GrantAct{Act: orgpki.GrantAsk, ID: "r-" + base64.RawURLEncoding.EncodeToString(id), Where: place, Service: service, ForS: int64(*dur / time.Second), Reason: *reason, Intro: in.Nonce}
	ans, err := v.send(ctx, e, a, *wait)
	if err != nil {
		return err
	}
	if _, err := orgenrol.DirectGrants(ctx, v.mb, v.pins.OrgID, ans.Request, 0); err != nil { // this machine's first read makes the request's drop box its own
		return fmt.Errorf("request %s is open, but its grant's drop box: %w", ans.Request, err)
	}
	if in.Nonce != "" {
		fmt.Fprintf(e.stdout, "request %s: %s/%s for %s, introduced by the QR of approver key %s; they approve it on their phone (nfltr app, Approve); once approved, run nfltr access grants here: it fetches the grant, and then you can use the service\n",
			ans.Request, place, service, *dur, in.FP)
		return nil
	}
	fmt.Fprintf(e.stdout, "request %s: %s/%s for %s; an approver of it answers with nfltr access approve %s (or deny); once approved, run nfltr access grants here: it fetches the grant, and then you can use the service\n",
		ans.Request, place, service, *dur, ans.Request)
	fmt.Fprint(e.stdout, transportcli.SendApprover("nfltr access approve "+ans.Request))
	return nil
}

func cmdAccessGrants(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access grants", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the open requests and the grants as JSON")
	if err := parseFlags(fs, args, e); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := readMember(ctx, e)
	if err != nil {
		return err
	}
	if err := v.keep(e.now()); err != nil {
		return fmt.Errorf("keep the status for this machine's sessions: %w", err)
	}
	direct, err := v.takeDirect(ctx)
	if err != nil {
		return err
	}
	customers, err := transportcli.Customers(v.dir)
	if err != nil {
		return err
	}
	var gone []transportcli.CustomerGrant // those the customer revoked since
	for _, cid := range customers {       // a vendor's machine: the direct grants customers' approvers signed for its requests
		took, err := transportcli.TakeCustomer(ctx, v.id, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), cid, v.dir)
		if err != nil {
			fmt.Fprintf(e.stderr, "organisation %s's grants: %v\n", cid, err)
		}
		for _, g := range took {
			if g.Revoked.IsZero() {
				if e.now().Before(transportcli.GrantEnd(g.Until)) { // ended: v.asked's line says so
					direct = append(direct, g.GrantAct)
				}
			} else {
				gone = append(gone, g)
			}
		}
	}
	var inBox []orgpki.StatusGrantRequest // vendors' requests the status does not list yet (its issuer off): an approver's machine reads them in the request box
	if box, err := v.boxRequests(ctx); err == nil {
		for _, b := range box {
			if b.why == nil {
				inBox = append(inBox, b.r)
			}
		}
	} else if me, ok := errors.AsType[*mailboxclient.Error](err); !ok || me.HTTPStatus != http.StatusForbidden { // forbidden: this machine is no approver
		fmt.Fprintf(e.stderr, "the organisation's request box: %v\n", err)
	}
	asked := v.asked(e.now())
	given, taken, err := passesOf(v.id, e.now())
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(e.stdout).Encode(struct {
			Asked    []askedRow           `json:"asked,omitempty"` // this machine's own requests to other organisations
			Requests []openRow            `json:"requests"`
			InBox    []openRow            `json:"box_requests,omitempty"`
			Grants   []orgpki.StatusGrant `json:"grants"`
			Given    []orgid.Pass         `json:"passes_given,omitempty"`
			Taken    []orgid.Pass         `json:"passes_taken,omitempty"`
		}{asked, openRows(v.st.Requests), openRows(inBox), v.st.Grants, given, taken})
	}
	if len(asked)+len(v.st.Requests)+len(inBox)+len(v.st.Grants)+len(direct)+len(gone)+len(given)+len(taken) == 0 {
		fmt.Fprintln(e.stdout, "no open requests and no grants")
	}
	sayPasses(e, given, taken, e.now())
	for _, a := range asked {
		fmt.Fprintln(e.stdout, a.line(e.now()))
	}
	for _, a := range direct {
		of, reach := "", ""
		if a.OrgID != v.pins.OrgID {
			of = " of organisation " + a.OrgID
			reach = "; reach it with: " + transportcli.GrantedCommand(svcname.Name{Where: strings.TrimPrefix(a.Where, orgid.KindMachine+":"), Service: a.Service}, a.OrgID)
		}
		fmt.Fprintf(e.stdout, "grant of request %s: this machine may use %s/%s%s until %s, signed by its approver%s\n", a.ID, a.Where, a.Service, of, a.Until.UTC().Format(time.RFC3339), reach)
	}
	for _, g := range gone {
		target := strings.TrimPrefix(g.Where, orgid.KindMachine+":") + "/" + g.Service
		fmt.Fprintf(e.stdout, "grant of request %s: organisation %s revoked it at %s: this machine may no longer use %s; to ask again: nfltr access request %s --org %s --reason WHY\n",
			g.ID, g.OrgID, g.Revoked.UTC().Format(time.RFC3339), atPlace(g.Where, g.Service), target, g.OrgID)
	}
	for _, r := range v.st.Requests {
		fmt.Fprintf(e.stdout, "request %s: %s asks for %s for %s (%s), open until %s%s\n", r.ID, asker(e.dir, r.Who, r.VOrg, r.VID, ""), atPlace(r.Where, r.Service),
			time.Duration(r.ForS)*time.Second, reasonOf(r.VOrg, r.Reason), r.Void.UTC().Format(time.RFC3339), answerWith(r.ID))
	}
	for _, r := range inBox {
		fmt.Fprintf(e.stdout, "request %s: %s asks for %s for %s (%s), open until %s; not yet in the status (read in the request box: no issuer has taken it yet)%s\n", r.ID, asker(e.dir, r.Who, r.VOrg, r.VID, ""), atPlace(r.Where, r.Service),
			time.Duration(r.ForS)*time.Second, reasonOf(r.VOrg, r.Reason), r.Void.UTC().Format(time.RFC3339), answerWith(r.ID))
	}
	for _, g := range v.st.Grants {
		if orgid.IsPassID(g.Request) { // a pass to another organisation's machine, which the issuer lists for the relay
			fmt.Fprintf(e.stdout, "pass %s: %s may use %s until %s, passed on by %s; an admin ends it: nfltr access revoke %s\n", g.Request, asker(e.dir, g.Who, g.VOrg, g.VID, ""), atPlace(g.Where, g.Service),
				g.Until.UTC().Format(time.RFC3339), g.By, g.Request)
			continue
		}
		fmt.Fprintf(e.stdout, "grant %s: %s may use %s until %s, approved by %s (request %s); an approver ends it with nfltr access revoke %s\n", g.Serial, asker(e.dir, g.Who, g.VOrg, g.VID, ""), atPlace(g.Where, g.Service),
			g.Until.UTC().Format(time.RFC3339), g.By, g.Request, g.Serial)
	}
	return nil
}

// openRow is an open request as nfltr access grants --json lists it.
type openRow struct {
	orgpki.StatusGrantRequest
	Approve string `json:"approve"` // the line an approver types
}

func openRows(rs []orgpki.StatusGrantRequest) []openRow {
	if rs == nil {
		return nil
	}
	out := make([]openRow, len(rs))
	for i, r := range rs {
		out[i] = openRow{r, "nfltr access approve " + r.ID}
	}
	return out
}

// answerWith names the commands that answer the open request id.
func answerWith(id string) string {
	return fmt.Sprintf("; an approver answers with nfltr access approve %[1]s or nfltr access deny %[1]s", id)
}

func orDash(s string) string {
	if s == "" {
		return "no reason given"
	}
	return s
}

// cmdAccessAnswer approves or denies an open request: the one the
// verified status lists, its digest signed (the whole request). approve
// first asks on the terminal, after printing that request
// (the id is copied from a page the relay serves), unless --yes.
func cmdAccessAnswer(args []string, e env, act string) error {
	fs, wait := grantFlags(act)
	yes, vname := new(bool), new(string)
	if act == orgpki.GrantApprove {
		yes = fs.Bool("yes", false, "approve without asking on the terminal (scripts)")
		vname = fs.String("vendor-name", "", "your `name` for the other organisation a request comes from: kept on this machine and shown first on its later requests and grants")
	}
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return err
	}
	if len(pos) == 0 && act == orgpki.GrantApprove && orgissuer.Exists(e.dir) {
		return cmdApproveWish(wishArgs(args, act), e) // the open wishes
	}
	if len(pos) != 1 {
		return usageError{fmt.Errorf("usage: nfltr access %s REQUEST|WISH", act)}
	}
	if orgid.IsPassID(pos[0]) {
		return fmt.Errorf("%s is a pass, which nobody approves or denies: whoever gave it or an admin ends it with nfltr access revoke %s", pos[0], pos[0])
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	v, err := readMember(ctx, e)
	if errors.Is(err, os.ErrNotExist) && orgissuer.Exists(e.dir) {
		// The issuer's machine need not be a member: with no member
		// identity here, the id names a dashboard wish. Any other failure
		// is the answer, never a wish approved in its place.
		return cmdApproveWish(wishArgs(args, act), e)
	}
	if err != nil {
		return fmt.Errorf("%w; nothing was signed", err)
	}
	i := slices.IndexFunc(v.st.Requests, func(r orgpki.StatusGrantRequest) bool { return r.ID == pos[0] })
	g := slices.IndexFunc(v.st.Grants, func(g orgpki.StatusGrant) bool { return g.Request == pos[0] })
	var box []boxRequest
	j := -1
	if i < 0 && g < 0 {
		// Not in the status (its issuer off): a vendor's request the
		// request box holds, read as an approver reads it.
		var berr error
		box, berr = v.boxRequests(ctx)
		j = slices.IndexFunc(box, func(b boxRequest) bool { return b.r.ID == pos[0] })
		switch {
		case j >= 0 && box[j].why != nil:
			return box[j].why
		case j >= 0:
		case orgissuer.Exists(e.dir) && v.isWish(ctx, pos[0]):
			// Not a grant request: on the root's machine the id names a
			// dashboard wish (one approve; the former org approve).
			return cmdApproveWish(wishArgs(args, act), e)
		case !requestIDShape.MatchString(pos[0]): // listed nowhere, and no request just made has it: nothing to wait for
			return fmt.Errorf("no request and no wish %s is open, and it is not a whole request id (r- and 16 letters, digits, - or _): copy it again from the line you were sent, or from nfltr access grants, which lists the open ones; nothing was signed", termtext.Quote(pos[0]))
		case !v.awaitListed(ctx, e, pos[0], min(*wait, statusWait)):
			box := ""
			if berr != nil {
				box = fmt.Sprintf(", and its request box was not read (%v)", berr)
			}
			return fmt.Errorf("request %s is not in the organisation's status or its request box after %s%s: a request just made is listed once its issuer (nfltr up) puts the status; nfltr access grants lists the open ones; then run nfltr access %s %s again; nothing was signed", pos[0], min(*wait, statusWait), box, act, pos[0])
		default:
			i = slices.IndexFunc(v.st.Requests, func(r orgpki.StatusGrantRequest) bool { return r.ID == pos[0] })
			g = slices.IndexFunc(v.st.Grants, func(g orgpki.StatusGrant) bool { return g.Request == pos[0] })
		}
	}
	if i < 0 && g >= 0 {
		// Approved already (a run interrupted after the issuer took it).
		g := v.st.Grants[g]
		if act != orgpki.GrantApprove {
			return fmt.Errorf("request %s is approved already (grant %s): nfltr access revoke %s ends it; nothing was signed", pos[0], g.Serial, g.Serial)
		}
		fmt.Fprintf(e.stdout, "request %s is approved already: grant %s, %s may use %s until %s\n", pos[0], g.Serial, asker(e.dir, g.Who, g.VOrg, g.VID, ""), atPlace(g.Where, g.Service), g.Until.UTC().Format(time.RFC3339))
		return nil
	}
	var r orgpki.StatusGrantRequest
	if i >= 0 {
		r = v.st.Requests[i]
	} else {
		r = box[j].r
	}
	if act == orgpki.GrantApprove && atPlace(r.Where, r.Service) != r.Where+"/"+r.Service { // what follows names it in commands
		return fmt.Errorf("request %s names %s, which no machine and no service is written as; nfltr access deny %s ends it; nothing was signed", r.ID, termtext.Quote(r.Where+"/"+r.Service), r.ID)
	}
	if err := checkVendor(r); err != nil {
		return err
	}
	if *vname != "" && r.VOrg == "" {
		return usageError{fmt.Errorf("--vendor-name names another organisation, and request %s is a member's; nothing was signed", r.ID)}
	}
	fmt.Fprintf(e.stderr, "%s: %s uses %s for %s (%s)\n", act, asker(e.dir, r.Who, r.VOrg, r.VID, *vname), atPlace(r.Where, r.Service), time.Duration(r.ForS)*time.Second, reasonOf(r.VOrg, r.Reason))
	if names, _ := vendorNames(e.dir); act == orgpki.GrantApprove && r.VOrg != "" && *vname == "" && (names[r.VOrg].ID != r.VID || names[r.VOrg].Name == "") {
		fmt.Fprintf(e.stderr, "no name on this machine vouches for organisation %s: check its id with the people you expect, and name it as you approve: nfltr access approve %s --vendor-name NAME\n", r.VID, r.ID)
	}
	// A machine that is not its person's approval key (a server, a second
	// device: relay client/orgid ApproverOf) answers no request: refused
	// here, naming where to approve, not only by an issuer that may be off.
	if nk := (*orgid.NotApprovalKeyError)(nil); errors.As(v.mayApprove(r), &nk) {
		return fmt.Errorf("%w; nothing was signed", nk)
	}
	// A serving machine takes an approval only while its signer's
	// certificate is valid (relay client/orgid approver): the grant's real
	// end is said before the question, and signed below.
	var end time.Time // this machine's certificate's
	if act == orgpki.GrantApprove {
		if cert, cerr := v.id.Certificate(); cerr == nil && cert.Leaf != nil {
			end = cert.Leaf.NotAfter.UTC()
			if asked := time.Duration(r.ForS) * time.Second; end.Before(time.Now().Add(asked)) {
				fmt.Fprintf(e.stderr, "the grant ends at %s, with this machine's certificate, before the %s asked: an approval counts while its signer's certificate is valid; %s\n", end.Format(time.RFC3339), asked, longerGrant(r, orgid.PersonOf(cert.Leaf)))
			}
		}
	}
	if act == orgpki.GrantApprove && !*yes {
		if e.confirm == nil {
			return errors.New("approve asks on a terminal, and none is attached: run it in one, or pass --yes; nothing was signed")
		}
		ok, err := e.confirm("Approve? [y/N] ")
		if err != nil {
			return fmt.Errorf("%w (or pass --yes); nothing was signed", err)
		}
		if !ok {
			return errors.New("not approved: nothing was signed")
		}
	}
	if *vname != "" { // the approver confirmed: the name is theirs from here
		if err := nameVendor(e.dir, r.VOrg, r.VID, *vname); err != nil {
			return fmt.Errorf("%w; nothing was signed", err)
		}
	}
	if act == orgpki.GrantApprove && r.VOrg != "" {
		named, err := ownerApproves(ctx, e, r, *wait)
		if err != nil {
			return err
		}
		// Only an approver the root named approves another organisation's
		// request (relay client/orgid crossSigner): refused here, before
		// anything is signed, not only by an issuer that may be off.
		var na *orgid.NotApproverError
		if !named && errors.As(v.mayApproveCross(r), &na) {
			return fmt.Errorf("request %s is of another organisation (%s): only an approver the root named for %s/%s approves it, an admin's machine alone does not; on the root's machine run nfltr access approvers %s/%s %s, then approve again; nothing was signed",
				r.ID, r.VID, r.Where, r.Service, strings.TrimPrefix(r.Where, orgid.KindMachine+":"), r.Service, na.Person)
		}
	}
	// The member log readMember refreshed names no approver: the issuer
	// judges by the same log, so refused here, naming the root's command.
	if na := (*orgid.NotApproverError)(nil); act == orgpki.GrantApprove && r.VOrg == "" && errors.As(v.mayApprove(r), &na) {
		return fmt.Errorf("%s is not an approver of %s/%s in the organisation's newest member log: on the root's machine run nfltr access approvers %s/%s %s, then approve again (or approve on an admin's machine); nothing was signed",
			na.Person, r.Where, r.Service, strings.TrimPrefix(r.Where, orgid.KindMachine+":"), r.Service, na.Person)
	}
	a := orgpki.GrantAct{Act: act, ID: r.ID, Digest: r.Digest}
	direct := false
	if act == orgpki.GrantApprove { // the approval names what it approves and its end: a serving machine that holds the member log admits by it alone (relay client/orgid checkApproval)
		now := time.Now().UTC()
		a.Who, a.Where, a.Service, a.Until = r.Who, r.Where, r.Service, now.Add(time.Duration(r.ForS)*time.Second)
		if !end.IsZero() && end.Before(a.Until) {
			a.Until = end
		}
		if r.VOrg != "" { // a vendor's engineer: the cross-organisation approval (relay client/orgid CheckCrossGrant)
			a.VOrg, a.At, a.NB, a.Rec = r.VOrg, now, now, orgid.RecSessions // Who is the request's: a group only when the engineer asked for it
			// a direct one: it names the engineer's key and reaches the vendor with no issuer
			if r.Req != "" && v.mayApproveCross(r) == nil {
				if sent, ok := loadSentDirect(e.dir, r); ok {
					a = sent
					alreadySent(e, a)
				} else {
					if a.Key, err = requesterKey(r); err != nil {
						return fmt.Errorf("%w; nothing was signed", err)
					}
					if err := v.sendCrossDirect(ctx, e, a, r); err != nil {
						return err
					}
					recordSent(e, a)
				}
				direct = true
			}
		} else if r.Req != "" && v.mayApprove(r) == nil { // a direct grant: it names the requester's key and reaches it with no issuer (relay client/orgid direct.go); else the issuer's answer says why not
			if sent, ok := loadSentDirect(e.dir, r); ok {
				a = sent
				alreadySent(e, a)
			} else {
				if a.Key, err = requesterKey(r); err != nil {
					return fmt.Errorf("%w; nothing was signed", err)
				}
				a.NB = now
				if err := v.sendDirect(ctx, e, a, r); err != nil {
					return err
				}
				recordSent(e, a)
			}
			direct = true
		}
	}
	teststep.Here("access-" + act + "/send")
	ans, err := v.send(ctx, e, a, *wait)
	if err != nil && direct && !errors.Is(err, orgenrol.ErrIssuerRefused) { // the issuer only carries it again for machines that read no drop box
		fmt.Fprintf(e.stdout, "request %s approved: %s may use %s until %s; the grant is in the requester's drop box (the issuer did not carry it: %v)\n", r.ID, asker(e.dir, r.Who, r.VOrg, r.VID, ""), atPlace(r.Where, r.Service), a.Until.Format(time.RFC3339), err)
		return nil
	}
	if err != nil {
		if m := answeredAlready.FindStringSubmatch(err.Error()); m != nil && errors.Is(err, orgenrol.ErrIssuerRefused) {
			return v.answered(ctx, e, act, r, m[1], min(*wait, statusWait))
		}
		return err
	}
	if act == orgpki.GrantDeny {
		fmt.Fprintf(e.stdout, "request %s denied: it is answered, no approval can grant it now\n", r.ID)
		return nil
	}
	fmt.Fprintf(e.stdout, "request %s approved: grant %s, %s may use %s until %s\n", r.ID, ans.Serial, asker(e.dir, r.Who, r.VOrg, r.VID, ""), atPlace(r.Where, r.Service), ans.Until.UTC().Format(time.RFC3339))
	return nil
}

// longerGrant is the next step for a grant of r longer than the
// certificate of person's machine lives: a passkey's approval ends when
// the request does. A passkey approves no other organisation's request
// (relay client/orgid crossSigner), so there it is a new request.
func longerGrant(r orgpki.StatusGrantRequest, person string) string {
	if r.VOrg != "" {
		return "for longer, they ask again and you approve again (a passkey approves no other organisation's request)"
	}
	return fmt.Sprintf("for a longer grant, they ask again and you approve with a passkey on the approvals page (none yet: on the root's machine run nfltr access approvers --enrol %s --origin https://HOST --scope %s/%s)",
		person, strings.TrimPrefix(r.Where, orgid.KindMachine+":"), r.Service)
}

// answeredAlready is the issuer's refusal of a request answered before
// (relay org/orgpki grantAnswer): a run interrupted after its answer
// reached the issuer and run again before the relay's status lists it.
var answeredAlready = lazyregexp.New(`was answered already \((\w+)\)`)

// statusWait bounds how long a re-run waits for the relay's status to
// list the grant its first run's approval made.
const statusWait = 30 * time.Second

// answered is the re-run of an approve or deny whose request the issuer
// had answered already (state: granted, denied, revoked, void): the same
// answer is done (exit 0); the other names the command that follows. A
// grant is named once the relay's status lists it, waited for up to wait.
func (v memberView) answered(ctx context.Context, e env, act string, r orgpki.StatusGrantRequest, state string, wait time.Duration) error {
	ask := "nfltr access request " + strings.TrimPrefix(r.Where, orgid.KindMachine+":") + "/" + r.Service
	if state != "granted" {
		if act == orgpki.GrantDeny {
			fmt.Fprintf(e.stdout, "request %s is %s already: no approval can grant it now; nothing to do\n", r.ID, state)
			return nil
		}
		return fmt.Errorf("request %s is %s already: no approval can grant it now; the requester asks again (%s); nothing was signed", r.ID, state, ask)
	}
	g, ok := v.grantOf(ctx, r.ID, wait)
	switch {
	case ok && act == orgpki.GrantApprove:
		fmt.Fprintf(e.stdout, "request %s is approved already: grant %s, %s may use %s until %s\n", r.ID, g.Serial, asker(e.dir, g.Who, g.VOrg, g.VID, ""), atPlace(g.Where, g.Service), g.Until.UTC().Format(time.RFC3339))
		return nil
	case act == orgpki.GrantApprove:
		fmt.Fprintf(e.stdout, "request %s is approved already: the issuer granted it, and the relay's status does not list the grant yet; nfltr access grants shows it once it does\n", r.ID)
		return nil
	case ok:
		return fmt.Errorf("request %s is approved already (grant %s): nfltr access revoke %s ends it; nothing was signed", r.ID, g.Serial, g.Serial)
	}
	return fmt.Errorf("request %s is approved already, and the relay's status does not list its grant yet: nfltr access grants names it once it does, then nfltr access revoke GRANT ends it; nothing was signed", r.ID)
}

// isWish: on the root's machine, id names one of the dashboard's pending
// wishes, or they were not read (approve's wish path then says why).
func (v memberView) isWish(ctx context.Context, id string) bool {
	wr, ok := v.mb.(wishRelay)
	if !ok {
		return true
	}
	wishes, err := wr.OrgWishes(ctx, v.pins.OrgID)
	return err != nil || slices.ContainsFunc(wishes, func(w mailboxclient.OrgWish) bool { return w.ID == id })
}

// requestIDShape is the id of a request nfltr access request makes: r- and
// 12 random bytes in base64url.
var requestIDShape = lazyregexp.New(`^r-[A-Za-z0-9_-]{16}$`)

// awaitListed is awaitRequest, said before it waits.
func (v *memberView) awaitListed(ctx context.Context, e env, id string, wait time.Duration) bool {
	fmt.Fprintf(e.stderr, "request %s is not listed yet: looking for it for up to %s, since one just made takes a moment (is the id right? nfltr access grants lists the open ones)\n", id, wait)
	return v.awaitRequest(ctx, id, wait)
}

// awaitRequest polls the relay's status, up to wait, for request id open
// or granted, and keeps the status that lists it in v. The issuer answers
// the requester before its next round puts the status that lists the
// request (relay orgenrol Service.Run: answer, then maintain's putStatus),
// so an approve run at once may find it in neither the status nor the
// request box (TestJourney/interrupts).
func (v *memberView) awaitRequest(ctx context.Context, id string, wait time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
		raw, err := v.mb.(statusReader).OrgStatus(ctx, v.pins.OrgID)
		if err != nil {
			continue
		}
		st, err := checkStatus(raw, v.pins)
		if err == nil && (slices.ContainsFunc(st.Requests, func(r orgpki.StatusGrantRequest) bool { return r.ID == id }) ||
			slices.ContainsFunc(st.Grants, func(g orgpki.StatusGrant) bool { return g.Request == id })) {
			v.raw, v.st = raw, st
			return true
		}
	}
}

// grantOf polls the relay's status, up to wait, for the grant of request
// id.
func (v memberView) grantOf(ctx context.Context, id string, wait time.Duration) (orgpki.StatusGrant, bool) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if raw, err := v.mb.(statusReader).OrgStatus(ctx, v.pins.OrgID); err == nil {
			if st, err := checkStatus(raw, v.pins); err == nil {
				if i := slices.IndexFunc(st.Grants, func(g orgpki.StatusGrant) bool { return g.Request == id }); i >= 0 {
					return st.Grants[i], true
				}
			}
		}
		select {
		case <-ctx.Done():
			return orgpki.StatusGrant{}, false
		case <-tick.C:
		}
	}
}

// alreadySent says a re-run found a's grant in the drop box already.
func alreadySent(e env, a orgpki.GrantAct) {
	fmt.Fprintf(e.stderr, "request %s: its grant (until %s) was sent already to the requester's drop box; not sent again, only offered to the issuer\n", a.ID, a.Until.Format(time.RFC3339))
}

// recordSent records a, now in its drop box; a record not written only
// costs a re-run a second grant, so it warns and goes on.
func recordSent(e env, a orgpki.GrantAct) {
	if err := saveSentDirect(e.dir, a); err != nil {
		fmt.Fprintf(e.stderr, "warning: the grant sent for request %s was not recorded (%v): a re-run of this approve sends another\n", a.ID, err)
	}
}

// ownerApproves: the owner approves a vendor's request for a service the
// root named no approvers of. On the root's machine the root first names
// the owner its approver (nfltr access approvers WHERE/SERVICE OWNER, the
// root's passphrase), as the owner would type it; a service with approvers
// named, or another machine, is left as it is (cmdAccessAnswer's own check
// refuses an approver not named, naming the command). named: the root
// named the owner here, which this machine's member log may not hold yet.
func ownerApproves(ctx context.Context, e env, r orgpki.StatusGrantRequest, wait time.Duration) (named bool, err error) {
	if !orgissuer.Exists(e.dir) {
		return false, nil
	}
	v, err := readAccess(ctx, e)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(v.policy.Approvers, func(a orgid.Approver) bool { return a.Where == r.Where && a.Service == r.Service }) {
		return false, nil
	}
	fmt.Fprintf(e.stderr, "%s names no approver: the root names its owner, you, first\n", atPlace(r.Where, r.Service))
	return true, cmdAccessApprovers([]string{"--wait", wait.String(), r.Where + "/" + r.Service, ownerPerson(v.pins.OrgID)}, e)
}

func cmdAccessRevoke(args []string, e env) error {
	fs, wait := grantFlags("revoke")
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{errors.New("usage: nfltr access revoke PASS|GRANT|REQUEST")}
	}
	if strings.HasPrefix(pos[0], orgid.PassIDPrefix) {
		return revokePass(e, pos[0], *wait)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	v, err := readMember(ctx, e)
	if err != nil {
		return err
	}
	asks := transportcli.CrossAsks(v.dir)
	if i := slices.IndexFunc(asks, func(a transportcli.CrossAsk) bool { return a.ID == pos[0] && a.Where != "" }); i >= 0 {
		return giveBack(ctx, e, v, asks[i], *wait)
	}
	id, grant := pos[0], ""
	for _, g := range v.st.Grants { // a grant's serial: revoke its request, which a serving machine keys a direct grant by (spec/crossgrant revoke-undelivered)
		if g.Serial == id && g.Request != "" {
			id, grant = g.Request, "grant "+g.Serial+" of "
		}
	}
	if err := v.revokeDirect(ctx, e, id); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%s%s: the revoke is in your revoke mailbox on the relay; serving machines holding a grant you signed end its sessions when they read it (at once while online, at most %s)\n", grant, id, orgid.FollowEvery)
	teststep.Here("access-revoke/send")
	ans, err := v.send(ctx, e, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: id}, *wait)
	if errors.Is(err, orgenrol.ErrIssuerRefused) && strings.Contains(err.Error(), "revoked already") {
		// A revoke run again (the first interrupted after the issuer took it).
		fmt.Fprintf(e.stdout, "%s is revoked already: nothing to do\n", pos[0])
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w; the issuer did not take the revoke, so its CRL does not list it yet: run nfltr access revoke %s again once the issuer runs (nfltr up on its machine)", err, pos[0])
	}
	if ans.Serial == "" { // a request's revoke (relay org/orgpki requestRevoke)
		fmt.Fprintf(e.stdout, "%srequest %s revoked: the issuer's next CRL lists every grant of it and it grants it no more; serving machines end their sessions when they take that CRL\n", grant, ans.Request)
		return nil
	}
	fmt.Fprintf(e.stdout, "grant %s revoked: the issuer's next CRL lists it, and serving machines end its sessions when they take it\n", ans.Serial)
	return nil
}

// cmdAccessApprovers sets who approves grants of WHERE/SERVICE: on the
// root's machine, one root signature over the whole policy, as allow.
func cmdAccessApprovers(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr access approvers", flag.ContinueOnError)
	wait := fs.Duration("wait", orgenrol.AnswerWait, "how long to wait for the issuer (nfltr up) to take the policy")
	enrol := fs.String("enrol", "", "enrol a passkey of this `person`: prints the link they open on their phone")
	origin := fs.String("origin", "", "with --enrol: the https `URL` of the approvals page your organisation serves")
	removeKey := fs.String("remove-key", "", "remove the passkey with this `KEYID` (with --lost or --replaced)")
	var how removal
	fs.BoolVar(&how.lost, "lost", false, "with --remove-key: the phone is lost; the computers only it paired lose access at once")
	fs.BoolVar(&how.replaced, "replaced", false, "with --remove-key: a new phone took over; refused while a computer only the old key paired is not re-signed")
	fs.BoolVar(&how.yes, "yes", false, "with --remove-key --lost: end the computers it lists without asking on the terminal (scripts)")
	var scope []string
	fs.Func("scope", "with --enrol: a `WHERE/SERVICE` the key may answer for (repeat for more; none: the one service the person approves)", func(v string) error {
		scope = append(scope, v)
		return nil
	})
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return err
	}
	if *enrol != "" || *removeKey != "" {
		if set := false; *enrol != "" {
			fs.Visit(func(f *flag.Flag) { set = set || f.Name == "wait" })
			if !set { // a person opens a link on a phone
				*wait = enrolWait
			}
		}
		return approverKey(e, pos, *enrol, *origin, *removeKey, how, scope, *wait)
	}
	if how != (removal{}) {
		return usageError{errors.New("--lost, --replaced and --yes go with --remove-key KEYID")}
	}
	where, service, ok := strings.Cut(strings.Join(pos[:min(len(pos), 1)], ""), "/")
	if len(pos) < 1 || !ok {
		return usageError{errors.New("usage: nfltr access approvers WHERE/SERVICE [PERSON...] (none: no approvers)")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	place, err := v.principal(where, false)
	if err != nil {
		return usageError{err}
	}
	people := pos[1:]
	p, err := withApprovers(v, place, service, people)
	if err != nil {
		return err
	}
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return err
	}
	root, err := keys.OpenBatch(v.pins.RootLabel, v.pins.Root.PublicKey, fmt.Sprintf("Let %s approve requests for %s?", orNobody(people), plainService(place, service)), 2) // the policy and the member log's approvers entry
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := nameApprovers(ctx, e, v, root, p, place, service, people, *wait); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Done: %s approved by %s. %s\n", plainService(place, service), orNobody(people), learnBound)
	return nil
}

// withApprovers is the rules after v's naming people the approvers of
// service at place, in place of any named.
func withApprovers(v accessView, place, service string, people []string) (orgid.Policy, error) {
	p := v.policy
	p.Approvers = slices.DeleteFunc(slices.Clone(p.Approvers), func(a orgid.Approver) bool { return a.Where == place && a.Service == service })
	if len(people) > 0 {
		p.Approvers = append(p.Approvers, orgid.Approver{Where: place, Service: service, People: people})
	}
	p.Number = v.next
	if err := p.Valid(); err != nil {
		return orgid.Policy{}, usageError{err}
	}
	return p, nil
}

// nameApprovers has root (two signatures) sign p, withApprovers' rules,
// send them to the issuer (sendRules) and log their approvers entry in the member log.
func nameApprovers(ctx context.Context, e env, v accessView, root crypto.Signer, p orgid.Policy, place, service string, people []string, wait time.Duration) error {
	if err := sendRules(ctx, e, v, root, p, wait); err != nil {
		return err
	}
	// The member log's approvers entry: what a serving machine checks an
	// approval against (the verifier's; the issuer writes it).
	if err := rootLogged(ctx, transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember), p.OrgID, v.pins.Root.PublicKey, root, orglog.OpApprovers, orglog.Approvers{Service: service, Place: place, Persons: slices.Sorted(slices.Values(people))}, e.now()); err != nil {
		return fmt.Errorf("the issuer took the rules, the member log not its approvers entry (run again): %w", err)
	}
	return nil
}

// enrolWait: how long approvers --enrol waits for the person to open the
// link and make the passkey.
const enrolWait = 10 * time.Minute

// approverKey enrols a passkey of person for the approvals page at origin,
// or removes the passkey removeKey: a root-signed member-log entry (relay
// client/orglog OpApproverKey, OpApproverKeyRemove; spec/phoneapprove Enrol,
// EnrolOwnKey). To enrol it prints a link to the page with a one-time
// secret in its fragment, waits for the passkey the page offers through
// the issuer's drop box, takes it only when its MAC under that secret
// verifies and it was made on origin, and signs once the owner confirms
// the fingerprint the phone shows. The issuer and every serving machine
// then take what the passkey signs as from a machine of the person (relay
// org/orgpki, client/orgid).
//
// scope (--scope WHERE/SERVICE) is the root's delegation: the places the
// key answers for, each one the person approves (spec/phoneapprove
// ScopedOnly); with none, the narrowest (narrowest), for every key: the
// nfltr phone app's (an offer with no RP id: Android Keystore, StrongBox
// where present) and a browser's passkey.
func approverKey(e env, pos []string, person, origin, removeKey string, how removal, scope []string, wait time.Duration) error {
	var op, what string
	var body any
	var secret []byte
	u, uerr := url.Parse(origin)
	switch {
	case person != "" && removeKey != "":
		return usageError{errors.New("--enrol and --remove-key: one at a time")}
	case person != "" && how != (removal{}):
		return usageError{errors.New("--lost, --replaced and --yes go with --remove-key KEYID")}
	case removeKey != "":
		if len(pos) != 0 || origin != "" || len(scope) != 0 {
			return usageError{errors.New("usage: nfltr access approvers --remove-key KEYID --lost|--replaced")}
		}
		if how.lost == how.replaced {
			return usageError{fmt.Errorf("say how the key went, one of: nfltr access approvers --remove-key %s --lost (the phone is lost: the computers only it paired lose access at once) or --replaced (a new phone re-signed them first: nothing goes dark); nothing was signed", removeKey)}
		}
		if how.yes && how.replaced {
			return usageError{errors.New("--yes goes with --lost (--replaced asks nothing); nothing was signed")}
		}
		op, what, body = orglog.OpApproverKeyRemove, "Remove passkey "+removeKey+"?", orglog.ApproverKeyRemove{Key: removeKey, How: how.name()}
	case len(pos) != 0 || uerr != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		return usageError{errors.New("usage: nfltr access approvers --enrol PERSON --origin https://HOST (the approvals page your organisation serves: nfltr up approvals:)")}
	default:
		secret = make([]byte, 16)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait+orgenrol.AnswerWait)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	mb := transportcli.DeclareOrg(v.mb, mailboxclient.ShareMember)
	var ending []string // the computers only removeKey vouches for
	keyPerson := ""
	if removeKey != "" {
		if ending, keyPerson, err = onlySponsored(ctx, mb, v, removeKey); err != nil {
			return err
		}
		if err := how.check(e, removeKey, ending); err != nil {
			return err
		}
	}
	places, err := scopePlaces(v, person, scope)
	if err != nil {
		return err
	}
	if person != "" && len(places) == 0 { // no --scope: never every service the person approves, now and later
		if places, err = narrowest(v, person, origin); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "No --scope: the key answers for %s only, the one service %s approves.\n", places[0], person)
	}
	if secret != nil {
		fmt.Fprintf(e.stdout, "Have %s open this link on their phone within %s and create the passkey (the link works once; send it to nobody else):\n\n  %s/#enrol=%s\n\n", person, wait, origin, base64.RawURLEncoding.EncodeToString(secret))
		o, err := orgenrol.AwaitKeyOffer(ctx, mb, v.policy.OrgID, orgpki.KeyOfferID(secret), wait)
		if err != nil {
			return fmt.Errorf("no passkey was offered: %w; nothing was signed", err)
		}
		switch {
		case !o.SignedBy(secret): // spec/phoneapprove enrol-unauthenticated: the relay swapped the key
			return errors.New("the passkey offered was not made by the page this link opened (its MAC under the link's secret does not verify); nothing was signed: run the command again for a new link")
		case o.Origin != origin || o.RPID != u.Hostname() && o.RPID != "":
			return fmt.Errorf("the passkey was made on %s (RP id %s), not on %s; nothing was signed", o.Origin, o.RPID, origin)
		}
		der, err := base64.StdEncoding.DecodeString(o.Key)
		pub, perr := x509.ParsePKIXPublicKey(der)
		if err != nil || perr != nil {
			return errors.New("the passkey offered is no public key; nothing was signed")
		}
		id, err := orglog.KeyID(pub)
		if err != nil {
			return err
		}
		fp := strings.Join([]string{id[0:4], id[4:8], id[8:12], id[12:16]}, " ")
		fmt.Fprintf(e.stdout, "Passkey %s was offered. Its fingerprint: %s\n", id, fp)
		if e.confirm == nil {
			return errors.New("enrol asks on a terminal whether the phone shows that fingerprint, and none is attached; nothing was signed")
		}
		if ok, err := e.confirm(fmt.Sprintf("Does %s's phone show the fingerprint %s? [y/N] ", person, fp)); err != nil || !ok {
			return errors.Join(errors.New("not confirmed: nothing was signed"), err)
		}
		op, body = orglog.OpApproverKey, orglog.ApproverKey{Key: o.Key, Person: person, RPID: o.RPID, Origin: origin, Scope: places}
		what = fmt.Sprintf("Let passkey %s of %s approve, deny and revoke grants on %s%s?", fp, person, origin, scopeWords(places))
		if o.RPID == "" { // the phone app's key: no WebAuthn relying party
			body = orglog.ApproverKey{Key: o.Key, Person: person, Scope: places}
			what = fmt.Sprintf("Let phone app key %s of %s approve, deny and revoke grants%s?", fp, person, scopeWords(places))
		}
	}
	keys, err := rootKeysOf(v.pins.RootKind, e)
	if err != nil {
		return err
	}
	root, err := keys.Open(v.pins.RootLabel, v.pins.Root.PublicKey, what)
	if err != nil {
		return err
	}
	if err := rootLogged(ctx, mb, v.policy.OrgID, v.pins.Root.PublicKey, root, op, body, e.now()); err != nil {
		return fmt.Errorf("the member log did not take the entry: %w", err)
	}
	if op == orglog.OpApproverKey {
		fmt.Fprintf(e.stdout, "Done: the issuer takes what %s's key signs (approve, deny, revoke) from now%s; a serving machine admits by its approval once it holds this member-log entry. Next: %s opens %s on the phone and approves a request.\n", person, scopeWords(places), person, origin)
	} else {
		fmt.Fprintf(e.stdout, "Done: the issuer takes nothing passkey %s signs from now%s\n", removeKey, how.done(ending, keyPerson))
	}
	return nil
}

// removal is how --remove-key removes a phone's key (relay-core
// spec/PairQr.tla Lose, Replace): lost (the computers
// only it paired end at once) or replaced (refused while one has no
// other sponsor); yes confirms a loss with no terminal.
type removal struct{ lost, replaced, yes bool }

func (r removal) name() string {
	if r.replaced {
		return orglog.RemoveReplaced
	}
	return orglog.RemoveLost
}

// check refuses, before the root signs: replaced while ending names
// computers (the log would refuse it: ReplaceNoOutage), and lost ending
// computers unless the terminal's one question naming them, or --yes,
// confirms it.
func (r removal) check(e env, key string, ending []string) error {
	names := strings.Join(ending, ", ")
	switch {
	case len(ending) == 0:
		return nil
	case r.replaced:
		return fmt.Errorf("key %s alone vouches for %s: re-sign them from your new phone first (Settings > Phones > Take over), then run this again; nothing was signed", key, names)
	case r.yes:
		return nil
	case e.confirm == nil:
		return fmt.Errorf("removing key %s as lost ends %s at once, and no terminal is attached to confirm it; nothing was signed: nfltr access approvers --remove-key %s --lost --yes", key, names, key)
	}
	ok, err := e.confirm(fmt.Sprintf("Remove key %s as lost? %s lose access at once. [y/N] ", key, names))
	if err != nil || !ok {
		return errors.Join(errors.New("not confirmed: nothing was signed"), err)
	}
	return nil
}

// done ends the removal's line: the computers that ended and the step
// that brings them back, or that none depended on the key.
func (r removal) done(ending []string, person string) string {
	if len(ending) == 0 {
		return "; no computer depended on it alone."
	}
	return fmt.Sprintf("; %s lost access. Next: on another phone of %s's, Re-approve (one tap per computer); with no other phone: nfltr machines add NEW-NAME on a machine of theirs, then nfltr join <code> on each computer.", strings.Join(ending, ", "), person)
}

// onlySponsored is the names of the computers the member log admits
// that only key vouches for (orglog State.OnlySponsor), and the key's
// person.
func onlySponsored(ctx context.Context, mb orgenrol.Mailbox, v accessView, key string) (names []string, person string, err error) {
	l, err := orgenrol.ReadLog(ctx, mb, v.policy.OrgID, v.pins.Root.PublicKey, 0)
	if err != nil || l == nil {
		return nil, "", err
	}
	st := l.State()
	if k, ok := st.ApproverKeyOf(key); ok {
		person = k.Person
	}
	for _, m := range st.OnlySponsor(key) {
		names = append(names, m.Machine)
	}
	return names, person, nil
}

// scopePlaces is scope (WHERE/SERVICE, as nfltr access approvers takes
// them) as the member log's places (machine:NAME/SERVICE), each one
// person approves: a key delegated for a service its person does not
// approve would answer nothing there.
func scopePlaces(v accessView, person string, scope []string) ([]string, error) {
	var places []string
	for _, s := range scope {
		where, service, ok := strings.Cut(s, "/")
		if !ok || where == "" || service == "" {
			return nil, usageError{fmt.Errorf("--scope %q: WHERE/SERVICE, as nfltr access approvers takes them (db/ssh)", s)}
		}
		place, err := v.principal(where, false)
		if err != nil {
			return nil, usageError{err}
		}
		if !v.policy.Approves(person, place, service) {
			return nil, fmt.Errorf("%s does not approve %s, so a key of theirs would answer nothing there; nothing was signed: first run nfltr access approvers %s %s", person, plainService(place, service), s, person)
		}
		if p := place + "/" + service; !slices.Contains(places, p) {
			places = append(places, p)
		}
	}
	return places, nil
}

// narrowest is the scope of a key enrolled with no --scope (spec/phoneapprove
// ScopedOnly): the one service person approves; with none or several it
// refuses, naming the command to run.
func narrowest(v accessView, person, origin string) ([]string, error) {
	var all []string
	for _, a := range v.policy.Approvers {
		if slices.Contains(a.People, person) {
			all = append(all, a.Where+"/"+a.Service)
		}
	}
	switch len(all) {
	case 0:
		return nil, fmt.Errorf("%s approves no service, so a key of theirs would answer nothing; nothing was signed: first run nfltr access approvers WHERE/SERVICE %s", person, person)
	case 1:
		return all, nil
	}
	return nil, usageError{fmt.Errorf("%s approves %d services: name the ones this key answers for; nothing was signed: run nfltr access approvers --enrol %s --origin %s --scope %s (drop those it should not)", person, len(all), person, origin, strings.Join(all, " --scope "))}
}

// scopeWords is the delegation in words for a question or an answer.
func scopeWords(places []string) string {
	return ", for " + strings.Join(places, ", ") + " only"
}

func orNobody(people []string) string {
	if len(people) == 0 {
		return "nobody"
	}
	return strings.Join(people, ", ")
}

// ttyConfirm asks on this process's terminal (never stdin, which a script
// may fill): true only for an answer of y or yes.
func ttyConfirm(prompt string) (bool, error) {
	tty, err := openTTY()
	if err != nil {
		return false, fmt.Errorf("approve asks on a terminal, and none is attached: %w", err)
	}
	defer tty.Close()
	return confirmOn(tty, prompt)
}

func openTTY() (*os.File, error) {
	if runtime.GOOS == "windows" {
		return os.OpenFile("CONIN$", os.O_RDWR, 0)
	}
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// ttyAsk is ttyConfirm for words: the line typed.
func ttyAsk(prompt string) (string, error) {
	tty, err := openTTY()
	if err != nil {
		return "", fmt.Errorf("no terminal is attached to ask on: %w", err)
	}
	defer tty.Close()
	return askOn(tty, prompt)
}

// confirmOn writes prompt to tty and reads one line from it.
func confirmOn(tty io.ReadWriter, prompt string) (bool, error) {
	line, err := askOn(tty, prompt)
	if err != nil {
		return false, err
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes", nil
}

func askOn(tty io.ReadWriter, prompt string) (string, error) {
	if _, err := io.WriteString(tty, prompt); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(tty).ReadString('\n')
	if line != "" {
		err = nil
	}
	return line, err
}
