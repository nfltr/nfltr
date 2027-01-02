// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The relay's half of the organisation's people:
// nfltr org init
// (and init run again, when that did not) signs the bind of the organisation to this machine's
// relay account with the root; nfltr join links this relay machine to its
// person with the organisation key; nfltr people remove lists the
// person's relay machines and waits until the relay has ended them. So the
// issuer's removal or revoke ends the relay credential too.

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/client/termtext"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/relayname"
)

// The accounts service's routes (nfltr-relay's accountswire OrgBindPath,
// OrgPersonPath; TestRelayLinkWireParity). A self-hosted relay serves the
// same. What is signed for them is relay org relayname's.
const (
	orgBindPath   = "/api/v1/dashboard/machines/org"
	orgPersonPath = "/api/v1/dashboard/machines/org/person"
)

// relayAPI is this machine's relay account (fleetapi.Client).
type relayAPI interface {
	// RelayName names the relay by the connection to it, never by its word.
	RelayName() (string, error)
	Do(method, path string, body, out any) error
}

// signMessage is key's signature over msg as the relay checks it: Ed25519
// over msg, ECDSA (ASN.1) over its SHA-256.
func signMessage(key crypto.Signer, msg []byte) ([]byte, error) {
	if _, ok := key.Public().(ed25519.PublicKey); ok {
		return key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	sum := sha256.Sum256(msg)
	return key.Sign(rand.Reader, sum[:], crypto.SHA256)
}

// bindToRelay binds orgID, its root certificate rootDER signed by root, to
// the relay account api acts as. The root signs the relay's name too: the
// account is what the relay says, and may be somebody's at another relay.
func bindToRelay(api relayAPI, orgID string, rootDER []byte, root crypto.Signer) (account string, err error) {
	var a struct {
		Account string `json:"account"`
	}
	if err := api.Do(http.MethodGet, orgBindPath, nil, &a); err != nil {
		return "", err
	}
	if a.Account == "" {
		return "", errors.New("the relay named no account")
	}
	relay, err := api.RelayName()
	if err != nil {
		return "", err
	}
	sig, err := signMessage(root, relayname.BindMessage(relay, orgID, a.Account))
	if err != nil {
		return "", err
	}
	return a.Account, olderRelay(api.Do(http.MethodPost, orgBindPath, map[string]any{"root": rootDER, "relay": relay, "sig": sig}, nil))
}

// olderRelay is err, or what to do when it is the refusal of a relay from
// before the relay's name was signed: it checks the signature without the
// name, and these are its words for one that does not match.
func olderRelay(err error) error {
	if err != nil && (strings.Contains(err.Error(), "not the root's signature over this account") ||
		strings.Contains(err.Error(), "the proof is not the certificate key's over this request")) {
		return fmt.Errorf("the relay is older than this nfltr and does not take a signature that names it: update the relay first (your own: nfltr update there, then restart it): %w", err)
	}
	return err
}

// linkToRelay links relay machine machineID to the person of cert (key,
// under issuer).
func linkToRelay(api relayAPI, orgID, machineID string, cert, issuer *x509.Certificate, key ed25519.PrivateKey) error {
	relay, err := api.RelayName()
	if err != nil {
		return err
	}
	org := map[string]any{"org_id": orgID, "cert": cert.Raw, "issuer": issuer.Raw, "relay": relay, "proof": ed25519.Sign(key, relayname.LinkMessage(relay, orgID, machineID))}
	return olderRelay(api.Do(http.MethodPost, orgPersonPath, map[string]any{"org": org}, nil))
}

// personMachine is a relay machine of a person (nfltr-relay's orgpeople.PersonMachine).
type personMachine struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Person  string `json:"person"`
	OrgName string `json:"org_name"`
}

// personMachines is the relay account's machines of person ("": everyone's).
func personMachines(api relayAPI, person string) ([]personMachine, error) {
	var ps struct {
		Machines []personMachine `json:"machines"`
	}
	if err := api.Do(http.MethodGet, orgPersonPath, nil, &ps); err != nil {
		return nil, err
	}
	var out []personMachine
	for _, m := range ps.Machines {
		if person == "" || m.Person == person {
			m.ID, m.Name = termtext.Safe(m.ID), fleetapi.MachineName(m.Name)
			out = append(out, m)
		}
	}
	return out, nil
}

// bindRelay binds the organisation to this machine's relay account and
// says what it did; a machine in no relay account, or a refusal, is said
// with the command that binds it later.
func bindRelay(e env, orgID string, rootCert *x509.Certificate, root crypto.Signer) {
	if e.relay == nil {
		return
	}
	api, err := e.relay()
	if err == nil {
		var account string
		if account, err = bindToRelay(api, orgID, rootCert.Raw, root); err == nil {
			fmt.Fprintf(e.stdout, "relay     bound to account %s: a removal or revoke ends the person's relay credentials too\n", account)
			return
		}
	}
	fmt.Fprintf(e.stderr, "The organisation is not bound to a relay account (%v): its removals and revokes do not end relay credentials. Next: nfltr org init again on this machine binds it, and makes nothing new.\n", err)
}

// linkState is what is left to do for a relay machine's link.
type linkState int

const (
	linkLater   linkState = iota // the relay did not take it yet: ask again
	linkSettled                  // linked, or refused for good
	linkEnded                    // refused, and the relay ended this machine's enrolment
)

// linkRelay links this relay machine to the person who joined (cert, key;
// the enrolment in dir) and says so; a machine in no relay account has
// nothing to link. A machine the relay links already is linked. It
// records the link (linkedFile), so nfltr up links only a machine that is
// not (LinkOnUp).
func linkRelay(e env, dir, orgID string, cert *x509.Certificate, key ed25519.PrivateKey) linkState {
	if e.relay == nil {
		return linkLater
	}
	id, ask := e.relayID(), e.relay
	if e.relayNow != nil {
		ask = e.relayNow
	}
	api, err := ask()
	if err != nil || id == "" {
		return linkLater
	}
	m, err := orgmachine.Open(dir)
	if err == nil {
		err = linkToRelay(api, orgID, id, cert, m.Issuer(), key)
	}
	var se fleetapi.StatusError
	if errors.As(err, &se) && se.Status == http.StatusForbidden && strings.Contains(err.Error(), "linked already to another person") {
		fmt.Fprintf(e.stderr, "Another person of your organisation joined on this machine before you, so its enrolment at the relay (%s) is still linked to them: removing either of you from the organisation ends it, and whoever is still a member joins again. To have your own now: nfltr logout, then join with a new code or invite.\n", id)
	} else if se.Status == http.StatusForbidden && strings.Contains(err.Error(), "linked already") {
		err = nil // a join's enrolment linked it, or an earlier nfltr up did
	} else if se.Status == http.StatusForbidden && strings.Contains(err.Error(), "credential ended") {
		fmt.Fprintf(e.stderr, "Your organisation removed %s, so the relay ended this machine's enrolment (%s) too. To use this machine for something else: nfltr logout, then join or sign in again.\n", strings.Join(cert.EmailAddresses, ","), id)
		return linkEnded
	} else if se.Status == http.StatusForbidden && strings.Contains(err.Error(), "was revoked in the organisation") {
		fmt.Fprintf(e.stderr, "This machine is enrolled at the relay (%s), but its place in the organisation as %s was revoked. To bring it back: %s.\n", id, cert.Subject.CommonName, machinecli.OrgWayBack(dir))
		return linkSettled
	} else if se.Status == http.StatusForbidden && strings.Contains(err.Error(), "bound to another account") {
		fmt.Fprintf(e.stderr, "This machine is enrolled at the relay (%s) in an account that is not your organisation's, so nothing links it to %s: removing you from the organisation does not end it. To use it with your organisation: nfltr logout, then join with a code or an invite of theirs.\n", id, strings.Join(cert.EmailAddresses, ","))
		return linkSettled
	} else if err != nil {
		fmt.Fprintf(e.stderr, "This machine's enrolment at the relay (%s) is not linked to %s yet (%v). Until it is, it does no admin task, and removing you from the organisation does not end it. The nfltr service on this machine links it as soon as the relay takes it (nfltr daemon install, if none runs here).\n", id, strings.Join(cert.EmailAddresses, ","), err)
		return linkLater
	} else {
		fmt.Fprintf(e.stdout, "linked this relay machine (%s) to %s: the organisation's removal of you ends its relay credential too\n", id, strings.Join(cert.EmailAddresses, ","))
	}
	_ = os.WriteFile(filepath.Join(dir, linkedFile), []byte(id), 0o600) // lost: nfltr up asks again, and is told it is linked
	return linkSettled
}

func init() {
	upcli.LinkPerson = LinkOnUp // nfltr up's link
}

// linkedFile, in the organisation enrolment's directory, holds the relay
// machine id linkRelay linked to the person its certificate names.
const linkedFile = "relay-linked"

// LinkOnUp is nfltr up's link of this relay machine to the person its
// organisation certificate names, when no link is recorded for it: a
// machine whose join did not link it (joined before the
// join linked, or stopped between its relay enrolment and the link) does
// no admin task until it is. A link the relay did not take is tried
// again every relayLinkEvery until ctx ends, and so is a later enrolment's
// (nfltr login beside a running service): no restart of nfltr up, no new
// join.
func LinkOnUp(ctx context.Context, stdout, stderr io.Writer) {
	e := defaultEnv()
	e.stdout, e.stderr = stdout, stderr
	linkUntil(ctx, e)
}

// LinkEnrolled links this machine's new relay enrolment (nfltr login on a
// machine that is in an organisation already) to its person before the
// command says it is done: the relay credential the login just made ends
// with the person from then on. What it could not link, the service does
// (LinkOnUp). It is an error when the organisation removed the person: the
// relay ended the new enrolment, so the login made nothing.
func LinkEnrolled(stdout, stderr io.Writer) error {
	e := defaultEnv()
	e.stdout, e.stderr = stdout, stderr
	return linkEnrolled(e)
}

func linkEnrolled(e env) error {
	if linkOnUp(e) == linkEnded {
		return errors.New("this machine is enrolled at no relay now (above)")
	}
	return nil
}

// relayID is the relay machine id this machine holds now.
func (e env) relayID() string {
	if e.machineID != nil {
		return e.machineID()
	}
	return relayMachineID(filepath.Dir(e.dir))
}

// enrolment is what a link is for: this machine's relay machine id and its
// name in the organisation, "" with no relay machine. A machine whose name
// was revoked joins again under another on the same relay enrolment.
func (e env) enrolment() string {
	id := e.relayID()
	if id == "" {
		return ""
	}
	if m, err := orgmachine.Open(filepath.Join(e.dir, "machine")); err == nil {
		if cert, _ := m.Current(); cert != nil {
			id += "/" + cert.Subject.CommonName
		}
	}
	return id
}

func linkUntil(ctx context.Context, e env) {
	settled := "" // the enrolment nothing is left to do for
	for {
		if now := e.enrolment(); now == "" || now != settled {
			if linkOnUp(e) != linkLater {
				settled = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(cmp.Or(e.linkEvery, relayLinkEvery)):
		}
	}
}

// relayLinkEvery is how often nfltr up tries a link again.
const relayLinkEvery = 10 * time.Minute

// linkOnUp links this relay machine when its certificate names a person
// and no link is recorded; linkSettled too with no organisation, relay
// machine or person here.
func linkOnUp(e env) linkState {
	dir := filepath.Join(e.dir, "machine")
	m, err := orgmachine.Open(dir)
	if err != nil {
		return linkSettled
	}
	cert, key := m.Current()
	id := e.relayID()
	if cert == nil || id == "" {
		return linkSettled
	}
	if len(cert.EmailAddresses) != 1 {
		return linkSettled
	}
	if held, _ := os.ReadFile(filepath.Join(dir, linkedFile)); string(held) == id { // #nosec G304 -- this machine's own organisation enrolment directory
		return linkSettled
	}
	return linkRelay(e, dir, m.OrgID(), cert, key)
}

// relayEndWait bounds how long people remove waits for the relay to take
// the issuer's status and end the person's machines (nfltr up puts
// it at once).
const relayEndWait = 30 * time.Second

// relayEnd is a removal's relay machines, listed before the act.
type relayEnd struct {
	api      relayAPI
	machines []personMachine
	err      error // the listing's
}

func relayMachinesOf(e env, person string) relayEnd {
	if e.relay == nil {
		return relayEnd{}
	}
	api, err := e.relay()
	if err != nil {
		return relayEnd{err: err}
	}
	ms, err := personMachines(api, person)
	return relayEnd{api: api, machines: ms, err: err}
}

// wait says, per relay machine, whether the relay has ended it within
// e.relayWait.
func (r relayEnd) wait(e env) {
	switch {
	case r.err != nil:
		fmt.Fprintf(e.stdout, "  relay machines: not listed (%v): each relay ends them as it takes the issuer's status\n", r.err)
		return
	case r.api == nil:
		return
	case len(r.machines) == 0:
		fmt.Fprintln(e.stdout, "  relay machines: none linked to them in this relay account")
		return
	}
	deadline := time.Now().Add(cmp.Or(e.relayWait, relayEndWait))
	live := r.machines
	for {
		ms, err := personMachines(r.api, r.machines[0].Person)
		if err == nil {
			live = slices.DeleteFunc(slices.Clone(r.machines), func(m personMachine) bool {
				return !slices.ContainsFunc(ms, func(l personMachine) bool { return l.ID == m.ID })
			})
		}
		if len(live) == 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	for _, m := range r.machines {
		if slices.ContainsFunc(live, func(l personMachine) bool { return l.ID == m.ID }) {
			fmt.Fprintf(e.stdout, "  %s (%s): relay credential still live: the relay ends it as it takes the issuer's status (nfltr up puts it); nfltr machines revoke %s ends it now\n", m.Name, m.ID, m.Name)
			continue
		}
		fmt.Fprintf(e.stdout, "  %s (%s): relay credential revoked, its connections cut and the nf1 addresses it served ended\n", m.Name, m.ID)
	}
}

// AccountOrg is the organisation this machine's relay account holds, ""
// for none: nfltr login makes an organisation of one only for an account
// with none.
func AccountOrg() (string, error) {
	api, err := fleetapi.New(os.Getenv)
	if err != nil {
		return "", err
	}
	return accountOrg(api)
}

// accountOrg is the org_id of the relay's GET of the bind; a relay that
// names none (one older than it) is an error: the account may hold one.
func accountOrg(api relayAPI) (string, error) {
	var a struct {
		OrgID *string `json:"org_id"`
	}
	if err := api.Do(http.MethodGet, orgBindPath, nil, &a); err != nil {
		return "", err
	}
	if a.OrgID == nil {
		return "", errors.New("the relay does not say whether your account has an organisation")
	}
	return *a.OrgID, nil
}

// LoginInit is nfltr org init as nfltr login runs it: init's default root
// (the Secure Enclave on a Mac with one, else a file root, its passphrase
// asked here), the recovery keys in init's default place, init's default
// groups (those nfltr machines add and nfltr access allow default to);
// init joins this machine.
func LoginInit() int { return run([]string{"init"}, defaultEnv()) }

// LoginRootPrompt is what nfltr login says before LoginInit: how this
// machine's root is approved.
func LoginRootPrompt() string { return loginRootPrompt(secureenclave.Enclave{}) }

func loginRootPrompt(se seBackend) string {
	if se.Available() == nil {
		return "Making your organisation of one: this machine is its root, a key in this Mac's Secure Enclave that you approve with Touch ID (skip it with nfltr login --no-org)."
	}
	return "Making your organisation of one: this machine is its root, under a passphrase you choose now (skip it with nfltr login --no-org)."
}
