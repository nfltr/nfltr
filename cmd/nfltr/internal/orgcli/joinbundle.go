// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bufio"
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A join bundle is a machine's organisation enrolment in one small text:
// the lines "root <fingerprint>", "recovery <fingerprint>" and "token
// <token>"; mintLoginBundle mints one and ParseJoinBundle reads it.

// JoinBundleTTL bounds a bundle's token: it is redeemed within seconds of
// its minting.
const JoinBundleTTL = 15 * time.Minute

func formatJoinBundle(iss *orgpki.Issuer, tok string) string {
	return fmt.Sprintf("root %s\nrecovery %s\ntoken %s\n", orgid.Fingerprint(iss.Root()), orgid.Fingerprint(iss.Recovery()), tok)
}

// heldLog is the member log the machine m holds (orgmachine.LogFile),
// checked under its pinned root.
func heldLog(m *orgmachine.Machine) (*orglog.Log, error) {
	root, err := m.Root()
	if err != nil {
		return nil, err
	}
	held, err := os.ReadFile(filepath.Join(m.Dir(), orgmachine.LogFile)) // #nosec G304 -- this machine's own organisation directory
	if err != nil {
		return nil, err
	}
	var lines [][]byte
	for _, ln := range bytes.Split(held, []byte("\n")) {
		if len(bytes.TrimSpace(ln)) > 0 {
			lines = append(lines, ln)
		}
	}
	return orgpki.PinMemberLog(root.PublicKey, lines)
}

// mintLoginBundle is the organisation half of an enrolment bundle (nfltr
// machines add): a join bundle of a code for the one machine name in
// groups, which names no power. ok is false, with nothing made, when
// this machine holds no organisation.
func mintLoginBundle(e env, name, groups string, now time.Time) (bundle string, ok bool, err error) {
	bundle, _, ok, err = mintScoped(e, CodeAsk{Name: name, Groups: groups}, now)
	return bundle, ok, err
}

// MintScoped is mintLoginBundle for the scope ask names, and the scope as
// it was signed.
func MintScoped(ask CodeAsk, now time.Time) (bundle string, made CodeMade, ok bool, err error) {
	return mintScoped(defaultEnv(), ask, now)
}

// mintScoped is MintScoped in e. A member machine signs the code itself
// and the issuer, wherever it runs, appends it over the relay
// (remoteCode); only an issuer's machine that is no member (the root
// signs) mints here.
func mintScoped(e env, ask CodeAsk, now time.Time) (bundle string, made CodeMade, ok bool, err error) {
	m, merr := orgmachine.Open(filepath.Join(e.dir, "machine"))
	member := merr == nil && m.HoldsLog()
	dir := e.dir
	if !member && !orgissuer.Exists(dir) {
		return "", CodeMade{}, false, nil
	}
	if err := ask.check(); err != nil {
		return "", CodeMade{}, false, err
	}
	if member {
		bundle, made, err := remoteCode(e, m, ask, now)
		return bundle, made, err == nil, err
	}
	s, err := orgissuer.Lock(dir)
	if err != nil {
		return "", CodeMade{}, false, err
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		return "", CodeMade{}, false, err
	}
	var tok string
	var mine []string
	if m, err := orgmachine.Open(filepath.Join(dir, "machine")); err == nil { // makeCode signs with this machine's key
		cert, _ := m.Current()
		mine = cert.Subject.OrganizationalUnit
	}
	gs, err := codeGroups(ask.Name, splitList(ask.Groups), iss.Groups(), mine, true)
	if err != nil {
		return "", CodeMade{}, false, err
	}
	made = ask.made(gs)
	if iss.MemberLogState() != nil { // a code this machine signs into the member log (code.go)
		tok, made.ID, err = makeCode(iss, e, ask, gs, now)
	} else {
		if len(ask.May) > 0 || made.Wide() || ask.ttl() != JoinBundleTTL {
			return "", CodeMade{}, false, errors.New("this organisation keeps no member log, so its codes name one machine, 15 minutes and no power: nfltr machines add " + strings.TrimSuffix(ask.Name, "*") + "; nothing was made")
		}
		if ask.Confirm != nil {
			if err := ask.Confirm(made); err != nil {
				return "", CodeMade{}, false, err
			}
		}
		tok, err = iss.MakeToken(ask.Name, gs, "", JoinBundleTTL, now)
	}
	if err != nil {
		if strings.Contains(err.Error(), "enrolled already") {
			err = fmt.Errorf("%w (a machine enrolled again under its name in the issuer's account keeps its membership by itself; for a machine off for more than 90 days: nfltr org token --rebind %s --machine-id <its id>, then nfltr org join there)", err, ask.Name)
		}
		return "", CodeMade{}, false, err
	}
	return formatJoinBundle(iss, tok), made, true, nil
}

// SplitLoginBundle reads what nfltr login --code-file holds: a bare
// relay enrolment code (join nil), or an enrolment bundle, the line "code
// <code>" and a join bundle (join: its lines, checked by ParseJoinBundle).
func SplitLoginBundle(data []byte) (code string, join []byte, err error) {
	text := strings.TrimSpace(string(data))
	if !strings.Contains(text, "\n") && !strings.HasPrefix(text, "code ") {
		return text, nil, nil
	}
	var rest []string
	for l := range strings.SplitSeq(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "code "); ok {
			code = strings.TrimSpace(v)
			continue
		}
		rest = append(rest, l)
	}
	join = []byte(strings.Join(rest, "\n") + "\n")
	if code == "" {
		return "", nil, errors.New("enrolment bundle: no code line")
	}
	if _, _, _, err := ParseJoinBundle(join); err != nil {
		return "", nil, err
	}
	return code, join, nil
}

// JoinLogin is nfltr org join with the join bundle of an enrolment bundle,
// for nfltr login, over this machine's relay certificate. A machine
// enrolled in the bundle's organisation already keeps its enrolment (the
// token stays unspent) while its certificate is current and, for a code,
// its member log admits its key; otherwise nfltr org join sets it aside
// and the machine joins. One enrolled in another organisation is refused.
func JoinLogin(join []byte, stdout, stderr io.Writer) error {
	root, rec, tok, err := ParseJoinBundle(join)
	if err != nil {
		return err
	}
	cfgDir := filepath.Dir(cliconfig.ConfigPath())
	dir := filepath.Join(cfgDir, "org")
	resumeReplace(dir)
	want, err := joinOrgID(join)
	if err != nil {
		return err
	}
	// A replace prepared (PrepareReplace: the relay released the held
	// organisation of one) joins beside it, then swaps (finishReplace).
	aside := ""
	if held := heldOrg(dir); held != "" && held != want {
		aside = replacedDir(cfgDir, held)
		if _, err := os.Stat(aside); err != nil {
			return fmt.Errorf("this machine is in organisation %s already, not the bundle's %s: one organisation per machine (%s); nfltr join replaces an organisation of one", held, want, dir)
		}
	}
	joinDir := dir
	if aside != "" {
		joinDir = dir + joiningSuffix
	}
	m, _ := orgmachine.Open(filepath.Join(joinDir, "machine"))
	d := defaultEnv() // its service, installed by a join at a terminal (joinedNext)
	e := env{dir: joinDir, now: time.Now, stdin: strings.NewReader(tok), stdout: stdout, stderr: stderr,
		mailbox: func() (orgenrol.Mailbox, error) { return transportcli.OrgRelay("") }, daemon: d.daemon, tty: d.tty, relay: d.relay, self: d.self}
	// nfltr org join keeps a live enrolment (the token stays unspent) and
	// sets aside one expired or out of the member log (setAsideDead).
	err = cmdJoin([]string{"--root", root, "--recovery", rec, "--token-file", "-"}, e)
	if errors.Is(err, errEnrolled) && m != nil {
		cert, _ := m.Current()
		fmt.Fprintf(stdout, "kept this machine's organisation enrolment (%s in %s)\n", cert.Subject.CommonName, m.OrgID())
		err = nil
	}
	if err == nil && aside != "" {
		err = finishReplace(dir, aside, stdout)
	}
	return err
}

// OnThisMachine reports whether this machine holds an organisation: its
// issuer (nfltr org init) or an enrolment in one (nfltr org join).
func OnThisMachine() bool {
	dir := filepath.Join(filepath.Dir(cliconfig.ConfigPath()), "org")
	_, err := os.Stat(filepath.Join(dir, "machine", orgmachine.CertFile))
	return err == nil || orgissuer.Exists(dir)
}

// ParseJoinBundle reads a join bundle's root, recovery and token; a
// missing or unknown line refuses it.
func ParseJoinBundle(data []byte) (root, recovery, token string, err error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		switch k {
		case "root":
			root = v
		case "recovery":
			recovery = v
		case "token":
			token = v
		case "groups", "by": // an earlier nfltr's unsigned claims: read past (the signed code entry says what the code makes)
		case "":
		default:
			return "", "", "", fmt.Errorf("join bundle: unknown line %q", k)
		}
	}
	if root == "" || recovery == "" || token == "" {
		return "", "", "", errors.New("join bundle: want the lines root, recovery and token")
	}
	return root, recovery, token, nil
}

// CheckJoinBundle refuses a join bundle whose parts are not in their
// shape: the fingerprints "sha256:" and 64 hex digits, the token's (or
// code's) organisation id and secret. A machine code's checksum
// (FormatMachineCode) refuses a typo that keeps the shape; in a code
// without one, such a typo is the issuer's to refuse.
func CheckJoinBundle(join []byte) error {
	root, rec, tok, err := ParseJoinBundle(join)
	if err != nil {
		return err
	}
	for _, f := range []string{root, rec} {
		h, ok := strings.CutPrefix(f, "sha256:")
		if _, err := hex.DecodeString(h); !ok || err != nil || len(h) != 64 || h != strings.ToLower(h) {
			return errors.New("join bundle: a fingerprint is not sha256: and 64 hex digits")
		}
	}
	if org, _, _, ok, err := parseCode(tok); ok {
		if err == nil && !validOrgID(org) {
			err = errors.New("not an nfltr organisation code")
		}
		return err
	}
	_, err = orgpki.TokenOrgID(tok)
	return err
}

// JoinName is the machine name a join bundle's code names (nfltr machines
// add's code form); "" for a token, which names none here, or a bundle
// that does not parse.
func JoinName(join []byte) string {
	_, _, tok, err := ParseJoinBundle(join)
	if err != nil {
		return ""
	}
	_, _, name, ok, err := parseCode(tok)
	if !ok || err != nil {
		return ""
	}
	return name
}

// validOrgID is orgpki's form of an organisation id (orgpki.OrgID): "o-"
// and 16 bytes in lower-case unpadded base32.
func validOrgID(id string) bool {
	rest, ok := strings.CutPrefix(id, "o-")
	sum, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(rest))
	return ok && err == nil && len(sum) == 16 && rest == strings.ToLower(rest)
}

// relayMachineID is the relay machine id of cfgDir's machine.json (none:
// ""), which a join states for the issuer to bind (orgenrol.Pins.MachineID).
func relayMachineID(cfgDir string) string {
	s, err := machinecert.Load(cfgDir)
	if err != nil {
		return ""
	}
	return s.MachineID
}

// A machine code is what nfltr machines add prints and
// nfltr join reads: one enrolment bundle (the relay's enrolment code, the
// organisation's root and recovery fingerprints, a single-use token) and,
// when the issuer's machine uses its own relay (nfltr login --relay),
// that relay's address, URL and certificate pin, so the new machine needs
// nothing else. It is base64url (RFC 4648 section 5) of those lines after
// MachineCodePrefix: one word to paste, never an argument. Its first line,
// "sum <crc>", is the CRC-32 (IEEE, 8 hex digits) of the lines after it:
// a CRC-32 detects every error burst up to 32 bits, and a one-character
// typo in base64url changes at most 6 adjacent bits, so every such typo is
// refused before anything is enrolled. A code without the line (from an
// nfltr or nfltr-relay before it) is still read.
const MachineCodePrefix = "nfltr-join-v1."

// MachineCode is a machine code's parts: Code the relay's enrolment code,
// Join the join bundle (ParseJoinBundle; nil in a relay code, which
// nfltr-relay machines code prints: Code and the relay's address only;
// nfltr machines add on a machine with no
// organisation: Code, and its relay's address when it set one), Relay, Proxy and Pin the relay's
// (all "" for the relay this nfltr uses by default). Code is "" from a
// relay that mints no enrolment codes for nfltr machines add (one you
// run): the new machine is enrolled at the relay already.
type MachineCode struct {
	Code, Relay, Proxy, Pin string
	// SignIn and Client: a relay's sign-in link (nfltr-relay machines
	// link): no code, the relay's IdP and client id instead.
	SignIn, Client string
	Join           []byte
	// Name is the machine's name a relay code was made for ("": it does
	// not say). Its line starts with a space, which an older nfltr passes
	// over; a code with a Join says its name there (JoinName).
	Name string
}

// IsRelayLink reports whether m is a relay's sign-in link: public (no code,
// no organisation token), so it may be an argument.
func (m MachineCode) IsRelayLink() bool {
	return m.SignIn != "" && m.Code == "" && m.Join == nil
}

// FormatMachineCode is m as a machine code.
func FormatMachineCode(m MachineCode) string {
	var text strings.Builder
	text.WriteString(string(m.Join))
	for _, kv := range [][2]string{{"code", m.Code}, {"relay", m.Relay}, {"proxy", m.Proxy}, {"pin", m.Pin}} {
		if kv[1] != "" {
			text.WriteString(kv[0] + " " + kv[1] + "\n")
		}
	}
	if m.Name != "" && m.Join == nil {
		text.WriteString(" name " + m.Name + "\n")
	}
	sum := fmt.Sprintf("sum %08x\n", crc32.ChecksumIEEE([]byte(text.String())))
	return MachineCodePrefix + base64.RawURLEncoding.EncodeToString([]byte(sum+text.String()))
}

// IsMachineCode reports whether text is a machine code (not an invite).
func IsMachineCode(text []byte) bool {
	return strings.HasPrefix(strings.TrimSpace(string(text)), MachineCodePrefix)
}

// ParseMachineCode reads a machine code; an unknown line, or one without
// the relay's code or the join bundle's lines, refuses it.
func ParseMachineCode(text []byte) (MachineCode, error) {
	m, join, err := decodeMachineCode(text)
	if err != nil {
		return MachineCode{}, err
	}
	bad := errBadMachineCode
	if len(join) == 0 && m.Code == "" && m.Relay != "" && m.SignIn != "" && m.Client != "" { // a relay's sign-in link
		return m, nil
	}
	if m.SignIn != "" || m.Client != "" {
		return MachineCode{}, bad
	}
	if len(join) == 0 && m.Code != "" { // a relay code (nfltr-relay machines code; nfltr machines add with no organisation): the relay's half only
		return m, nil
	}
	m.Join = []byte(strings.Join(join, "\n") + "\n")
	if _, _, _, err := ParseJoinBundle(m.Join); err != nil {
		return MachineCode{}, bad
	}
	return m, nil
}

var errBadMachineCode = errors.New("not a code of nfltr machines add or nfltr-relay machines code: paste the whole code it printed (it starts with " + MachineCodePrefix + ")")

// parseRelayAt reads an invite's relay address (people invite on a
// machine that mints no relay code): the relay's address, URL and pin
// only, in a machine code's encoding; no code, so no machine code.
func parseRelayAt(text string) (MachineCode, error) {
	m, join, err := decodeMachineCode([]byte(text))
	if err != nil || len(join) != 0 || m.Code != "" || m.SignIn != "" || m.Client != "" || m.Relay == "" {
		return MachineCode{}, errBadMachineCode
	}
	return m, nil
}

// decodeMachineCode is a machine code's fields and its join bundle's
// lines, checked against its sum.
func decodeMachineCode(text []byte) (MachineCode, []string, error) {
	bad := errBadMachineCode
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(text)), MachineCodePrefix))
	if err != nil || !IsMachineCode(text) {
		return MachineCode{}, nil, bad
	}
	if rest, ok := bytes.CutPrefix(raw, []byte("sum ")); ok {
		sum, body, _ := bytes.Cut(rest, []byte("\n"))
		if string(sum) != fmt.Sprintf("%08x", crc32.ChecksumIEEE(body)) {
			return MachineCode{}, nil, errors.New("the code is damaged (a typo?): paste the whole code it printed; nothing was changed")
		}
		raw = body
	}
	var m MachineCode
	var join []string
	for l := range strings.SplitSeq(string(raw), "\n") {
		k, v, _ := strings.Cut(l, " ")
		switch k {
		case "code":
			m.Code = v
		case "relay":
			m.Relay = v
		case "proxy":
			m.Proxy = v
		case "pin":
			m.Pin = v
		case "sign-in":
			m.SignIn = v
		case "client":
			m.Client = v
		case "root", "recovery", "token", "groups", "by":
			join = append(join, l)
		case "":
			if n, ok := strings.CutPrefix(v, "name "); ok {
				m.Name = n
			}
		default:
			return MachineCode{}, nil, bad
		}
	}
	if (m.Relay == "") != (m.Proxy == "") {
		return MachineCode{}, nil, bad
	}
	return m, join, nil
}
