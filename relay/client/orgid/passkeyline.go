// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The line by which a machine of another organisation is named to whoever
// passes it access: whom the key
// is of, the key, and the organisation, by its member log's genesis entry.
// Nothing in it is secret, and nothing in it is proved: it comes by mail, so
// whoever signs for it compares its code with the person who printed it
// (spec/proverif/passvendor.pv no-phone, code-names-no-organisation).

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

// KeyLinePrefix starts the line OutsideKey.Line makes.
const KeyLinePrefix = "nfltr-key1."

const maxKeyLine = 8 << 10

// OutsideKey is a machine's key as another organisation's member passes
// access to it.
type OutsideKey struct {
	Who     string `json:"who"`     // whom that organisation's member log names for Key
	Key     string `json:"key"`     // orglog.KeyID
	VOrg    string `json:"vorg"`    // the member log, by its genesis id
	Genesis string `json:"genesis"` // its genesis entry
}

// Line is k as one line to send.
func (k OutsideKey) Line() string {
	b, _ := json.Marshal(k) // strings alone
	return KeyLinePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Code is what two people compare on the phone: 80 bits over the whole line,
// so nobody finds another line of the same code.
func (k OutsideKey) Code() string {
	b, _ := json.Marshal(k)
	sum := sha256.Sum256(append([]byte("nfltr-pass-key-v1\x00"), b...))
	s := base32.StdEncoding.EncodeToString(sum[:10])
	return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
}

// Org is the organisation's id and the name it gave itself.
func (k OutsideKey) Org() (id, name string) {
	id, _ = VendorOrgID([]byte(k.Genesis), k.VOrg)
	var g orglog.Genesis
	if e, err := orglog.Parse([]byte(k.Genesis)); err == nil {
		_ = json.Unmarshal(e.Body, &g)
	}
	return id, termtext.Safe(g.Name)
}

// Name is whom the key is of, as that organisation calls them.
func (k OutsideKey) Name() string { return plainMember(k.Who) }

// outsideName: who is a member of another organisation, in characters a
// terminal and a log show as they are: the name is that organisation's word.
func outsideName(who string) bool {
	return principal(who, KindPerson, KindMachine) && termtext.Safe(who) == who
}

// ReadKeyLine reads the line another organisation's nfltr printed; a mail
// program may have broken it.
func ReadKeyLine(line string) (OutsideKey, error) {
	bad := refusal("that is not a whole key: it starts with %s and is one line, which nfltr access key prints on the other organisation's machine; copy it again", KeyLinePrefix)
	b64, ok := strings.CutPrefix(strings.Join(strings.Fields(line), ""), KeyLinePrefix)
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	var k OutsideKey
	if !ok || err != nil || len(raw) > maxKeyLine || !canonical(raw, &k) || !passKey.MatchString(k.Key) || !outsideName(k.Who) {
		return OutsideKey{}, bad
	}
	if _, err := VendorOrgID([]byte(k.Genesis), k.VOrg); err != nil {
		return OutsideKey{}, bad
	}
	return k, nil
}

// OutsideKey is this machine as another organisation passes access to it.
func (m *Identity) OutsideKey() (OutsideKey, error) {
	st, err := m.logState()
	if err != nil {
		return OutsideKey{}, err
	}
	cert, err := m.Certificate()
	if err != nil {
		return OutsideKey{}, err
	}
	own, err := orglog.KeyID(cert.Leaf.PublicKey)
	if err != nil {
		return OutsideKey{}, err
	}
	me, ok := st.Admits(own)
	if !ok {
		return OutsideKey{}, errPassMember
	}
	if Hosted(cert.Leaf) {
		return OutsideKey{}, errHostedOutside
	}
	rec, ok := m.ver.logRecord()
	if !ok {
		return OutsideKey{}, ErrNoMemberLog
	}
	return OutsideKey{Who: m.ver.grantPrincipal(Checked{Name: me.Machine, Person: me.Person}), Key: own, VOrg: m.ver.logOrg(), Genesis: string(rec.Genesis)}, nil
}
