// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

var words = pair.Wordlist()

// LinkHost is the share link's one host (a static page; the code in the
// fragment names the relay, so the link host is never dialed for the
// share). A link with any other host is refused.
const LinkHost = "ferry.nfltr.xyz"

// maxNumberLen bounds a code's number: a channel of up to six digits and
// a relay suffix of up to six (relaylist.MaxChannel, MaxCodeRelayDigits).
const maxNumberLen = 12

// errCode and errLink never quote the input: it holds the password (F7).
var (
	errCode = errors.New("that is not a share code (like 22503-memory-toast-beyond): check it with the sender, or scan the QR or open the link they sent")
	errLink = errors.New("that is not a share link (https://" + LinkHost + "/s#<code>): scan the QR nfltr send shows again, or type its code")
	// errNoNumber is a code typed without its number (it starts with a
	// code word): not a newer form, so not ErrUpdate.
	errNoNumber = errors.New("a share code starts with its number (like 22503-memory-toast-beyond): type the number the sender sees, then the three words")
	// errNewer is a link whose path letter (its form's version: /s the
	// code form, /l reserved for the LAN form) or a code whose first
	// character (a digit today) this app does not read: a newer nfltr's.
	errNewer error = newerForm{}
)

type newerForm struct{}

func (newerForm) Error() string {
	return "that share link or code is from a newer nfltr: update the app (or nfltr: nfltr update), then open it again"
}

// Is makes errNewer an ErrUpdate: the next step is the same.
func (newerForm) Is(target error) bool { return target == ErrUpdate }

// NewCode draws the code <number>-<word>-<word>-<word> (three BIP-39 words,
// 33 bits) and its password. number is the share's channel followed by its
// relay's suffix, as the signed relay list writes it (relaylist.List.Number).
func NewCode(number string) (code string, password []byte, err error) {
	if !validNumber(number) {
		return "", nil, fmt.Errorf("the relay answered a channel that makes no share code; name another relay with --relay")
	}
	w := make([]string, 3)
	for i := range w {
		// crypto/rand.Int never returns an error for a positive max
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
		w[i] = words[n.Int64()]
	}
	pw := strings.Join(w, "-")
	return number + "-" + pw, []byte(pw), nil
}

// ParseCode reads a typed or pasted code <number>-<word>-<word>-<word>,
// number the channel followed by the relay's suffix (relaylist.Resolve
// splits it). Any run of characters that are neither letters nor digits
// separates (spaces, dashes of any kind, dots, underscores, line breaks)
// and junk around the code is dropped; case does not matter. A share link
// pasted instead is read by ParseShareLink. Anything else is refused.
// Words are never numeric, so the grammar parses one way. A code that
// starts with a version letter (its digits, then three code words) is a
// newer form, ErrUpdate; one that starts with a code word left the number
// out: that refusal shows where the number goes. Anything else is refused.
func ParseCode(s string) (number string, password []byte, err error) {
	s = strings.TrimFunc(s, notAlnum)
	if strings.Contains(s, "://") {
		return ParseShareLink(s)
	}
	return parseCode(strings.Join(strings.FieldsFunc(strings.ToLower(s), notAlnum), "-"))
}

func notAlnum(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// parseCode reads the canonical code: lower case, joined by single "-".
func parseCode(s string) (number string, password []byte, err error) {
	number, pw, _ := strings.Cut(s, "-")
	if r, _ := utf8.DecodeRuneInString(s); unicode.IsLetter(r) {
		if _, ok := slices.BinarySearch(words, number); ok {
			return "", nil, errNoNumber
		}
		if newerCode(number, pw) {
			return "", nil, errNewer
		}
		return "", nil, errCode
	}
	if !validNumber(number) || !validWords(pw) {
		return "", nil, errCode
	}
	return number, []byte(pw), nil
}

// newerCode is a code of a newer form: a version letter, any digits after
// it, then three code words. Any other input that starts with a letter is
// not a code, so a typo is never told to update.
func newerCode(first, pw string) bool {
	return first[0] >= 'a' && first[0] <= 'z' && strings.Trim(first[1:], "0123456789") == "" && validWords(pw)
}

// validNumber is a canonical decimal (no leading zero) of 2..maxNumberLen
// digits: at least one channel digit and one relay digit.
func validNumber(n string) bool {
	if len(n) < 2 || len(n) > maxNumberLen || n[0] == '0' {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validWords is three BIP-39 words joined by "-", lower case.
func validWords(pw string) bool {
	w := strings.Split(pw, "-")
	if len(w) != 3 {
		return false
	}
	for _, x := range w {
		if _, ok := slices.BinarySearch(words, x); !ok {
			return false
		}
	}
	return true
}

// NewSecret draws 128 random bits (a session id).
func NewSecret() [16]byte {
	var s [16]byte
	// crypto/rand.Read never returns an error (it crashes the program instead)
	_, _ = rand.Read(s[:])
	return s
}

// ShareLink is the link (and QR) of a code: https://ferry.nfltr.xyz/s#<code>.
// The code is in the fragment (RFC 3986 3.5): no web server sees it.
func ShareLink(code string) string { return "https://" + LinkHost + "/s#" + code }

// ParseShareLink is the inverse of ShareLink, parsed strictly (F6):
// printable ASCII only, https, exactly LinkHost (no userinfo, port, IP
// literal or other case), path /s, no query, an unescaped fragment that
// is a canonical code. It returns ParseCode's values. The path's letter is
// the form's version: another letter on LinkHost in any case (/l, the LAN
// form, is reserved) is a newer form, ErrUpdate.
func ParseShareLink(s string) (number string, password []byte, err error) {
	s = strings.TrimSpace(s)
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return "", nil, errLink
		}
	}
	u, err := url.Parse(s)
	if err == nil && u.Scheme == "https" && u.User == nil && strings.EqualFold(u.Host, LinkHost) && newerPath(u.Path) {
		return "", nil, errNewer
	}
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host != LinkHost || u.Opaque != "" ||
		u.Path != "/s" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment == "" || u.EscapedFragment() != u.Fragment {
		return "", nil, errLink
	}
	number, password, err = parseCode(u.Fragment)
	if err != nil {
		return "", nil, errLink
	}
	return number, password, nil
}

// newerPath is a form letter that is not /s's: a newer form's link.
func newerPath(p string) bool {
	return len(p) == 2 && p[0] == '/' && p[1] >= 'a' && p[1] <= 'z' && p[1] != 's'
}

// PairSecret is the CPace secret of a pairing QR (core/pair).
func PairSecret(q pair.QR) Secret {
	return Secret{Kind: KindPair, SID: q.SID, Password: slices.Clone(q.Secret[:]), Form: FormQR}
}

// At is where a share's code puts it: the relay id and the number of
// relay digits the code is written with (relaylist.List.Number; the
// reserved relaylist.Nines id at a relay on no list). A share's open
// records it and a claim names the one it assumed: the relay spends a
// share's single attempt only on a claim naming its open's At, so a code
// split the wrong way (a change of code_relay_digits, a receiver pointed
// at one relay) is answered ErrUsedOrWrong and leaves the share claimable
// (spec/CodeJoin.tla OnlyMatchingSpends). The zero At is the wire before
// it: it matches only a share opened without one.
type At struct {
	Relay  int `json:"relay,omitempty"`  // relaylist.Relay.ID, or relaylist.Nines(Digits)
	Digits int `json:"digits,omitempty"` // relaylist.List.CodeRelayDigits as the code was written
}

// valid is the zero At or a relay id that fits Digits digits.
func (a At) valid() bool {
	if a == (At{}) {
		return true
	}
	return a.Digits >= 1 && a.Digits <= relaylist.MaxCodeRelayDigits && a.Relay >= 1 && len(strconv.Itoa(a.Relay)) <= a.Digits
}
