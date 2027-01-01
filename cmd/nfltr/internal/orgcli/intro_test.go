// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func qrText(org, nonce string, end time.Time) string {
	return fmt.Sprintf("%sorg=%s&fp=ab12+cd34+ef56+0789&n=%s&exp=%d&relay=127.0.0.1.nip.io", introPrefix, org, nonce, end.Unix())
}

// A QR's text is read, or refused with the step that fixes it, before
// anything is sent.
func TestParseIntro(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n := "AAAAAAAAAAAAAAAAAAAAAA"
	in, err := parseIntro(" "+qrText("o1", n, now.Add(15*time.Minute))+"\n", now)
	if err != nil || in.Org != "o1" || in.Nonce != n || in.FP != "ab12 cd34 ef56 0789" || in.Relay != "127.0.0.1.nip.io" {
		t.Fatalf("parseIntro: %+v %v", in, err)
	}
	for what, c := range map[string]struct{ qr, want string }{
		"no QR":          {"https://example.com", "scan the QR the approver's phone shows"},
		"a short nonce":  {qrText("o1", "AAAA", now.Add(time.Minute)), "scan the QR the approver's phone shows"},
		"a missing part": {strings.Replace(qrText("o1", n, now.Add(time.Minute)), "&relay=127.0.0.1.nip.io", "", 1), "scan the QR the approver's phone shows"},
		"an extra part":  {qrText("o1", n, now.Add(time.Minute)) + "&key=secret", "scan the QR the approver's phone shows"},
		"ended":          {qrText("o1", n, now), "ask the approver to show a new one"},
	} {
		if _, err := parseIntro(c.qr, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}
}

// nfltr access request --qr (connect by QR, spec/phoneapprove
// IntroOnce): the request bob's key signs carries the QR's nonce, as the
// approver's phone reads it; a second request with the same QR is refused
// by the issuer; a QR of another organisation, an ended one and --qr
// with --org are refused before anything is sent. Each refusal names the
// next step.
func TestAccessRequestIntro(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	h.accessOK("approvers", "web-1/web", "alice@example.com")
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	m, err := orgmachine.Open(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	n := "QRQRQRQRQRQRQRQRQRQRQR"
	qr := qrText(m.OrgID(), n, time.Now().Add(15*time.Minute))

	code, out, errs := bob.access("request", "web-1/web", "--for", "1h", "--qr", qr)
	if code != 0 || !strings.Contains(out, "introduced by the QR of approver key ab12 cd34 ef56 0789; they approve it on their phone") {
		t.Fatalf("request --qr: %d %q %s", code, out, errs)
	}
	id := requestID.FindStringSubmatch(out)[1]
	var carried orgpki.GrantAct
	waitFor(t, "alice's machine lists the request with its nonce", func() bool {
		_, out, _ := alice.access("grants", "--json")
		var st struct {
			Requests []orgpki.StatusGrantRequest `json:"requests"`
		}
		if json.Unmarshal([]byte(out), &st) != nil {
			return false
		}
		for _, r := range st.Requests {
			var sa orgpki.GrantRequest
			if r.ID == id && json.Unmarshal([]byte(r.Req), &sa) == nil && json.Unmarshal(sa.Body, &carried) == nil {
				return true
			}
		}
		return false
	})
	if carried.Intro != n {
		t.Fatalf("the signed request carries intro %q, want %q", carried.Intro, n)
	}

	for what, c := range map[string]struct {
		args []string
		want string
	}{
		"the QR again":     {[]string{"--qr", qr}, "a QR works once): ask the approver to show a new one"},
		"another org's QR": {[]string{"--qr", qrText("o-other", "BBBBBBBBBBBBBBBBBBBBBB", time.Now().Add(time.Minute))}, "--org o-other"},
		"an ended QR":      {[]string{"--qr", qrText(m.OrgID(), "CCCCCCCCCCCCCCCCCCCCCC", time.Now().Add(-time.Minute))}, "ask the approver to show a new one"},
		"--qr with --org":  {[]string{"--qr", qr, "--org", m.OrgID()}, "drop --org, --group and the invite, or drop --qr"},
	} {
		code, _, errs := bob.access(append([]string{"request", "web-1/web", "--for", "1h"}, c.args...)...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: %d %s, want %q", what, code, errs, c.want)
		}
	}
}
