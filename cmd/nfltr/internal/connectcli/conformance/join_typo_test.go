// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// typo is one single-character substitution of a machine code: class
// names the part it lands in and whether the changed bytes keep that
// part's shape (kept: a hex digit stays a hex digit, a base64url
// character one, ...) or break it.
type typo struct{ class, code string }

// joinTypos is one typo per class of good (nfltr machines add's code):
// for each part of each line (the relay's code, address, proxy and pin;
// the root and recovery fingerprints' hex; the token's organisation id,
// key and name; the checksum when the code carries one) a substitution of
// a base64url character whose 6 bits fall inside that part, once keeping
// its shape and once breaking it; and the prefix and a line's key.
func joinTypos(t *testing.T, good string) []typo {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	enc := strings.TrimPrefix(good, orgcli.MachineCodePrefix)
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || enc == good {
		t.Fatalf("not a machine code: %q", good)
	}
	type part struct {
		name string
		a, b int // the part's bytes in raw
		ok   func(byte) bool
	}
	hex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
	b64 := func(c byte) bool { return strings.IndexByte(alphabet, c) >= 0 }
	text := func(c byte) bool { return c > ' ' && c < 0x7f }
	var parts []part
	off := 0
	for l := range strings.SplitSeq(string(raw), "\n") {
		k, v, _ := strings.Cut(l, " ")
		at := off + len(k) + 1
		switch k {
		case "root", "recovery":
			h := strings.TrimPrefix(v, "sha256:")
			parts = append(parts, part{k + "-fingerprint", at + len(v) - len(h), at + len(v), hex})
		case "token":
			if f := strings.SplitN(v, ".", 4); len(f) == 4 { // orgcli's code: <prefix>.<org id>.<key>.<name>
				o := at + len(f[0]) + 1
				parts = append(parts, part{"token-org-id", o, o + len(f[1]), b64})
				o += len(f[1]) + 1
				parts = append(parts, part{"token-key", o, o + len(f[2]), b64})
				o += len(f[2]) + 1
				parts = append(parts, part{"token-name", o, o + len(f[3]), b64})
			} else {
				parts = append(parts, part{"token", at, at + len(v), b64})
			}
			parts = append(parts, part{"token-line-key", off, off + len(k), b64})
		case "sum":
			parts = append(parts, part{"checksum", at, at + len(v), hex})
		case "code", "relay", "proxy", "pin":
			parts = append(parts, part{"relay-" + k, at, at + len(v), text})
		}
		off += len(l) + 1
	}
	out := []typo{{"prefix", strings.Replace(good, "-v1.", "-v2.", 1)}}
	for _, p := range parts {
		var kept, broken string
		// a character whose 6 bits are all inside the part, from its middle
		var cands []int
		for i := range enc {
			if 6*i >= 8*p.a && 6*i+6 <= 8*p.b {
				cands = append(cands, i)
			}
		}
		if len(cands) == 0 {
			t.Fatalf("part %s has no character of its own", p.name)
		}
		i := cands[len(cands)/2]
		for _, c := range []byte(alphabet) {
			if c == enc[i] {
				continue
			}
			e := enc[:i] + string(c) + enc[i+1:]
			r, err := base64.RawURLEncoding.DecodeString(e)
			if err != nil {
				continue
			}
			shape := true
			for j := p.a; j < p.b; j++ {
				if r[j] != raw[j] && !p.ok(r[j]) {
					shape = false
				}
			}
			if shape && kept == "" {
				kept = orgcli.MachineCodePrefix + e
			}
			if !shape && broken == "" {
				broken = orgcli.MachineCodePrefix + e
			}
		}
		for _, x := range []typo{{p.name + "/kept", kept}, {p.name + "/broken", broken}} {
			if x.code != "" {
				out = append(out, x)
			}
		}
	}
	return out
}

// TestJoinTypoEnrolsNothing: nfltr join with a machine code of nfltr
// machines add that has a one-character typo, in any part (joinTypos),
// enrols nothing: no relay machine, no organisation machine, and spends
// neither the relay's code nor the organisation's token, so the code
// without the typo still joins afterwards. Real nfltr processes against
// the released nfltr-relay; laptop serves the issuer (its daemon).
func TestJoinTypoEnrolsNothing(t *testing.T) {
	t.Parallel() // its own relay, machines and ports
	o := orgRig{t: t, r: startRelay(t)}
	laptop := filepath.Join(t.TempDir(), "nfltr.json")
	o.login(laptop, "laptop")
	box := filepath.Join(t.TempDir(), "nfltr.json")
	boxID := o.login(box, "box")
	rootFP, recFP, laptopCode := pastOrg(t, filepath.Join(filepath.Dir(laptop), "org"), orgmachine.Dir(filepath.Dir(box)), "box", boxID, time.Now(), "ops")
	issuerLog, _ := o.daemon("issuer", laptop)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		out, err := o.cmd(laptop, laptopCode, "nfltr", "org", "join", "--root", rootFP, "--recovery", recFP, "--token-file", "-").CombinedOutput()
		if err == nil {
			break
		}
		if !strings.Contains(string(out), "the relay holds none yet") || time.Now().After(deadline) {
			t.Fatalf("nfltr org join: %v\n%s\nissuer: %s", err, out, readFile(issuerLog))
		}
	}
	// The released relay mints codes for its admin machine only: the
	// relay's half is nfltr-relay machines code's, as for the qa lab's phone.
	out, err := o.cmd(laptop, "", "nfltr", "machines", "add", "phone", "--group", "ops").Output()
	m, perr := orgcli.ParseMachineCode(out)
	if err != nil || perr != nil || m.Join == nil {
		t.Fatalf("nfltr machines add phone: %v %v\n%s", err, perr, out)
	}
	rc, err := exec.Command(nfltrtestbin.Relay(t), "machines", "code", "--data-dir", filepath.Join(o.r.dir, "relay"), "--name", "phone", "--account", "admin").Output()
	if err != nil {
		t.Fatalf("nfltr-relay machines code: %v", err)
	}
	m.Code = strings.TrimSpace(string(rc))
	if rm, err := orgcli.ParseMachineCode(rc); err == nil {
		m.Code = rm.Code
	}
	good := orgcli.FormatMachineCode(m)
	// join runs nfltr join with code on a new machine; it returns its
	// config and output.
	join := func(code string) (string, string, error) {
		phone := filepath.Join(t.TempDir(), "nfltr.json")
		out, err := o.cmd(phone, code+"\n", "nfltr", "join", "--code-file", "-").CombinedOutput()
		return phone, string(out), err
	}
	typos := joinTypos(t, good)
	for _, x := range typos {
		t.Logf("typo class %s", x.class)
		phone, out, err := join(x.code)
		if err == nil {
			t.Errorf("%s: nfltr join exited 0:\n%s", x.class, out)
		}
		if _, lerr := machinecert.Load(filepath.Dir(phone)); lerr == nil {
			t.Errorf("%s: the relay enrolled the machine:\n%s", x.class, out)
		}
		if _, serr := os.Stat(orgmachine.Dir(filepath.Dir(phone))); serr == nil {
			t.Errorf("%s: the machine holds organisation files:\n%s", x.class, out)
		}
	}
	phone, out2, err := join(good)
	if err != nil {
		t.Fatalf("the code without a typo, after %d typos: %v\n%s\nissuer: %s", len(typos), err, out2, readFile(issuerLog))
	}
	if _, err := orgmachine.Open(orgmachine.Dir(filepath.Dir(phone))); err != nil {
		t.Fatalf("the code without a typo did not join the organisation: %v\n%s", err, out2)
	}
}
