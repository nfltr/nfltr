// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// scopedCode is nfltr machines add's machine code for ask, made on the
// machine of e, and the scope as it was signed.
func scopedCode(t *testing.T, e env, ask CodeAsk, now time.Time) ([]byte, CodeMade) {
	t.Helper()
	bundle, made, ok, err := mintScoped(e, ask, now)
	if err != nil || !ok {
		t.Fatalf("machines add %s: ok %v, %v", ask.Name, ok, err)
	}
	return []byte(FormatMachineCode(MachineCode{Join: []byte(bundle)})), made
}

// joinCLI is nfltr join's organisation step on a new machine named self
// with code (its relay account's name; as is "": the name in the code's
// text), and that machine's env, what it printed, and its error.
func joinCLI(t *testing.T, h *harness, code []byte, self, as string) (env, string, error) {
	t.Helper()
	mc, err := ParseMachineCode(code)
	if err != nil {
		t.Fatal(err)
	}
	join := JoinAs(mc.Join, as)
	root, rec, tok, err := ParseJoinBundle(join)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	e := h.env
	e.dir = t.TempDir()
	e.stdin, e.stdout, e.stderr = strings.NewReader(tok), &out, &out
	e.self = func() (string, error) { return self, nil }
	e.now = h.clock
	err = cmdJoin([]string{"--root", root, "--recovery", rec, "--token-file", "-"}, e)
	return e, out.String(), err
}

// farLog is the member log of the issuer in far: its length and state.
func farLog(t *testing.T, far string) (int, *orglog.State) {
	t.Helper()
	s, err := orgissuer.Lock(far)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	return len(iss.MemberLog()), iss.MemberLogState()
}

func hasAll(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Fatalf("%s:\n got %q\nwant it to say %q", what, got, w)
		}
	}
}

// nfltr machines add NAME makes a code for that one name and one machine
// that names no power; nfltr join prints what the signed entry makes of
// the machine before it joins, and the machine holds no power after.
// CodeScope.tla ScopeOnly.
func TestMachinesAddNamesNoPowerByDefault(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, true)
	code, made := scopedCode(t, h.env, CodeAsk{Name: "web-3", Groups: "all"}, h.clock())
	if made.ID == "" || !slices.Equal(made.Groups, []string{"all"}) || len(made.May) != 0 || made.Uses != 1 || made.TTL != JoinBundleTTL || made.Wide() {
		t.Fatalf("made %+v, want one machine, group all, no power, 15 minutes, with the code's id", made)
	}
	_, st := farLog(t, far)
	codes := st.Codes()
	c := codes[len(codes)-1]
	if !slices.Equal(c.Names, []string{"web-3"}) || len(c.May) != 0 || c.Uses != 1 || !strings.HasPrefix(c.ID, made.ID) {
		t.Fatalf("the log's code entry %+v, want the one name web-3, no power, one use, id %s", c, made.ID)
	}
	_, out, err := joinCLI(t, h, code, "web-3", "")
	if err != nil {
		t.Fatalf("join: %v\n%s", err, out)
	}
	hasAll(t, "join's review", out, "The organisation's signed member log says of this code: this machine joins as web-3, a machine of the organisation's owner, in group all, with no admin powers: it uses and serves what the access rules allow.\n")
	if i, j := strings.Index(out, "signed member log says"), strings.Index(out, "enrolled as web-3"); i < 0 || j < i {
		t.Fatalf("the review comes before the join:\n%s", out)
	}
	_, st = farLog(t, far)
	for _, m := range st.Machines {
		if m.Machine == "web-3" && (len(m.May) != 0 || !strings.HasPrefix(m.Code, made.ID)) {
			t.Fatalf("web-3 in the log: may %v by code %s, want no power by code %s", m.May, m.Code, made.ID)
		}
	}
}

// A scope its maker does not hold is refused before anything is signed,
// naming the group or the power and the command that works; a machine
// whose code named no enrol adds no machine. CodeScope.tla NoWideCode.
func TestMachinesAddRefusesAScopeOutsideItsMakers(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhereIn(t, true, "web,db")
	// web-5: a machine in group web that may add machines, nothing else.
	code, _ := scopedCode(t, h.env, CodeAsk{Name: "web-5", Groups: "web", May: []string{orglog.MayEnrol}}, h.clock())
	e5, out, err := joinCLI(t, h, code, "web-5", "")
	if err != nil {
		t.Fatalf("join web-5: %v\n%s", err, out)
	}
	hasAll(t, "web-5's review", out, "in group web, and may add machines.\n")
	waitPublished(t, h, "web-5", true)
	// web-6: joined with a code of web-5's that named no power.
	code, _ = scopedCode(t, e5, CodeAsk{Name: "web-6", Groups: "web"}, h.clock())
	e6, out, err := joinCLI(t, h, code, "web-6", "")
	if err != nil {
		t.Fatalf("join web-6: %v\n%s", err, out)
	}
	waitPublished(t, h, "web-6", true)
	before, _ := farLog(t, far)
	asked := 0
	confirm := func(CodeMade) error { asked++; return nil }
	for _, c := range []struct {
		what string
		e    env
		ask  CodeAsk
		want []string
	}{
		{"a group its maker is not in", e5, CodeAsk{Name: "db-1", Groups: "db"}, []string{"this machine is not in group db itself (its groups: web)", "nfltr machines add db-1 --group web, or ask an admin of o-", "nothing was made"}},
		{"a power its maker does not hold", e5, CodeAsk{Name: "web-7", Groups: "web", May: []string{orglog.MayAdmin, orglog.MayEnrol}}, []string{"this machine holds no admin power itself (it may: enrol)", "nfltr machines add web-7 --may enrol, or ask an admin of o-", "nothing was made"}},
		{"a maker that may not enrol", e6, CodeAsk{Name: "web-8", Groups: "web"}, []string{"this machine adds no machine: the code it joined with named no enrol power", "ask an admin of o-", "-2*' --may admin,enrol, then here nfltr logout and nfltr login --machine ", "nothing was made"}},
	} {
		c.ask.Confirm = confirm
		_, _, ok, err := mintScoped(c.e, c.ask, h.clock())
		if err == nil || ok {
			t.Fatalf("%s: a code was made", c.what)
		}
		hasAll(t, c.what, err.Error(), c.want...)
	}
	if after, _ := farLog(t, far); after != before || asked != 0 {
		t.Fatalf("the log went from %d to %d entries and %d confirmations were asked: a refused scope signs nothing and asks nothing", before, after, asked)
	}
	for _, bad := range []struct {
		ask  CodeAsk
		want string
	}{
		{CodeAsk{Name: "Web_1"}, "nfltr machines add NAME"},
		{CodeAsk{Name: "web-9", May: []string{"root"}}, "nfltr machines add web-9 --may admin"},
		{CodeAsk{Name: "web-9", Uses: 1001}, "nfltr machines add web-9 --uses 1000"},
		{CodeAsk{Name: "web-9", TTL: 31 * 24 * time.Hour}, "nfltr machines add web-9 --ttl 720h0m0s"},
	} {
		_, _, _, err := mintScoped(e5, bad.ask, h.clock())
		if err == nil {
			t.Fatalf("%+v: a code was made", bad.ask)
		}
		hasAll(t, "a malformed scope", err.Error(), bad.want, "nothing was made")
	}
}

// nfltr machines revoke of another machine of the same person is refused,
// before anything is signed, on a machine whose code named no power to
// (naming the next command), and works where the code named manage-own.
// CodeScope.tla RemovesWithinCode.
func TestMachinesRevokeNeedsThePower(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, true)
	join := func(name string, may ...string) (env, string) {
		t.Helper()
		code, _ := scopedCode(t, h.env, CodeAsk{Name: name, Groups: "all", May: may}, h.clock())
		e, out, err := joinCLI(t, h, code, name, "")
		if err != nil {
			t.Fatalf("join %s: %v\n%s", name, err, out)
		}
		waitPublished(t, h, name, true)
		return e, out
	}
	ci, _ := join("ci-1", orglog.MayEnrol)
	laptop, out := join("laptop-2", orglog.MayManageOwn)
	hasAll(t, "laptop-2's review", out, "and may revoke its person's other machines.\n")
	before, _ := farLog(t, far)
	for _, name := range []string{"home-server", "laptop-2"} {
		revoked, _, err := revokeMachine(ci, "", name, h.clock())
		if err == nil || revoked != "" {
			t.Fatalf("ci-1, whose code named no manage-own, revoked %s", name)
		}
		hasAll(t, "ci-1's refusal", err.Error(), "this machine revokes no other machine: the code it joined with named no manage-own power (it may: enrol)",
			"run nfltr machines revoke "+name+" on another machine of yours that may, or ask an admin of o-", "nothing was changed")
	}
	if after, _ := farLog(t, far); after != before {
		t.Fatalf("the log went from %d to %d entries: a refused revoke signs nothing", before, after)
	}
	if revoked, held, err := revokeMachine(laptop, "", "ci-1", h.clock()); err != nil || !held || revoked != "ci-1" {
		t.Fatalf("laptop-2, whose code named manage-own, revokes ci-1: %q %v %v", revoked, held, err)
	}
	if _, st := farLog(t, far); hasMachine(st, "ci-1") || !hasMachine(st, "laptop-2") {
		t.Fatal("ci-1 is still in the member log, or laptop-2 is not")
	}
}

// Every refusal of a scope outside its maker's names the organisation's
// admins, whichever part is outside, and never where the issuer runs; an
// admin's own machine is not told to ask itself.
func TestCodeRefusalNamesTheAdmins(t *testing.T) {
	t.Parallel()
	st := &orglog.State{
		Persons: map[string]orglog.Person{"cy@example.com": {}},
		Admins:  map[string]orglog.Admin{"a1": {Key: "a1", Person: "ann@example.com"}, "a2": {Key: "a2", Person: "ann@example.com"}, "a3": {Key: "a3", Person: "bo@example.com"}},
		Machines: map[string]orglog.Machine{
			"m1": {Key: "m1", Person: "cy@example.com", Groups: []string{"web"}, May: []string{orglog.MayEnrol}, ByRoot: true},
			"m2": {Key: "m2", Person: "cy@example.com", Groups: []string{"web"}, ByRoot: true},
		},
	}
	const admins = "ask an admin of o-x: ann@example.com, bo@example.com; nothing was made"
	for _, c := range []struct {
		id  string
		ask CodeAsk
		gs  string
	}{
		{"m1", CodeAsk{Name: "db-1"}, "db"},
		{"m1", CodeAsk{Name: "web-2", May: []string{orglog.MayAdmin}}, "web"},
		{"m2", CodeAsk{Name: "web-3"}, "web"},
	} {
		err := outside(st, "o-x", c.id, c.ask, c.ask.scope("cy@example.com", []string{c.gs}))
		if err == nil || !strings.HasSuffix(err.Error(), admins) || strings.Contains(err.Error(), "issuer") {
			t.Fatalf("%s asks %+v in %s: %v, want it to end %q", c.id, c.ask, c.gs, err, admins)
		}
	}
	if err := outside(st, "o-x", "m1", CodeAsk{Name: "web-2"}, CodeAsk{Name: "web-2"}.scope("cy@example.com", []string{"web"})); err != nil {
		t.Fatalf("a member's code inside its own groups: %v", err)
	}
}

// The confirmation is asked with the scope after it was found inside the
// maker's, and before anything is signed: a no makes nothing.
func TestMachinesAddConfirmsBeforeSigning(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, true)
	before, _ := farLog(t, far)
	var saw CodeMade
	ask := CodeAsk{Name: "ci-*", Groups: "all", May: []string{orglog.MayEnrol}, Uses: 3, TTL: time.Hour, Confirm: func(m CodeMade) error { saw = m; return ErrNotConfirmed }}
	if _, _, ok, err := mintScoped(h.env, ask, h.clock()); !errors.Is(err, ErrNotConfirmed) || ok {
		t.Fatalf("a no at the confirmation: ok %v, %v", ok, err)
	}
	if saw.Name != "ci-*" || saw.Uses != 3 || saw.TTL != time.Hour || !slices.Equal(saw.May, []string{orglog.MayEnrol}) || !saw.Wide() {
		t.Fatalf("the confirmation saw %+v", saw)
	}
	if after, _ := farLog(t, far); after != before {
		t.Fatalf("the log went from %d to %d entries on a no", before, after)
	}
}

// A code for a name pattern and several machines: each machine asks for
// its own name; a name outside the pattern is refused before anything is
// signed, with the names that work; the count is the code's.
// CodeScope.tla ScopeOnly, UseBound.
func TestJoinWithACodeForSeveralMachines(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, true)
	code, made := scopedCode(t, h.env, CodeAsk{Name: "ci-*", Groups: "all", Uses: 2, TTL: time.Hour}, h.clock())
	if !made.Wide() {
		t.Fatalf("made %+v", made)
	}
	before, _ := farLog(t, far)
	_, out, err := joinCLI(t, h, code, "laptop-7", "")
	if err == nil {
		t.Fatalf("a machine named outside the code's names joined:\n%s", out)
	}
	hasAll(t, "a name outside the code's", err.Error(), "the code names ci-*, not laptop-7", "nfltr join --machine NAME", "nothing was changed")
	if after, _ := farLog(t, far); after != before {
		t.Fatalf("the log went from %d to %d entries on a refused name", before, after)
	}
	if _, out, err := joinCLI(t, h, code, "ci-1", ""); err != nil {
		t.Fatalf("ci-1 by its own name: %v\n%s", err, out)
	}
	_, out, err = joinCLI(t, h, code, "laptop-7", "ci-2") // nfltr join --machine ci-2
	if err != nil {
		t.Fatalf("ci-2 by --machine: %v\n%s", err, out)
	}
	hasAll(t, "ci-2's review", out, "this machine joins as ci-2,")
	waitPublished(t, h, "ci-2", true)
	_, _, err = joinCLI(t, h, code, "ci-3", "")
	if err == nil {
		t.Fatal("a third machine joined with a code for two")
	}
	hasAll(t, "a spent code", err.Error(), "this code was used", "enrolled its 2 of 2 machines", "nfltr machines add ci-3", "nothing was changed")
}

// nfltr machines codes lists the open codes; nfltr machines cancel ends
// one by its id with a signed entry, and says what to do next for a code
// unknown, cancelled, used, or another machine's. CodeScope.tla
// NoUseAfterStop, Listed.
func TestMachinesCodesAndCancelByID(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhereIn(t, true, "web,db")
	code, made := scopedCode(t, h.env, CodeAsk{Name: "web-3", Groups: "web"}, h.clock())
	rows, err := openCodes(h.env, h.clock())
	if err != nil || len(rows) != 1 {
		t.Fatalf("codes: %+v %v", rows, err)
	}
	if r := rows[0]; r.ID != made.ID || r.Maker != "home-server" || !slices.Equal(r.Names, []string{"web-3"}) || !slices.Equal(r.Groups, []string{"web"}) || len(r.May) != 0 || r.Left != 1 || !r.Expires.Equal(h.clock().Add(JoinBundleTTL).Truncate(time.Second)) {
		t.Fatalf("the open code %+v, want id %s by home-server for web-3 in web, no power, 1 left, ending in 15 minutes", r, made.ID)
	}
	if rows, _ := openCodes(h.env, h.clock().Add(JoinBundleTTL)); len(rows) != 0 {
		t.Fatalf("a code past its end is listed open: %+v", rows)
	}
	if _, err := cancelCode(h.env, "ffffffffffff", h.clock()); err == nil || !strings.Contains(err.Error(), "nfltr machines codes lists the open ones; nothing was changed") {
		t.Fatalf("an unknown id: %v", err)
	}
	if _, err := cancelCode(h.env, "", h.clock()); err == nil {
		t.Fatal("an empty id cancelled a code")
	}
	before, _ := farLog(t, far)
	done, err := cancelCode(h.env, made.ID, h.clock())
	if err != nil || done.ID != made.ID || !slices.Equal(done.Names, []string{"web-3"}) || len(done.Joined) != 0 {
		t.Fatalf("cancel: %+v %v", done, err)
	}
	after, st := farLog(t, far)
	if after != before+1 || st.Codes()[len(st.Codes())-1].Stopped != orglog.CodeCancelled {
		t.Fatalf("the log went from %d to %d entries, want one code-cancel entry and the code stopped", before, after)
	}
	for _, m := range st.Machines {
		if m.Machine == "web-3" {
			t.Fatal("cancel made a machine web-3: it redeems nothing")
		}
	}
	waitFor(t, "the issuer publishes the cancel", func() bool {
		rows, err := openCodes(h.env, h.clock())
		return err == nil && len(rows) == 0
	})
	_, out, err := joinCLI(t, h, code, "web-3", "")
	if err == nil {
		t.Fatalf("a cancelled code joined:\n%s", out)
	}
	hasAll(t, "a join with a cancelled code", err.Error(), "the code was cancelled", "nfltr machines add web-3", "nothing was changed")
	var already AlreadyCancelled
	if _, err := cancelCode(h.env, made.ID, h.clock()); !errors.As(err, &already) {
		t.Fatalf("cancel again: %v", err)
	}

	// A used code: cancel names the machine that joined and its removal.
	code, made = scopedCode(t, h.env, CodeAsk{Name: "web-4", Groups: "web", May: []string{orglog.MayEnrol}}, h.clock())
	e4, out, err := joinCLI(t, h, code, "web-4", "")
	if err != nil {
		t.Fatalf("join web-4: %v\n%s", err, out)
	}
	waitPublished(t, h, "web-4", true)
	if _, err := cancelCode(h.env, made.ID, h.clock()); !errors.Is(err, ErrCodeUsed) || !strings.Contains(err.Error(), "a machine joined with code "+made.ID+" (web-4). If that was not yours, remove it: nfltr machines revoke web-4") {
		t.Fatalf("cancel of a used code: %v", err)
	}
	// Another machine's code: only its maker or an admin cancels it.
	_, made = scopedCode(t, h.env, CodeAsk{Name: "web-9", Groups: "web"}, h.clock())
	before, _ = farLog(t, far)
	waitFor(t, "the issuer publishes the code", func() bool {
		rows, err := openCodes(e4, h.clock())
		return err == nil && len(rows) == 1
	})
	if _, err := cancelCode(e4, made.ID, h.clock()); err == nil || !strings.Contains(err.Error(), "only the machine that made code "+made.ID+" (home-server) or an admin's machine cancels it: run nfltr machines cancel "+made.ID+" there; nothing was changed") {
		t.Fatalf("cancel by another machine: %v", err)
	}
	if after, _ := farLog(t, far); after != before {
		t.Fatalf("the log went from %d to %d entries on a refused cancel", before, after)
	}
	// What the member log this machine holds says each machine joined by.
	sc := machineScopes(e4)
	if got := sc["web-4"]; got.Code != made4(t, far, "web-4") || !slices.Equal(got.May, []string{orglog.MayEnrol}) {
		t.Fatalf("web-4's scope %+v", got)
	}
	if machineScopes(env{dir: filepath.Join(t.TempDir(), "none")}) != nil {
		t.Fatal("a machine in no organisation has scopes")
	}
}

// made4 is the short id of the code the machine name joined by, from the
// issuer's log.
func made4(t *testing.T, far, name string) string {
	t.Helper()
	_, st := farLog(t, far)
	for _, m := range st.Machines {
		if m.Machine == name {
			return shortID(m.Code)
		}
	}
	t.Fatalf("no machine %s in the log", name)
	return ""
}

// A code past its end, and one whose maker was removed: nfltr join
// refuses each before anything is signed and names the next command.
// CodeScope.tla NoLateUse, NoUseAfterStop.
func TestJoinRefusalsNameTheNextCommand(t *testing.T) {
	//serial: adminElsewhere changes the working directory (t.Chdir)
	h, far := adminElsewhere(t, true)
	code, _ := scopedCode(t, h.env, CodeAsk{Name: "web-3", Groups: "all"}, h.clock())
	before, _ := farLog(t, far)
	h.setNow(h.clock().Add(JoinBundleTTL + time.Second))
	_, _, err := joinCLI(t, h, code, "web-3", "")
	if err == nil {
		t.Fatal("a code past its end joined")
	}
	hasAll(t, "a code past its end", err.Error(), "this code ended at ", "nfltr machines add web-3", "nothing was changed")
	if after, _ := farLog(t, far); after != before {
		t.Fatalf("the log went from %d to %d entries on an ended code", before, after)
	}
	for why, want := range map[string]string{
		orglog.CodeMakerGone: "this code enrols no machine any more",
		orglog.CodeOutgrown:  "this code enrols no machine any more",
		orglog.CodeSpent:     "this code was used",
		orglog.CodeCancelled: "nfltr machines cancel",
		orglog.CodeUnknown:   "holds no such code",
		orglog.CodeName:      "nfltr join --machine NAME",
	} {
		got := codeRefusal(&orglog.CodeError{Why: why}, "web-3").Error()
		hasAll(t, why, got, want, "nothing was changed")
		if why != orglog.CodeName {
			hasAll(t, why, got, "nfltr machines add web-3")
		}
	}
}

// TestJoinRefusesAnOldCode: a code from before codes named names, unused in
// the log of an organisation made then (its last entry, that code's redeem,
// left out): nfltr join refuses it before anything is signed and names the
// one command that makes a new one.
func TestJoinRefusesAnOldCode(t *testing.T) {
	t.Parallel()
	file, err := os.ReadFile("../../../../relay/client/orglog/testdata/old-org.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := orglog.SplitFile(file)
	redeem, err := orglog.Parse(lines[len(lines)-1])
	if err != nil || redeem.Op != orglog.OpRedeem {
		t.Fatalf("the old log ends in %v, %v, want a redeem", redeem, err)
	}
	l := orglog.New(redeem.Org)
	if err := l.Merge(lines[:len(lines)-1]...); err != nil {
		t.Fatal(err)
	}
	err = l.State().CheckRedeem(redeem.By, "web")
	if err == nil {
		t.Fatal("an unused old code enrols a machine")
	}
	got := codeRefusal(err, "web").Error()
	hasAll(t, "an old code", got, "an older nfltr made this code", "nfltr machines add NAME", "nfltr join", "nothing was changed")
	if strings.Count(got, "nfltr machines add") != 1 || strings.Contains(got, "holds no such code") {
		t.Fatalf("more than one way on: %s", got)
	}
}

// TestJoinAgainNamesAFreeName: the commands a machine of no power is given
// name a machine name no member holds, and both name the same one.
func TestJoinAgainNamesAFreeName(t *testing.T) {
	t.Parallel()
	st := &orglog.State{Machines: map[string]orglog.Machine{"a": {Machine: "vm"}, "b": {Machine: "vm-2"}}}
	got := joinAgain(st, "vm")
	if !strings.Contains(got, "nfltr machines add 'vm-3*' --may admin,enrol") || !strings.Contains(got, "nfltr login --machine vm-3 --join -") {
		t.Fatalf("%s", got)
	}
}
