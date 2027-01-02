// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agenthold"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/send/push"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// inboxServes is this process as the machine whose nfltr up serves grants
// behind a relay in memory, its inbox on.
func inboxServes(t *testing.T) *grantLab {
	t.Helper()
	inboxMachine(t, true)
	old := linkHost
	linkHost = hereRelay
	t.Cleanup(func() { linkHost = old })
	if code, _, errb := inboxRun("on", "--dir", filepath.Join(t.TempDir(), "in")); code != 0 {
		t.Fatal(errb)
	}
	release, err := agenthold.Hold(inboxRelay(), linksHold, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	b := &grantLab{t: t, relay: newRelayOfLinks(), s: grantsBeside(inboxLogPath()), log: inboxLogPath(), inbox: t.TempDir(), every: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	b.srv = &inboxd.GrantServer{S: b.s, Log: &inboxLog{path: b.log}, Inbox: func() string { return b.inbox }, Every: b.every, Listen: b.relay.listen}
	go func() { defer close(done); b.srv.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return b
}

func grantsJSON(t *testing.T) (gs []grantLine) {
	t.Helper()
	code, out, errb := inboxRun("grants", "--json")
	if code != 0 {
		t.Fatal(errb)
	}
	if err := json.Unmarshal([]byte(out), &gs); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return gs
}

func TestInboxLinkCommands(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	b := inboxServes(t)
	code, link, said := inboxRun("link", "Support", "--days", "3", "--max-transfer", "1GiB", "--space", "2GiB", "--senders", "2", "--relay-day", "1GiB")
	link = strings.TrimSpace(link)
	if code != 0 || !strings.HasPrefix(link, "https://ferry.nfltr.xyz/i#p1.nf1") || strings.Contains(said, link) || !strings.Contains(said, "nfltr inbox revoke g1") || !strings.Contains(said, "nfltr-send send") {
		t.Fatalf("exit %d, %d bytes\n%s", code, len(link), said)
	}
	gs := grantsJSON(t)
	if len(gs) != 1 || gs[0].ID != "g1" || gs[0].Name != "Support" || gs[0].State != "good" || gs[0].Transfer != 1<<30 || gs[0].Space != 2<<30 || gs[0].Senders != 2 || gs[0].RelayDay != 1<<30 ||
		gs[0].Expires.Sub(time.Now()) > 73*time.Hour {
		t.Fatalf("%+v", gs)
	}
	_, list, _ := inboxRun("grants")
	_, js, _ := inboxRun("grants", "--json")
	for _, s := range []string{list, js} {
		if strings.Contains(s, link[len(link)/2:]) || !strings.Contains(s, "Support") {
			t.Fatalf("the list:\n%s", s)
		}
	}
	a, err := push.ParseLinkInto(link)
	if err != nil {
		t.Fatal(err)
	}
	to := outsider{to: push.Grant{Address: a, Secret: []byte("one sender's")}}
	b.sent(to, fileOf(t, "log.txt", 1000))
	if _, list, _ := inboxRun(); !strings.Contains(list, "log.txt") || !strings.Contains(list, "Support") {
		t.Fatalf("what came is not listed with who sent it:\n%s", list)
	}
	b.sent(to, fileOf(t, "a\x1b[2Jb\nc", 10))
	if _, list, _ := inboxRun(); strings.Contains(list, "\x1b") || !strings.Contains(list, `a\x1b[2Jb\nc`) {
		t.Fatalf("a stranger's file name reaches the terminal as it is:\n%q", list)
	}
	if code, out, errb := inboxRun("revoke", "g1"); code != 0 || !strings.Contains(out, "Ended") || !strings.Contains(out, "nfltr inbox link") {
		t.Fatalf("revoke: exit %d %s%s", code, out, errb)
	}
	b.refused(to, fileOf(t, "more.txt", 1000), inboxd.RefusedRevoked)
	if code, out, _ := inboxRun("revoke", "g1"); code != 0 || !strings.Contains(out, "had ended already") {
		t.Fatalf("revoke again: exit %d %s", code, out)
	}
	if gs := grantsJSON(t); gs[0].State != inboxd.RefusedRevoked {
		t.Fatalf("%+v", gs)
	}
	if code, plain, errb := inboxRun("link", "--address"); code != 0 || !strings.HasPrefix(plain, "nf1") {
		t.Fatalf("link --address: exit %d %q %s", code, plain, errb)
	}
	if code, _, errb := inboxRun("revoke", "g9"); code != 1 || !strings.Contains(errb, "nfltr inbox grants") {
		t.Fatalf("revoke of none: exit %d %s", code, errb)
	}
}

func TestInboxLinkRefusals(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	for _, verb := range []string{"link", "pair", "grants"} {
		if code, _, help := inboxRun(verb, "-h"); code != 0 || !strings.Contains(help, "Examples:\n  nfltr inbox "+verb) {
			t.Errorf("%s -h: exit %d %s", verb, code, help)
		}
	}
	inboxMachine(t, true)
	for _, verb := range []string{"link", "pair"} {
		if code, out, errb := inboxRun(verb); code != 1 || out != "" || !strings.Contains(errb, "nfltr inbox on") {
			t.Errorf("%s with the inbox off: exit %d %q %s", verb, code, out, errb)
		}
	}
	if code, _, errb := inboxRun("on", "--dir", filepath.Join(t.TempDir(), "in")); code != 0 {
		t.Fatal(errb)
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{nil, "nfltr daemon"}, // nothing serves here
		{[]string{"--days", "0"}, "--days"},
		{[]string{"--senders", "0"}, "--senders"},
		{[]string{"--space", "1GB", "--max-transfer", "2GB"}, "more than --space"},
		{[]string{"--space", "lots"}, "want a size"},
		{[]string{"--space", "0"}, "want a size"},
		{[]string{strings.Repeat("x", 100)}, "the name"},
		{[]string{"a\x1b[2Jb"}, "the name"},
		{[]string{"two", "names"}, "in quotes"},
	} {
		for _, verb := range []string{"link", "pair"} {
			if code, out, errb := inboxRun(append([]string{verb}, c.args...)...); code != 1 || out != "" || !strings.Contains(errb, c.says) {
				t.Errorf("%s %q: exit %d, %q, %s", verb, c.args, code, out, errb)
			}
		}
	}
	if gs := grantsJSON(t); len(gs) != 0 {
		t.Fatalf("a refused command left %+v", gs)
	}
	if _, list, _ := inboxRun("grants"); !strings.Contains(list, "nfltr inbox link") || !strings.Contains(list, "nfltr inbox pair") {
		t.Fatalf("an empty list names no next step: %s", list)
	}
}

func TestInboxPairCommand(t *testing.T) {
	//serial: inboxMachine sets NFLTR_CONFIG and HOME for the process
	//realclock: the pairing's relay is a loopback server
	b := inboxServes(t)
	r := anonrelaytest.New(t, anonshare.Limits{Cap: 1 << 20, DayBytes: 1 << 20, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 20})
	c := &anonshare.Client{Base: r.URL, Dial: anonshare.DialUpgrade, HTTP: r.Client()}
	oo, oe, ot := openPair, enters, onTerminal
	t.Cleanup(func() { openPair, enters, onTerminal = oo, oe, ot })
	openPair = func(ctx context.Context) (anonshare.Opened, string, error) {
		o, err := c.Open(ctx, anonshare.KindPair, 0)
		return o, "share.test", err
	}
	onTerminal = func() bool { return false }
	if code, _, errb := inboxRun("pair"); code != 1 || !strings.Contains(errb, "in one") {
		t.Fatalf("no terminal: exit %d %s", code, errb)
	}
	onTerminal = func() bool { return true }
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// pair is one run of the command, a device reading its QR, the person's
	// answer yes.
	pair := func(yes bool, args ...string) (code int, said string, d inboxgrant.Door, terms inboxgrant.Terms, derr error) {
		enters = func() asker { return func(context.Context, string, io.Writer) (bool, error) { return yes, nil } }
		pr, pw := io.Pipe()
		read := make(chan struct{})
		go func() {
			defer close(read)
			buf := make([]byte, 4096)
			n, _ := pr.Read(buf)
			q, err := inboxgrant.ParseQR(strings.TrimSpace(string(buf[:n])))
			if err != nil {
				derr = err
				return
			}
			d, terms, derr = push.Read(t.Context(), c, q, inboxgrant.Device{Name: "Anna's phone", Key: pub}, func(inboxgrant.Door) {})
		}()
		var errb strings.Builder
		code = inboxCmd(append([]string{"pair"}, args...), pw, &errb)
		_ = pw.Close()
		<-read
		return code, errb.String(), d, terms, derr
	}
	if code, said, _, _, err := pair(false); code != 1 || !errors.Is(err, push.ErrNotPressed) || !strings.Contains(said, "not paired") || len(grantsJSON(t)) != 0 {
		t.Fatalf("not pressed: exit %d %v\n%s", code, err, said)
	}
	code, said, d, terms, err := pair(true, "--space", "1TB", "--days", "9")
	if err != nil || code != 0 || terms.Grant != "g1" || terms.Space != 1e12 || d.Name != machineName() || d.Name == "web-1" || !strings.Contains(said, "nfltr inbox revoke g1") {
		t.Fatalf("exit %d, %+v %+v %v\n%s", code, d, terms, err, said)
	}
	gs := grantsJSON(t)
	if len(gs) != 1 || gs[0].Holder != inboxd.HolderDevice || gs[0].Name != "Anna's phone" {
		t.Fatalf("%+v", gs)
	}
	a, err := push.ParseLinkInto(d.Address)
	if err != nil {
		t.Fatal(err)
	}
	b.sent(outsider{to: push.Grant{Address: a, Device: key, Secret: []byte("x")}}, fileOf(t, "scan.pdf", 1000))
	if code, out, _ := inboxRun("revoke", "g1"); code != 0 || !strings.Contains(out, "nfltr inbox pair") {
		t.Fatalf("revoke: exit %d %s", code, out)
	}
	b.refused(outsider{to: push.Grant{Address: a, Device: key, Secret: []byte("x")}}, fileOf(t, "two.pdf", 1000), inboxd.RefusedRevoked)
}

// Only an Enter given after the question is a yes: none that was typed or
// pasted before it, and no other key.
func TestEnterCountsAfterTheQuestion(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		before, after string
		over          bool // the terminal ends after that
		want          bool
	}{
		"Enter":                       {after: "\n", want: true},
		"Enter on Windows":            {after: "\r\n", want: true},
		"no":                          {after: "n\n"},
		"a space":                     {after: " \n"},
		"no, then Enter":              {after: "n\n\n"},
		"nothing":                     {},
		"the terminal ends":           {over: true},
		"Enter before":                {before: "\n"},
		"many before":                 {before: strings.Repeat("\n", 9000)},
		"a pasted text before":        {before: "one\n\ntwo\n"},
		"Enter before, the end after": {before: "\n", over: true},
		"Enter before and after":      {before: "\n", after: "\n", want: true},
		"no before, Enter after":      {before: "n\n", after: "\n", want: true},
		"half a line before":          {before: "n", after: "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r, w := io.Pipe()
				defer w.Close() //nolint:errcheck
				ask := entersOn(r)
				_, _ = io.WriteString(w, c.before)
				time.Sleep(time.Minute) //realclock: the bubble's clock: the phone reads the QR
				go func() {
					time.Sleep(time.Second) //realclock: the bubble's clock
					_, _ = io.WriteString(w, c.after)
					if c.over {
						_ = w.Close()
					}
				}()
				ctx, cancel := context.WithTimeout(t.Context(), push.PairWait)
				defer cancel()
				var said strings.Builder
				if yes, err := ask(ctx, "?", &said); err != nil || yes != c.want || said.String() != "?" {
					t.Errorf("%v, %v, asked %q; want %v", yes, err, said.String(), c.want)
				}
			})
		})
	}
}

// TestInboxLinkSaysWhatOpensIt: a browser is named only for a link that the
// page can use.
func TestInboxLinkSaysWhatOpensIt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		relay   string
		plain   bool
		browser string
	}{
		{"demo.nfltr.xyz", false, "open it in a browser"},
		{"nfltr.xyz", false, "open it in a browser"},
		{"relay.example.com", false, "a browser cannot: its relay is relay.example.com"},
		{"demo.nfltr.xyz", true, ""},
	} {
		said := sendsWith(c.relay, c.plain)
		if !strings.Contains(said, "nfltr-send send") || !strings.Contains(said, c.browser) || c.browser == "" && strings.Contains(said, "browser") {
			t.Errorf("%s, plain %v: %s", c.relay, c.plain, said)
		}
	}
}
