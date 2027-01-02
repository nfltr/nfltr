// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/send/xfer"
)

// linkTexts are m's link as nfltr cp --link prints it, and as its address.
func linkTexts(t *testing.T, a capaddr.Address) (web, plain string) {
	t.Helper()
	web, err := capaddr.Link(capaddr.LinkGet, a)
	must(t, err)
	plain, err = capaddr.Format(a)
	must(t, err)
	return web, plain
}

// linkRun runs nfltr receive args with in typed (tty) or piped.
func linkRun(t *testing.T, in string, tty bool, args ...string) (int, *tterm) {
	t.Helper()
	tm := newTerm(t, in, tty)
	return receiveCmd(args, tm.io), tm
}

// nfltr receive with nothing after it takes a link that is pasted or piped, in
// the form a browser opens and as the plain address, shows what it offers and
// from where, and receives into --to after Accept.
func TestReceiveTakesALink(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		web, plain := linkTexts(t, m.l.Address())
		for name, c := range map[string]struct {
			in   string
			tty  bool
			args []string
		}{
			"pasted":            {web + "\ny\n", true, nil},
			"piped":             {"  " + web, false, []string{"--yes", "--relay-only"}},
			"the plain address": {plain + "\n", false, []string{"--yes"}},
		} {
			to := t.TempDir()
			code, tm := linkRun(t, c.in, c.tty, append(c.args, "--to", to)...)
			out := tm.out.String()
			if code != 0 || !strings.Contains(out, "at the machine nas, offers photos") || !strings.Contains(out, "Received 2 files") || strings.Contains(out, "Accept") != c.tty || strings.Contains(out, "one device") {
				t.Fatalf("%s: exit %d\n%s%s", name, code, out, tm.err)
			}
			if strings.Contains(out+tm.err.String(), plain[10:]) {
				t.Fatalf("%s: the link is repeated:\n%s%s", name, out, tm.err)
			}
			same(t, m.path, filepath.Join(to, "photos"))
		}
		to := t.TempDir()
		if code, tm := linkRun(t, web+"\nn\n", true, "--to", to); code == 0 || !strings.Contains(tm.err.String(), "nothing was received") || len(names(t, to)) != 0 {
			t.Fatalf("declined: exit %d\n%s", code, tm.err)
		}
	})
}

// A link for one device says so before Accept, and nfltr receive claims it
// with this device's own claim, the same at the next try; declined, it claims
// nothing.
func TestReceiveLinkForOneDevice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		m.src.Manifest.Once = true
		var claims []string
		m.asking = func(c string) *xfer.Refusal { m.mu.Lock(); defer m.mu.Unlock(); claims = append(claims, c); return nil }
		web, _ := linkTexts(t, m.l.Address())
		if code, tm := linkRun(t, web+"\nn\n", true, "--to", t.TempDir()); code == 0 || !strings.Contains(tm.out.String(), "It is for one device") || !strings.Contains(tm.err.String(), "the link is as good as before") {
			t.Fatalf("declined: exit %d\n%s%s", code, tm.out, tm.err)
		}
		synctest.Wait()
		m.set(func() {
			if len(claims) != 0 {
				t.Errorf("a declined link was claimed: %d", len(claims))
			}
		})
		for range 2 {
			if code, tm := linkRun(t, web, false, "--yes", "--to", t.TempDir()); code != 0 {
				t.Fatalf("exit %d\n%s", code, tm.err)
			}
		}
		m.set(func() {
			for _, c := range claims {
				if len(c) != 64 || c != claims[0] {
					t.Errorf("claims %q, want one and the same", claims)
				}
			}
		})
	})
}

// What cannot work is said before the link is asked, and no refusal repeats
// the link: it is a secret for days.
func TestReceiveLinkRefusals(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		web, plain := linkTexts(t, m.l.Address())
		put, err := capaddr.Link(capaddr.LinkPut, m.l.Address())
		must(t, err)
		to := t.TempDir()
		missing := filepath.Join(to, "missing")
		for name, c := range map[string]struct {
			in   string
			args []string
			code int
			want string
		}{
			"on the command line":         {"", []string{web}, 1, "run nfltr receive with nothing after it, then paste the link"},
			"its address on the line":     {"", []string{plain}, 1, "run nfltr receive with nothing after it, then paste the link"},
			"no terminal":                 {web, []string{"--to", to}, 1, "add --yes"},
			"no such directory":           {web, []string{"--to", missing, "--yes"}, 1, "mkdir -p " + missing},
			"another relay":               {web, []string{"--to", to, "--yes", "--relay", "relay.test"}, 1, "leave --relay out"},
			"nothing pasted":              {"", nil, 2, "nfltr receive <code|link>"},
			"cut":                         {web[:len(web)-9], []string{"--to", to, "--yes"}, 1, "copy it again"},
			"its address cut":             {plain[:len(plain)-9], []string{"--to", to, "--yes"}, 1, "copy it again"},
			"a newer link":                {strings.Replace(web, "#g1.", "#g2.", 1), []string{"--to", to, "--yes"}, 1, "nfltr update"},
			"one that sends to a machine": {put, []string{"--to", to, "--yes"}, 1, "open it in a browser, or run nfltr-send send"},
		} {
			code, tm := linkRun(t, c.in, false, c.args...)
			if said := tm.out.String() + tm.err.String(); code != c.code || !strings.Contains(said, c.want) || strings.Contains(said, plain[10:40]) {
				t.Errorf("%s: exit %d, want %d and %q\n%s", name, code, c.code, c.want, said)
			}
		}
		if n := m.opened(); n != 0 {
			t.Errorf("the machine was asked %d times", n)
		}
	})
}

// A link that gives nothing, or not everything, says why and what to do.
func TestReceiveLinkFailures(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := newLinkMachine(t)
		web, _ := linkTexts(t, m.l.Address())
		run := func(name string, want ...string) {
			t.Helper()
			code, tm := linkRun(t, web, false, "--to", t.TempDir(), "--yes")
			if code == 0 || strings.Contains(tm.out.String(), "Received") {
				t.Errorf("%s: exit %d\n%s", name, code, tm.out)
			}
			for _, w := range want {
				if !strings.Contains(tm.err.String(), w) {
					t.Errorf("%s: %q lacks %q", name, tm.err, w)
				}
			}
		}
		m.set(func() {
			m.refuse = &xfer.Refusal{Word: "revoked", Message: "this link was ended by the owner of the machine"}
		})
		run("ended", "this link was ended by the owner")
		m.set(func() { m.refuse = nil })
		m.off()
		run("off", "is off or offline now", "Try again later")
	})
	for name, c := range map[string]struct {
		err  error
		want []string
	}{
		"a name exists": {ErrExists{"report.pdf", "/d"}, []string{"report.pdf already exists in /d", "--to DIR"}},
		"a full disk":   {ErrStoppedSave{&xfer.StoppedCommitError{Err: errors.New("no space")}, "/d"}, []string{"not every file could be saved in /d", "receive the same link again"}},
		"kept":          {ErrKept{Err: ErrLinkNotServed, Bytes: 3 << 20}, []string{"3.1 MB received are kept", "the same link goes on from there"}},
		"kept, and the link over": {ErrKept{Err: ErrLinkRefused{Word: "expired", Message: "this link has expired"}, Bytes: 3 << 20},
			[]string{"this link has expired", "3.1 MB received are kept", "a new link to the same files goes on from there"}},
	} {
		said := linkRecvErr(t.Context(), c.err).Error()
		for _, w := range c.want {
			if !strings.Contains(said, w) {
				t.Errorf("%s: %q lacks %q", name, said, w)
			}
		}
	}
}
