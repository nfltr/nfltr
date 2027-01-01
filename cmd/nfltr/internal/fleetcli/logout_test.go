// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// nfltr logout follows spec/identity Logout: an admin machine
// revokes itself unless it is the account's last admin machine (refused,
// naming the fix: OperatorRemains, mutant logout-last-operator); any
// other certificate is forgotten and stays enrolled; a relay that does not
// answer is refused (it cannot say which machines are admin). The command
// says what it removed.
func TestLogout(t *testing.T) {
	self := `{"id":"` + machinetest.MachineID + `","name":"box1","group":"default","admin":true}`
	cases := map[string]struct {
		list      string // the Fleet API's answer; "403" refuses a member's machine
		copy      bool   // the config was copied from another machine
		code      int
		revoked   bool
		forgotten bool
		say       []string
	}{
		"last admin": {list: `{"machines":[` + self + `,{"id":"m-b","name":"b","admin":false}]}`, code: 1,
			say: []string{"box1 is the account's last admin machine", "nfltr machines add", "nothing was removed"}},
		"another admin": {list: `{"machines":[` + self + `,{"id":"m-b","name":"b","admin":true}]}`, revoked: true, forgotten: true,
			say: []string{"revoked box1 (" + machinetest.MachineID + ")", "machine.key", "machine.json"}},
		"a member's machine": {list: "403", forgotten: true,
			say: []string{"stays enrolled until an admin revokes it", "nfltr machines revoke box1", "machine.key"}},
		"no longer admitted": {list: "401", forgotten: true,
			say: []string{"the relay no longer admits box1", "machine.key"}},
		"a copy of another admin": {list: `{"machines":[` + self + `,{"id":"m-b","name":"b","admin":true}]}`, copy: true, forgotten: true,
			say: []string{"copied from another machine", "box1 (" + machinetest.MachineID + ") stays enrolled there", "machine.key"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var deleted []string
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodDelete:
					deleted = append(deleted, r.URL.Path)
				case c.list == "403":
					http.Error(w, "admin_required: an admin's or the owner's machine", http.StatusForbidden)
				case c.list == "401":
					http.Error(w, "revoked", http.StatusUnauthorized)
				default:
					_, _ = w.Write([]byte(c.list))
				}
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
			srv.StartTLS()
			defer srv.Close()
			machinetest.Enrolled(t, "nfltr.xyz")
			t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
			org := filepath.Join(filepath.Dir(machinecli.CertPath()), "org", "machine")
			if err := os.MkdirAll(org, 0o700); err != nil {
				t.Fatal(err)
			}
			host := filepath.Join(filepath.Dir(machinecli.CertPath()), machinecli.HostFile) // the copy check's host id
			saved := machinecli.HostID()
			if c.copy {
				saved = "not-this-host"
			}
			if err := os.WriteFile(host, []byte(saved+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{"NFLTR_PROXY_URL": srv.URL}
			var out bytes.Buffer
			code := logoutRun(func(k string) string { return env[k] }, false, &out, &out)
			if code != c.code {
				t.Fatalf("exit %d, want %d:\n%s", code, c.code, &out)
			}
			if got := len(deleted) == 1 && deleted[0] == machinesPath+"/"+machinetest.MachineID; got != c.revoked {
				t.Fatalf("revoked %v (DELETEs %q), want %v", got, deleted, c.revoked)
			}
			for _, p := range []string{machinecli.CertPath(), machinecli.KeyPath(), org, host} {
				if _, err := os.Stat(p); os.IsNotExist(err) != c.forgotten {
					t.Fatalf("%s: %v, want forgotten %v", p, err, c.forgotten)
				}
			}
			for _, s := range c.say {
				if !strings.Contains(out.String(), s) {
					t.Errorf("output lacks %q:\n%s", s, &out)
				}
			}
		})
	}
}

// No certificate: nothing to remove, said so. A relay that does not
// answer: refused, nothing removed.
func TestLogoutNothingOrUnreachable(t *testing.T) {
	t.Setenv("NFLTR_CONFIG", filepath.Join(t.TempDir(), "nfltr.json"))
	machinecli.Forget()
	var out bytes.Buffer
	if code := logoutRun(func(string) string { return "" }, false, &out, &out); code != 0 || !strings.Contains(out.String(), "nothing to log out") {
		t.Fatalf("no certificate: exit %d %s", code, &out)
	}
	machinetest.Enrolled(t, "nfltr.xyz")
	out.Reset()
	env := map[string]string{"NFLTR_PROXY_URL": "https://127.0.0.1:1"}
	if code := logoutRun(func(k string) string { return env[k] }, false, &out, &out); code != 1 || !strings.Contains(out.String(), "nothing was removed") {
		t.Fatalf("unreachable: exit %d %s", code, &out)
	}
	if _, err := os.Stat(machinecli.CertPath()); err != nil {
		t.Fatalf("certificate removed although the relay did not answer: %v", err)
	}
}

// A logout interrupted while it forgets (the journey's interrupts story,
// logout/remove-*) leaves part of the machine's files: nfltr logout again
// removes the rest, with no relay to ask (it was asked, or the machine is
// out of it already).
func TestLogoutAgainAfterAnInterruptedForget(t *testing.T) {
	for k := 1; k < 4; k++ {
		t.Run(strconv.Itoa(k), func(t *testing.T) {
			machinetest.Enrolled(t, "nfltr.xyz")
			dir := filepath.Dir(machinecli.CertPath())
			if err := os.MkdirAll(filepath.Join(dir, "org", "machine"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, machinecli.HostFile), []byte(machinecli.HostID()+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			paths := forgetPaths(dir)
			for _, p := range paths[:k] { // removed before the interrupt
				if err := os.RemoveAll(p); err != nil {
					t.Fatal(err)
				}
			}
			machinecli.Forget()
			var out bytes.Buffer
			env := map[string]string{"NFLTR_PROXY_URL": "https://127.0.0.1:1"}
			if code := logoutRun(func(k string) string { return env[k] }, false, &out, &out); code != 0 || !strings.Contains(out.String(), "finishing a logout that was interrupted") {
				t.Fatalf("logout again: exit %d %s", code, &out)
			}
			for _, p := range paths {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("%s left: %v\n%s", p, err, &out)
				}
			}
		})
	}
}

// nfltr logout stops this machine's service (nfltr join installs it)
// before it removes the machine's files: its nfltr up wrote into
// org/machine while logout removed it ("directory not empty"), and ran on
// with no certificate after. A service that will not stop is refused
// before anything is removed, naming the command; logout again finishes.
func TestLogoutStopsTheServiceFirst(t *testing.T) {
	orig := logoutStopService
	t.Cleanup(func() { logoutStopService = orig })
	for _, fail := range []bool{false, true} {
		machinetest.Enrolled(t, "nfltr.xyz")
		dir := filepath.Dir(machinecli.CertPath())
		if err := os.MkdirAll(filepath.Join(dir, "org", "machine"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(machinecli.CertPath()); err != nil { // an interrupted logout: no relay to ask
			t.Fatal(err)
		}
		machinecli.Forget()
		stopped := false
		logoutStopService = func(io.Writer) error {
			if _, err := os.Lstat(filepath.Join(dir, "org", "machine")); err != nil {
				t.Errorf("the service was stopped after org/machine was removed: %v", err)
			}
			stopped = true
			if fail {
				return errors.New("launchctl bootout: refused")
			}
			return nil
		}
		var out bytes.Buffer
		code := logoutRun(func(string) string { return "" }, false, &out, &out)
		_, kept := os.Lstat(filepath.Join(dir, "org", "machine"))
		switch {
		case !stopped:
			t.Fatalf("fail %v: the service was not stopped\n%s", fail, &out)
		case fail && (code == 0 || kept != nil || !strings.Contains(out.String(), "nfltr daemon uninstall")):
			t.Fatalf("a service that would not stop: exit %d, org/machine kept %v\n%s", code, kept == nil, &out)
		case !fail && (code != 0 || kept == nil):
			t.Fatalf("logout: exit %d, org/machine kept %v\n%s", code, kept == nil, &out)
		}
	}
}

// loggingOut is a machine of an organisation whose certificate is already
// gone, so logout asks no relay: its config directory and org/machine,
// which holds a file, and a run of nfltr logout.
func loggingOut(t *testing.T) (dir, org string, logout func() (int, string)) {
	t.Helper()
	machinetest.Enrolled(t, "nfltr.xyz")
	dir = filepath.Dir(machinecli.CertPath())
	org = filepath.Join(dir, "org", "machine")
	if err := os.MkdirAll(org, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(org, "machine.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(machinecli.CertPath()); err != nil {
		t.Fatal(err)
	}
	machinecli.Forget()
	rename, removeAll := logoutRename, logoutRemoveAll
	t.Cleanup(func() { logoutRename, logoutRemoveAll = rename, removeAll })
	return dir, org, func() (int, string) {
		var out bytes.Buffer
		code := logoutRun(func(string) string { return "" }, false, &out, &out)
		return code, out.String()
	}
}

// orgLeft is what is left of the machine's membership under dir.
func orgLeft(t *testing.T, dir string) []string {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, "org", "machine*"))
	if err != nil {
		t.Fatal(err)
	}
	return left
}

// An nfltr serve, up or forward still running in a terminal writes into
// org/machine while logout removes it ("directory not empty"): logout
// removes all of it, exits 0, and what that process writes afterwards does
// not bring the directory back.
func TestLogoutWhileAProcessWrites(t *testing.T) {
	//serial: sets NFLTR_CONFIG and the package's logoutRename and logoutRemoveAll
	for name, into := range map[string]func(org, removing string) string{
		"by its path":               func(org, _ string) string { return org },
		"a file already on its way": func(_, removing string) string { return removing },
	} {
		t.Run(name, func(t *testing.T) {
			dir, org, logout := loggingOut(t)
			writes := 0
			write := func(d string) { // as the process's lock files: made in a directory that is there
				if os.WriteFile(filepath.Join(d, "krl.lock"), nil, 0o600) == nil {
					writes++
				}
			}
			tries := 0
			logoutRemoveAll = func(p string) error {
				if filepath.Dir(p) != filepath.Dir(org) {
					return os.RemoveAll(p)
				}
				if _, err := os.Lstat(p); err != nil {
					return nil // nothing an earlier logout left
				}
				if tries++; tries > 1 {
					return os.RemoveAll(p)
				}
				// os.RemoveAll's steps, the write between its last two.
				es, err := os.ReadDir(p)
				if err != nil {
					return err
				}
				for _, e := range es {
					if err := os.Remove(filepath.Join(p, e.Name())); err != nil {
						return err
					}
				}
				write(into(org, p))
				return os.Remove(p)
			}
			code, out := logout()
			if tries == 0 {
				t.Fatalf("org/machine was not removed:\n%s", out)
			}
			write(org)
			if left := orgLeft(t, dir); code != 0 || left != nil {
				t.Fatalf("logout: exit %d, left %q (%d writes landed)\n%s", code, left, writes, out)
			}
			if _, err := os.Lstat(machinecli.KeyPath()); !os.IsNotExist(err) {
				t.Fatalf("the machine key is left: %v\n%s", err, out)
			}
		})
	}
}

// A logout that cannot remove the membership keeps the machine key, so
// nfltr logout again finishes it: it went on, removed the key, and said
// "nothing to log out" the next time with the membership still there.
func TestLogoutThatFailsIsFinishedByTheNext(t *testing.T) {
	//serial: sets NFLTR_CONFIG and the package's logoutRename and logoutRemoveAll
	refused := errors.New("permission denied")
	for name, fail := range map[string]func(org string){
		"the move": func(org string) {
			logoutRename = func(from, to string) error { return refused }
		},
		"the removal": func(org string) {
			logoutRemoveAll = func(p string) error {
				if filepath.Dir(p) == filepath.Dir(org) {
					return refused
				}
				return os.RemoveAll(p)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, org, logout := loggingOut(t)
			rename, removeAll := logoutRename, logoutRemoveAll
			fail(org)
			code, out := logout()
			if _, err := os.Lstat(machinecli.KeyPath()); code != 1 || err != nil || !strings.Contains(out, "nfltr logout again") {
				t.Errorf("a removal that failed: exit %d, machine key %v\n%s", code, err, out)
			}
			logoutRename, logoutRemoveAll = rename, removeAll
			code, out = logout()
			if left := orgLeft(t, dir); code != 0 || left != nil {
				t.Fatalf("logout again: exit %d, left %q\n%s", code, left, out)
			}
			if _, err := os.Lstat(machinecli.KeyPath()); !os.IsNotExist(err) {
				t.Fatalf("logout again left the machine key: %v\n%s", err, out)
			}
		})
	}
}
