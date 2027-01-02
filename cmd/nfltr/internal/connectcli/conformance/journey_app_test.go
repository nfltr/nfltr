// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// signUp plays nfltr.xyz's /cli-signup for m's account at j's relay: it has
// the relay sign the request it is sent and redirects to the callback, as the
// site does once its person signed in.
func (j *journey) signUp(m *journeyMachine) string {
	j.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		csr, err := base64.RawURLEncoding.DecodeString(q.Get("csr"))
		if err != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		code, err := orgcli.ParseMachineCode(j.relayCode(m))
		if err != nil {
			j.t.Errorf("the relay's code: %v", err)
			return
		}
		body, _ := json.Marshal(map[string]any{"code": code.Code, "csr": csr})
		hc := &http.Client{Transport: relaytrust.Transport(j.r.pin)}
		resp, err := hc.Post("https://"+j.r.httpAddr()+machinecert.EnrolPath, "application/json", bytes.NewReader(body))
		if err != nil {
			j.t.Errorf("the relay enrols %s: %v", m.name, err)
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var cert machinecert.Cert
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || json.Unmarshal(b, &cert) != nil {
			j.t.Errorf("the relay enrols %s: %d %s", m.name, resp.StatusCode, b)
			http.Error(w, "refused", http.StatusBadGateway)
			return
		}
		back := url.Values{"state": {q.Get("state")}, "chain": {cert.Chain}, "machine_id": {cert.MachineID}, "name": {cert.Name}, "group": {cert.Group}}
		http.Redirect(w, r, q.Get("callback")+"?"+back.Encode(), http.StatusFound)
	}))
	j.t.Cleanup(srv.Close)
	return srv.URL + "/cli-signup"
}

// drive runs nfltr args on m as an app does: answer answers its questions, and
// an answer of false kills it there. It returns the last line.
func (j *journey) drive(m *journeyMachine, signup, stopAt string, answer func(steps.Line) (steps.Answer, bool), args ...string) (steps.Line, string) {
	j.t.Helper()
	j.record("app", m, "nfltr "+strings.Join(args, " "), stopAt)
	c := j.cmd(m, "", false, args...)
	c.Env = append(c.Env, "NFLTR_TEST_SIGNUP="+signup)
	if stopAt != "" {
		c.Env = append(c.Env, "NFLTR_TEST_STEP="+stopAt)
	}
	c.Stdin = nil
	in, err := c.StdinPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	errs, err := c.StderrPipe()
	if err != nil {
		j.t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		j.t.Fatal(err)
	}
	var said bytes.Buffer
	read := make(chan struct{})
	go func() { // the step it stops at is on stderr
		defer close(read)
		for s := bufio.NewScanner(errs); s.Scan(); {
			said.WriteString(s.Text() + "\n")
			if strings.HasSuffix(s.Text(), " pause") {
				_ = c.Process.Kill()
			}
		}
	}()
	var end steps.Line
	for d := json.NewDecoder(out); ; {
		var l steps.Line
		if d.Decode(&l) != nil {
			break
		}
		end = l
		if l.Ask == "" {
			continue
		}
		a, ok := answer(l)
		if !ok {
			_ = c.Process.Kill()
			continue
		}
		b, _ := json.Marshal(a)
		_, _ = in.Write(append(b, '\n'))
	}
	<-read
	_ = in.Close()
	_ = c.Wait()
	return end, said.String()
}

// TestJourneyApp is Ferryit for computers' way in, with real processes: the
// sign-in, then the organisation, killed at every step and run again, with a
// passphrase and with Touch ID. In the end the machine is in its organisation,
// its service serves it, and the recovery keys are off it.
func TestJourneyApp(t *testing.T) {
	t.Parallel()
	for _, touch := range []bool{false, true} {
		if touch && runtime.GOOS != "darwin" {
			continue // the test binary's fake Secure Enclave is a Mac's
		}
		t.Run(map[bool]string{false: "passphrase", true: "touch-id"}[touch], func(t *testing.T) {
			t.Parallel()
			j := newJourney(t)
			j.touchID = touch
			m := j.machine("mac", "")
			signup := j.signUp(m)
			none := func(l steps.Line) (steps.Answer, bool) { t.Errorf("asked %q", l.Ask); return steps.Answer{}, false }
			if end, errs := j.drive(m, signup, "", none, "login", "--json", "--timeout", "10s"); !end.Done {
				t.Fatalf("login: %+v\n%s", end, errs)
			}
			secrets := []string{journeyPass}
			later := func(l steps.Line) (steps.Answer, bool) {
				for _, k := range l.Keys {
					secrets = append(secrets, k.Words)
				}
				switch l.Ask {
				case steps.AskNewPassphrase, steps.AskPassphrase:
					if touch {
						t.Errorf("asked %q beside Touch ID", l.Ask)
					}
					return steps.Answer{Secret: journeyPass}, true
				case steps.AskRecovery:
					return steps.Answer{Later: true}, true
				}
				t.Errorf("asked %q", l.Ask)
				return steps.Answer{}, false
			}
			said := ""
			for _, at := range []string{"org-init/recovery-key", "org-init/issuer-key", "org-init/member-log", "org-init/join-self", "org-init/daemon"} {
				end, errs := j.drive(m, signup, at, later, "org", "init", "--json")
				if end.Done || !strings.Contains(errs, at+" pid") {
					t.Fatalf("not stopped at %s: %+v\n%s", at, end, errs)
				}
				said += errs
			}
			end, errs := j.drive(m, signup, "", later, "org", "init", "--json")
			if !end.Done || !end.Later {
				t.Fatalf("org init: %+v\n%s", end, errs)
			}
			said += errs
			j.waitIssuer(m)
			if _, err := os.Stat(recoveryKey(m)); err != nil {
				t.Fatalf("later: %v", err)
			}
			right := func(l steps.Line) (steps.Answer, bool) {
				if l.Ask != steps.AskRecovery || len(l.Keys) != 2 {
					t.Errorf("asked %q of %d keys", l.Ask, len(l.Keys))
				}
				var a steps.Answer
				for _, k := range l.Keys {
					var ws []string
					for _, at := range k.Check {
						ws = append(ws, strings.Fields(k.Words)[at-1])
					}
					a.Words = append(a.Words, ws)
				}
				return a, true
			}
			if end, errs = j.drive(m, signup, "org-init/recovery-checked", right, "org", "init", "--json"); end.Done {
				t.Fatalf("not stopped: %+v\n%s", end, errs)
			}
			if end, errs = j.drive(m, signup, "", none, "org", "init", "--json"); !end.Done || end.Later {
				t.Fatalf("the keys: %+v\n%s", end, errs)
			}
			for _, f := range []string{recoveryKey(m), recoveryKey(m) + ".2"} {
				if _, err := os.Stat(f); !os.IsNotExist(err) {
					t.Fatalf("%s is still here: %v", f, err)
				}
			}
			for _, s := range secrets {
				if strings.Contains(said+errs, s) {
					t.Fatal("a secret is on stderr")
				}
				if out, err := exec.Command("grep", "-rlF", "--", s, m.home).Output(); err == nil {
					t.Fatalf("a secret is in %s", out)
				}
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(m.config), "org", "machine")); err != nil {
				t.Fatal(err)
			}
		})
	}
}
