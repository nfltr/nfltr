// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// TestCertsSeamless (make smoke-test-certs-seamless): users
// never deal with certificates.
// Real nfltr and nfltr-relay processes; a machine "off past its
// certificate's life" is one whose certificate the relay's own machine CA
// re-signs with the same key and id but a NotAfter in the past (age): the
// relay has no lifetime setting (security.MachineCertTTL is a constant),
// and this is what the relay sees of a machine that slept through it. Each
// row runs only what the user runs anyway (nfltr up, nfltr pipe) and
// asserts the bytes flow and the certificate renewed: no user command.
func TestCertsSeamless(t *testing.T) {
	t.Parallel() // its own relays, agents and ports
	r := startRelay(t)
	svc := serve(t, echo)

	t.Run("agent off past its life serves again", func(t *testing.T) {
		agent := r.machineEnv(t, "agent1")
		age(t, r, agent, 30*time.Minute)
		r.on(agent).startAgent(t, "agent1", map[string]int{"echo": svc.port()})
		roundTrip(t, r, "agent1/echo")
		renewed(t, agent)
	})
	t.Run("client off past its life renews on next use", func(t *testing.T) {
		r.startAgent(t, "home2", map[string]int{"echo": svc.port()})
		client := r.machineEnv(t, "client2")
		age(t, r, client, 30*time.Minute)
		roundTrip(t, r.on(client), "home2/echo")
		renewed(t, client)
	})
	t.Run("two processes renew one machine at once", func(t *testing.T) {
		r.startAgent(t, "home8", map[string]int{"echo": svc.port()})
		client := r.machineEnv(t, "client8")
		age(t, r, client, 30*time.Minute)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { roundTrip(t, r.on(client), "home8/echo") })
		}
		wg.Wait()
		renewed(t, client) // LoadPair: the key and the certificate are one pair
	})
	t.Run("status wording", func(t *testing.T) {
		m := r.machineEnv(t, "status9")
		for _, c := range []struct {
			past time.Duration
			want string
		}{
			{-time.Hour, "valid, renews by itself"},
			{30 * time.Minute, "expired, renews by itself the next time nfltr connects"},
			// The fix line is this relay's (a relay of your own: set-relay
			// with a code; it said login).
			{91 * 24 * time.Hour, "expired more than 90 days ago: sign in again (fix, below))\nproblem    this machine was off for more than 90 days"},
		} {
			age(t, r, m, c.past)
			st := r.on(m).nfltr("status")
			st.Env = append(st.Env, "NFLTR_PROXY_URL=https://"+r.httpAddr())
			out, _ := st.CombinedOutput()
			if !strings.Contains(string(out), c.want) {
				t.Errorf("certificate %s past its life: nfltr status lacks %q\n%s", c.past, c.want, out)
			}
			if lapsed := c.past > 90*24*time.Hour; lapsed != strings.Contains(string(out), "fix        nfltr login --relay") || strings.Count(string(out), "nfltr login") != strings.Count(string(out), "nfltr login --relay") {
				t.Errorf("certificate %s past its life: nfltr status's fix is not this relay's login --relay (only past the grace)\n%s", c.past, out)
			}
		}
	})
	// Past the grace the one user action is left: sign in again. The
	// refusal ends the command (exit 2 auth; an agent exits, it does not
	// retry forever) in one plain message naming the relay in use's
	// sign-in command once, with no "certificate" (plainRefusal: relay client/nfnet ErrMachineRefused and machinecred's
	// refusal, nfltr connectcli explain and machinecli.For add EnrolFix).
	t.Run("past the 90-day grace the refusal ends the command", func(t *testing.T) {
		r.startAgent(t, "home9", map[string]int{"echo": svc.port()})
		m := r.machineEnv(t, "lapsed9")
		age(t, r, m, 91*24*time.Hour)
		cmd := r.on(m).dial("home9/echo")
		cmd.Stdin = strings.NewReader("x")
		p := startProc(t, "dial lapsed", cmd)
		if code := p.exitCode(t, 30*time.Second); code != 2 {
			t.Fatalf("dial from a machine off for 91 days: exit %d, want 2 (auth)\n%s", code, p.output())
		}
		plainRefusal(t, "dial", p.output())
		a := startProc(t, "agent lapsed", r.on(m).nfltr("up", "-c", writeFile(t, t.TempDir(), "agent.yaml",
			"agent: lapsed9\nservices:\n  echo: { tcp: "+strconv.Itoa(svc.port())+" }\n"), "--server", "127.0.0.1:"+strconv.Itoa(r.port), "--http-addr", "https://"+r.httpAddr()))
		if code := a.exitCode(t, 2*time.Minute); code == 0 {
			t.Fatalf("agent of a machine off for 91 days: exit 0, want a failure\n%s", tail(a.output(), 20))
		}
		plainRefusal(t, "nfltr up", a.output())
	})

	t.Run("relay down past the machines' life", func(t *testing.T) {
		h := startHeldRelay(t)
		hsvc := serve(t, echo)
		agent := h.machineEnv(t, "agent3")
		client := h.machineEnv(t, "client3")
		h.proc.kill() // the outage
		age(t, h, agent, 30*time.Minute)
		age(t, h, client, 30*time.Minute)
		a := startProc(t, "agent agent3", h.on(agent).nfltr("up", "-c", writeFile(t, t.TempDir(), "agent.yaml",
			"agent: agent3\nservices:\n  echo: { tcp: "+strconv.Itoa(hsvc.port())+" }\n"), "--server", "127.0.0.1:"+strconv.Itoa(h.port), "--http-addr", "https://"+h.httpAddr()))
		time.Sleep(3 * time.Second) // it retries through the outage, it does not exit
		select {
		case <-a.done:
			t.Fatalf("the agent exited while the relay was down\n%s", tail(a.output(), 30))
		default:
		}
		h.start(t) // back
		a.waitFor(t, 3*time.Minute, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "agent3/") })
		roundTrip(t, h.on(client), "agent3/echo")
		renewed(t, agent)
		renewed(t, client)
	})
}

// machineEnv enrols relay machine name (admin's account) with a config of
// its own and returns the env naming it.
func (r *relay) machineEnv(t *testing.T, name string) []string {
	t.Helper()
	return r.enrol(t, filepath.Join(t.TempDir(), "config.yaml"), name, "admin")
}

// on is r for the processes of the machine env names.
func (r *relay) on(env []string) *relay {
	c := *r
	c.extra = append(slices.Clone(r.extra), env...)
	return &c
}

// age re-signs the machine's certificate with the relay's machine CA
// (machinetest.Age).
func age(t *testing.T, r *relay, env []string, past time.Duration) {
	t.Helper()
	caDir := filepath.Join(r.dir, "relay", "machine-ca")
	machinetest.Age(t, filepath.Dir(strings.TrimPrefix(env[0], "NFLTR_CONFIG=")), filepath.Join(caDir, "ca.pem"), filepath.Join(caDir, "ca.key"), past)
}

// renewed wants the machine's pair whole and its certificate valid for
// most of a new life.
func renewed(t *testing.T, env []string) {
	t.Helper()
	dir := filepath.Dir(strings.TrimPrefix(env[0], "NFLTR_CONFIG="))
	s, _, err := machinecert.LoadPair(dir)
	if err != nil {
		t.Fatalf("machine pair: %v", err)
	}
	if left := time.Until(s.NotAfter); left < 12*time.Hour {
		t.Fatalf("certificate not renewed: %s left", left)
	}
}

// roundTrip dials target through r and wants its echo.
func roundTrip(t *testing.T, r *relay, target string) {
	t.Helper()
	cmd := r.dial(target)
	cmd.Stdin = strings.NewReader("hello")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || stdout.String() != "hello" {
		t.Errorf("dial %s: %v, stdout %q\n%s", target, err, stdout.String(), stderr.String())
	}
}

// plainRefusal fails unless out is the one plain message past the grace:
// the sign-in command named once, and no refusal line (an error line)
// speaks of certificates.
func plainRefusal(t *testing.T, who, out string) {
	t.Helper()
	n := strings.Count(out, "nfltr login") // nfltr login, or nfltr login --relay for a relay of your own
	cert := false
	for l := range strings.SplitSeq(strings.ToLower(out), "\n") {
		cert = cert || (strings.Contains(l, "error") && strings.Contains(l, "certificate"))
	}
	if n != 1 || cert {
		t.Errorf("%s past the grace names the sign-in command %d times (want 1) and/or speaks of certificates in its refusal:\n%s", who, n, tail(out, 12))
	}
}

// TestCertsSeamlessSendPipe (make smoke-test-certs-seamless, which builds
// nfltr-send and nfltr-pipe from their repositories' main): their serving
// end holds the machine certificate (nfltr-send send, nfltr-pipe listen),
// so a machine off past its life must serve again with no user command;
// the other end (anonymous) reaches it relayed (--direct off), which needs
// the certificate.
func TestCertsSeamlessSendPipe(t *testing.T) {
	send, pipe := os.Getenv("NFLTR_SEND_BIN"), os.Getenv("NFLTR_PIPE_BIN")
	if send == "" || pipe == "" {
		t.Skip("needs nfltr-send and nfltr-pipe built from github.com/nfltr/nfltr/send and /pipe (make smoke-test-certs-seamless builds them): NFLTR_SEND_BIN, NFLTR_PIPE_BIN")
	}
	t.Parallel() // its own relay and processes
	r := startNF1Relay(t, "NF1_ANON_ENABLED=true")
	relayArgs := []string{"--relay", r.httpAddr()}
	run := func(env []string, bin string, args ...string) *exec.Cmd {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(append(os.Environ(), relaytrust.PinEnv+"="+r.pin), env...)
		return cmd
	}
	// address is the serving end's address file. Its exit before serving
	// is a gap that is closed: the renewal started beside the first
	// connection, which presented the expired certificate, and the relay's
	// refusal ended the command (exit 6). They renew a due certificate
	// before the first connection now, as relay client/machinecred does.
	address := func(t *testing.T, p *proc) string {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			for l := range strings.Lines(p.output()) {
				if strings.HasPrefix(l, "nf1") {
					return writeFile(t, t.TempDir(), "addr", strings.TrimSpace(l)+"\n")
				}
			}
			select {
			case <-p.done:
				t.Fatalf("%s with a certificate past its life exited %d before serving:\n%s", p.name, p.cmd.ProcessState.ExitCode(), tail(p.output(), 5))
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.Fatalf("%s: no address within 60 s\n%s", p.name, tail(p.output(), 20))
		return ""
	}

	t.Run("nfltr-send sender off past its life", func(t *testing.T) {
		m := r.machineEnv(t, "send7")
		age(t, r, m, 30*time.Minute)
		src := writeFile(t, t.TempDir(), "f.txt", "hello send")
		s := startProc(t, "nfltr-send send", run(m, send, append(append([]string{"send", "--once"}, relayArgs...), src)...))
		addr := address(t, s)
		to := t.TempDir()
		recv := startProc(t, "nfltr-send receive", run([]string{noCert(t)}, send, "receive", "--direct", "off", "--to", to, "--address-file", addr))
		if code := recv.exitCode(t, 60*time.Second); code != 0 {
			t.Fatalf("receive: exit %d\n%s\nsender:\n%s", code, tail(recv.output(), 20), tail(s.output(), 20))
		}
		if b, err := os.ReadFile(filepath.Join(to, "f.txt")); err != nil || string(b) != "hello send" {
			t.Fatalf("received %q, %v", b, err)
		}
		renewed(t, m)
	})
	t.Run("nfltr-pipe listener off past its life", func(t *testing.T) {
		m := r.machineEnv(t, "pipe7")
		age(t, r, m, 30*time.Minute)
		lc := run(m, pipe, append([]string{"listen"}, relayArgs...)...)
		lc.Stdin = strings.NewReader("hello pipe")
		l := startProc(t, "nfltr-pipe listen", lc)
		addr := address(t, l)
		dc := run([]string{noCert(t)}, pipe, "dial", "--direct", "off", "--address-file", addr)
		var out strings.Builder
		dc.Stdout = &out
		d := startProc(t, "nfltr-pipe dial", dc)
		if code := d.exitCode(t, 60*time.Second); code != 0 || out.String() != "hello pipe" {
			t.Fatalf("dial: exit %d, stdout %q\n%s\nlistener:\n%s", code, out.String(), tail(d.output(), 20), tail(l.output(), 20))
		}
		renewed(t, m)
	})
}
