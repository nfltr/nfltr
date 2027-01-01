// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// at gives tm's command the env e: another machine than t's.
func (tm *tterm) at(e *env) *tterm {
	was := tm.io.interruptAfter
	tm.io.interruptAfter = func(c context.Context) (context.Context, context.CancelFunc) {
		ctx, stop := was(c)
		return withEnv(ctx, e), stop
	}
	return tm
}

// noRelay fails t when s, a local share's words, names a relay or the
// internet otherwise than to say that none answered.
func noRelay(t *testing.T, who, s string) {
	t.Helper()
	s = strings.Replace(s, "No share relay answered, so this code", "", 1)
	if l := strings.ToLower(strings.Replace(s, "--relay-only", "", 2)); strings.Contains(l, "relay") || strings.Contains(l, "internet") {
		t.Errorf("%s says: %s", who, s)
	}
}

// TestLocalCommands: with no relay to reach, nfltr send prints a code that
// works on this network, with no link to open, and nfltr receive takes it;
// what goes wrong names the next step and no relay.
func TestLocalCommands(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{Loss: .03}, 24<<20)
		start := func() (*tterm, string, <-chan int) {
			tm := newTerm(t, "", false)
			tm.io.showLink = true
			done := make(chan int, 1)
			go func() { done <- sendCmd([]string{l.src}, tm.io) }()
			for range 100 {
				if m := codeRE.FindStringSubmatch(tm.out.String()); m != nil {
					return tm, m[1], done
				}
				sleepIn(100 * time.Millisecond)
			}
			t.Fatalf("no code: %s%s", tm.out, tm.err)
			return nil, "", nil
		}
		receive := func(args ...string) (*tterm, int) {
			tm := newTerm(t, "", false).at(l.renv)
			return tm, receiveCmd(append([]string{"--yes"}, args...), tm.io)
		}
		s, code, sent := start()
		if out := s.out.String(); !strings.HasPrefix(code, "L370-") || strings.Contains(out, "https://") || !strings.Contains(out, "works only on this network") || !strings.Contains(out, "nfltr receive "+code) {
			t.Errorf("nfltr send says: %s", out)
		}
		dir := t.TempDir()
		if r, rc := receive("--to", dir, code); rc != 0 {
			t.Fatalf("receive: %s", r.err)
		}
		if rc := <-sent; rc != 0 {
			t.Fatalf("send: %s", s.err)
		}
		same(t, l.src, filepath.Join(dir, "photos"))
		noRelay(t, "the sender", s.out.String()+s.err.String())

		for _, c := range []struct {
			args []string
			want string
		}{
			{[]string{"--relay-only", code}, "run nfltr receive again without --relay-only"},
			{[]string{"L99990-memory-toast-beyond"}, "another network than this device's: join the Wi-Fi the sender is on, then try the code again; the code is still unused"},
			{[]string{code}, "a guest Wi-Fi may keep its devices apart, so use another one; the code is still unused"},
		} {
			r, rc := receive(append(c.args, "--to", dir)...)
			if rc != 1 || !strings.Contains(r.err.String(), c.want) {
				t.Errorf("%v: %d %s, want %q", c.args, rc, r.err, c.want)
			}
			noRelay(t, strings.Join(c.args, " "), r.err.String())
		}

		// The network goes in the transfer.
		s, code, sent = start()
		tm := newTerm(t, "", false).at(l.renv)
		got := make(chan int, 1)
		go func() { got <- receiveCmd([]string{"--yes", "--to", t.TempDir(), code}, tm.io) }()
		for !strings.Contains(s.out.String(), "connected") {
			sleepIn(5 * time.Millisecond)
		}
		sleepIn(100 * time.Millisecond)
		l.w.SetDown(true)
		if a, b := <-sent, <-got; a != 1 || b != 1 {
			t.Errorf("the network went: send %d, receive %d", a, b)
		}
		for who, tm := range map[string]*tterm{"the sender": s, "the receiver": tm} {
			if !strings.Contains(tm.err.String(), "the connection to the other device on this network was lost") {
				t.Errorf("%s says: %s", who, tm.err)
			}
			noRelay(t, who, tm.err.String())
		}
		l.w.SetDown(false)

		n := *tenv(t).lan.Load()
		n.Allowed = refused
		tenv(t).lan.Store(&n)
		tm = newTerm(t, "", false)
		if rc := sendCmd([]string{l.src}, tm.io); rc != 1 || !strings.Contains(tm.err.String(), "allow it there, then try again; nothing was shared") {
			t.Errorf("refused by the system: %d %s", rc, tm.err)
		}
		l.quiet(t)
	})
}

// TestLocalEndWords: each end of a share that would name a relay is the
// lost connection when the share is local; the others stay.
func TestLocalEndWords(t *testing.T) {
	t.Parallel()
	lost := ErrConnLost{errors.New("reset")}
	for _, err := range []error{lost, ErrNetworkDead{lost}, ErrReceiverGone, ErrSenderGone, ErrRelayGone, anonshare.ErrClaimLost, ErrKept{Err: lost, Bytes: 5}} {
		got := localEnd(err)
		if !errors.Is(got, ErrLocalLost) || errors.As(err, new(ErrKept)) != errors.As(got, new(ErrKept)) {
			t.Errorf("%v: %v", err, got)
		}
		noRelay(t, err.Error(), got.Error())
	}
	for _, err := range []error{anonshare.ErrDeclined, anonshare.ErrExpired, anonshare.ErrWrongGuess, ErrUnconfirmed} {
		if got := localEnd(err); got != err {
			t.Errorf("%v became %v", err, got)
		}
		noRelay(t, "a local share", err.Error())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	noRelay(t, "a cancel nobody heard", localRecvErr(ctx, untoldIf(true, ctx.Err()), true).Error())
}

// TestCommandsUseTheLocalNetwork: nfltr send and nfltr receive have it on
// without a switch, and leave what UseLocalNetwork chose.
func TestCommandsUseTheLocalNetwork(t *testing.T) {
	//serial: the process's own settings, which the commands change
	was, chosen := procEnv.lan.Load(), localChosen.Load()
	defer func() { procEnv.lan.Store(was); localChosen.Store(chosen) }()
	none, err := os.Open(os.DevNull) // receive with no code reads its input: one that stays open would hold the test for ever
	if err != nil {
		t.Fatal(err)
	}
	in := os.Stdin
	os.Stdin = none
	defer func() { os.Stdin = in; _ = none.Close() }()
	for name, cmd := range map[string]func([]string) int{"send": SendCmd, "receive": ReceiveCmd} {
		procEnv.lan.Store(nil)
		localChosen.Store(false)
		if rc := cmd(nil); rc != 2 || !LocalNetwork() {
			t.Errorf("nfltr %s: %d, on %v", name, rc, LocalNetwork())
		}
		UseLocalNetwork(nil)
		if cmd(nil); LocalNetwork() {
			t.Errorf("nfltr %s turned on what was turned off", name)
		}
	}
}
