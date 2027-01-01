// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/sshhosts"
	"github.com/nfltr/nfltr/internal/adapters/inbound/sshd"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// The words after nfltr ssh are never targets, which hold a slash: a
// machine called add, ls, rm or proxy is reached as before.
func TestSSHWordsAreNoTargets(t *testing.T) {
	t.Parallel()
	for w := range sshSubs {
		if strings.Contains(w, "/") {
			t.Errorf("%q could be a target", w)
		}
		if _, ok := sshSubs[w+"/ssh"]; ok {
			t.Errorf("%s/ssh is no longer a target", w)
		}
	}
}

// An entry is the machine's whose certificate it was made from: the same
// name with another machine id, or with none, is refused with the commands
// that save it again.
func TestSavedEntryIsTheMachinesNotTheNames(t *testing.T) {
	t.Parallel()
	e := sshhosts.Entry{Name: "box", Target: "build-box/ssh", Org: "o-abc", Machine: "m-1", User: "ann"}
	if err := sameMachine(e, nfnet.Info{Instance: "build-box", Machine: "m-1"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"m-2", ""} {
		err := sameMachine(e, nfnet.Info{Instance: "build-box", Machine: id})
		if err == nil || !strings.Contains(err.Error(), "renamed or replaced") ||
			!strings.Contains(err.Error(), ": nfltr ssh rm box, then nfltr ssh add box ann@build-box/ssh --org o-abc") {
			t.Errorf("machine id %q: %v", id, err)
		}
	}
	e.Machine = ""
	if sameMachine(e, nfnet.Info{Instance: "build-box"}) == nil {
		t.Error("an entry with no machine id admits any machine with none")
	}
}

// What an address's entry holds, and what says no to a bad address, never
// shows the address; its host key name changes with the address.
func TestAddressEntryHoldsNoSecret(t *testing.T) {
	t.Parallel()
	entry := func() (sshhosts.Entry, string) {
		a, err := capaddr.New("relay.example", []byte("a key"))
		if err != nil {
			t.Fatal(err)
		}
		e, text, err := addressEntryOf("lab", a.String())
		if err != nil {
			t.Fatal(err)
		}
		return e, text
	}
	e, text := entry()
	other, _ := entry()
	if strings.Contains(e.Address+e.HostKeyAlias, text) || !strings.HasPrefix(text, "nf1") {
		t.Errorf("entry %+v", e)
	}
	if e.HostKeyAlias == other.HostKeyAlias || !strings.HasPrefix(e.HostKeyAlias, "lab.") {
		t.Errorf("host key names %s and %s of two addresses", e.HostKeyAlias, other.HostKeyAlias)
	}
	if _, _, err := addressEntryOf("lab", text[:len(text)-1]); err == nil || strings.Contains(err.Error(), text[:40]) {
		t.Errorf("a cut address: %v", err)
	}
	if _, _, err := machineEntry("lab", text, ""); err == nil || strings.Contains(err.Error(), text) || !strings.Contains(err.Error(), "--address-file") {
		t.Errorf("an address as an argument: %v", err)
	}
}

// The SSH server tells who got no shell the same next step nfltr ssh does,
// and nfltr ssh does not say it twice.
func TestServerSaysTheNextStep(t *testing.T) {
	t.Parallel()
	own := sshDenied(sshd.Caller{Machine: "laptop"}, "build-box", "ssh")
	if !strings.Contains(own, "\n  nfltr access allow laptop build-box/ssh\n") {
		t.Errorf("own organisation's machine: %s", own)
	}
	foreign := sshDenied(sshd.Caller{Machine: "laptop", Foreign: true}, "build-box", "ssh")
	if strings.Contains(foreign, "access allow") || !strings.Contains(foreign, "SSH key only") {
		t.Errorf("another organisation's machine: %s", foreign)
	}
	for _, said := range []string{own, foreign} {
		if got := sshDeniedHint(said+"\nt@box: Permission denied (publickey,keyboard-interactive).\n", "laptop", "build-box", "ssh"); got != "" {
			t.Errorf("said twice: %s", got)
		}
	}
}
