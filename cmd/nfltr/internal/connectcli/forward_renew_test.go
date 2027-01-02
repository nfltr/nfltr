// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"net"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// nfltr forward runs for as long as its endpoint is up and presents
// the machine certificate on every session (account mode): it renews the
// certificate while it runs, as nfltr up does (it never did,
// so a forward outliving its certificate's lifetime lost the relay).
func TestForwardRenewsTheMachineCertificate(t *testing.T) {
	//serial: sets the process environment (t.Setenv), which the command reads
	t.Setenv("NFLTR_API_KEY", "")
	machinetest.Enrolled(t, "127.0.0.1")
	taken, err := net.Listen("tcp", "127.0.0.1:0") // the endpoint's bind fails: the command returns
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close() //nolint:errcheck
	if code := ForwardCmd([]string{"--server", "127.0.0.1:1", "--open-timeout", "200ms", "--listen", taken.Addr().String(), "home/db"}); code == 0 {
		t.Fatal("forward on a taken port exited 0")
	}
	if mc := machinecli.ForRelay("127.0.0.1:1"); mc == nil || !mc.Renewing() {
		t.Fatal("nfltr forward did not renew the machine certificate its sessions present")
	}
}
