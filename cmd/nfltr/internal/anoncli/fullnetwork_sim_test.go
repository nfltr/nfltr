// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestReceiveOnAFullNetwork: every device here is one address to the relay,
// as behind a carrier's NAT. With the most senders waiting that one address
// may have, nfltr send there is told the network's limit and nfltr receive
// there still gets its files.
func TestReceiveOnAFullNetwork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := anonshare.DefaultLimits
		lim.Sessions, lim.PerHour = 200, 1000 // 50 waiting senders an address
		f := simRelay(t, "r1.sim", lim, nil)
		src, to := tree(t), t.TempDir()
		_, code, _, sent := startSend(t, []string{"--relay", f.Host, src}, false)
		for i := range 49 {
			if _, err := f.RV.Open(anonshare.KindShare, netip.MustParseAddr("127.0.0.1"), 0); err != nil {
				t.Fatalf("waiting sender %d: %v", i+2, err)
			}
		}
		late := newTerm(t, "", false)
		if c := sendCmd([]string{"--relay", f.Host, src}, late.io); c != 1 || !strings.Contains(late.err.String(), "at most 50") {
			t.Fatalf("a 51st waiting sender: %d %s", c, late.err)
		}
		r := newTerm(t, "", false)
		if c := receiveCmd([]string{"--yes", "--relay", f.Host, "--to", to, code}, r.io); c != 0 {
			t.Fatalf("a receiver on the full network: %d %s", c, r.err)
		}
		if c := wait(t, sent); c != 0 {
			t.Fatalf("its sender: %d", c)
		}
		for _, name := range []string{"a.txt", "2026/big.bin"} {
			want, err := os.ReadFile(filepath.Join(src, name))
			must(t, err)
			if got, err := os.ReadFile(filepath.Join(to, "photos", name)); err != nil || string(got) != string(want) {
				t.Fatalf("%s arrived as %d bytes, %v; want %d", name, len(got), err, len(want))
			}
		}
	})
}
