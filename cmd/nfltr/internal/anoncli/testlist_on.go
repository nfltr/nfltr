// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package anoncli

import (
	"os"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share/lan"
)

// A test-tagged nfltr with NFLTR_TEST_RELAY_LIST=<host>[,<host>...] uses
// a relay list naming the test's relays as relays 1, 2, ...
// (code_relay_digits 2), as if fetched and verified: a share code names
// its relay by the list's id, and a test never fetches the
// published list. The released nfltr has no such switch.
func init() {
	testNF1()
	v := os.Getenv("NFLTR_TEST_RELAY_LIST")
	if v == "" {
		return
	}
	// A test's shares stay off the network of the machine it runs on, unless
	// it asks.
	if os.Getenv("NFLTR_TEST_LOCAL_NETWORK") == "1" {
		UseLocalNetwork(&lan.Net{})
	} else {
		UseLocalNetwork(nil)
	}
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2}
	for i, h := range strings.Split(v, ",") {
		l.Relays = append(l.Relays, relaylist.Relay{ID: i + 1, URL: "https://" + h, Region: "test", Weight: 1})
	}
	UseList(l)
}

// A test-tagged nfltr with NFLTR_TEST_NF1=<relay host:port> carries every
// share's transfer on that nf1 relay (a lab's, its agent link on the same
// port; plaintext when NFLTR_TEST_NF1_PLAINTEXT=1, else verified as
// nf1Config does, the relay pin included), whatever share relay holds its
// box: nf1Config maps a share relay to the nf1 relay on its own host,
// which a lab whose nf1 relay is another does not fit. It moves only the
// relay: the path stays the command's (direct unless --relay-only), as
// released.
func testNF1() {
	host := strings.TrimSpace(os.Getenv("NFLTR_TEST_NF1"))
	if host == "" {
		return
	}
	plain := os.Getenv("NFLTR_TEST_NF1_PLAINTEXT") == "1"
	procEnv.nf1Relay = func(string) nfnet.Config {
		c := nfnet.Config{Relay: host, Plaintext: plain}
		if !plain {
			c.RelayTLS = procEnv.relayTLS()
		}
		return c
	}
}
