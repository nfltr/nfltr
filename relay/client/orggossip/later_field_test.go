// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orggossip

import (
	"encoding/json"
	"errors"
	"net"
	"testing"
)

// later is the first frame of an end of a later release: this one's, and a
// field this release does not know (a credential that is presented where it
// is used).
type later struct {
	Gossip
	Credential []byte `json:"credential"`
}

// The first frame of a session's head exchange carries a field this release
// does not know, at either end: it is passed over, and the exchange goes on
// as without it, so a later release adds one with no change of the
// session's form. The frame is inside the session's TLS (so the field is
// authenticated as the session is) and bounded by maxGossipFrame. A field
// that must not be passed over is asked for by the session's protocol name
// (agent TestOrgSessionMarkedNameIsRefusedByAnOlderAgent).
func TestLaterFieldIsPassedOver(t *testing.T) {
	t.Parallel()
	cred := make([]byte, 16<<10)
	for name, theirs := range map[string]Gossip{"the same head": {Head: "h", N: 3}, "another head": {Head: "h4", N: 4}} {
		for _, server := range []bool{false, true} { // which end this release is
			t.Run(name+map[bool]string{false: ", this release dials", true: ", this release serves"}[server], func(t *testing.T) {
				t.Parallel()
				mine := &fake{g: Gossip{Head: "h", N: 3}}
				us := func(c net.Conn) error {
					_, err := ExchangeHeads(c, mine, server, func() error { return nil })
					return err
				}
				them := func(c net.Conn) error {
					var peer Gossip
					if err := exchange(c, later{theirs, cred}, &peer); err != nil || theirs.Head == "h" {
						return err
					}
					var in gossipEntries
					if err := exchange(c, gossipEntries{Entries: [][]byte{[]byte("e4")}}, &in); err != nil {
						return err
					}
					if server { // they dialled: the verdict is theirs to read
						var v gossipVerdict
						if err := readFrame(c, &v); err != nil {
							return err
						}
						if v.Refused != "" {
							return errors.New(v.Refused)
						}
						return nil
					}
					return writeFrame(c, gossipVerdict{})
				}
				srv, cli := them, us
				if server {
					srv, cli = us, them
				}
				if cerr, serr := pipe(t, srv, cli); cerr != nil || serr != nil {
					t.Fatalf("client %v, server %v", cerr, serr)
				}
				if took := len(mine.took) == 1; took != (theirs.Head != "h") {
					t.Fatalf("this end took %q", mine.took)
				}
			})
		}
	}
	// The bound: a field larger than the frame is refused, never read.
	b, err := json.Marshal(later{Gossip{}, make([]byte, maxGossipFrame)})
	if err != nil || len(b) <= maxGossipFrame {
		t.Fatal(len(b), err)
	}
	if err := writeFrame(nil, json.RawMessage(b)); err == nil {
		t.Fatal("a frame over the bound was written")
	}
}
