// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// Lines signed by a key the log does not hold are not kept, however many
// a peer sends: the verifier holds what it held, and its next head
// exchange with a peer one entry behind still carries the removal that
// peer lacks.
func TestStrangersLinesAreNotKeptAndDoNotCrowdTheExchange(t *testing.T) {
	t.Parallel()
	o, l, ana := cpOrg(t)
	peerHead, peerN := l.log.Head() // a lagging peer's head: before the removal
	stranger := newKey(t)
	var junk [][]byte
	for i := range 300 {
		junk = append(junk, l.on(stranger, orglog.OpPersonAdd, orglog.PersonAdd{Email: fmt.Sprintf("j%d@acme.com", i)}))
	}
	l.remove(ana)
	_, err := o.ver.TakeLog(l.lines())
	check(t, err)
	removal := l.log.Chain()[len(l.log.Chain())-1]
	before := len(o.ver.LogLines())

	if _, err := o.ver.HoldLog(junk); err == nil {
		t.Error("300 lines of a key the log does not hold were taken without an error")
	}
	if got := len(o.ver.LogLines()); got != before {
		t.Errorf("the verifier holds %d lines, want %d: a stranger's lines were kept", got, before)
	}
	sent := o.ver.GossipLines(peerHead, peerN)
	has := false
	for _, s := range sent {
		has = has || bytes.Equal(s, removal)
	}
	if !has || len(sent) > 2 { // the peer's own head entry, and the removal
		t.Errorf("the exchange with a peer one entry behind sends %d lines, the removal among them: %v; want the removal and no stranger's line", len(sent), has)
	}
}
