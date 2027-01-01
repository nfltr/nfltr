// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dgram

// minAnswers is how many answers an association always holds, however few
// flows its Config allows.
const minAnswers = 64

// answersFull reports whether as many control frames wait for the stream as
// this side may have flows (a.mu held): an open is then refused with no
// answer. With a close of each flow it took, it holds at most twice that. A
// client that reads its answers never owes this many; one that lost an
// answer drops that flow's datagrams until its idle timer ends the flow, as
// any overflow here is a drop.
func (a *assoc) answersFull() bool { return a.control >= max(a.cfg.MaxFlows, minAnswers) }
