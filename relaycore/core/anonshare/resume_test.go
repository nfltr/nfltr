// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"sync"
)

// reconBox is a Mailbox whose carrier reconnects when the test says
// (Reconnecter).
type reconBox struct {
	Mailbox
	mu  sync.Mutex
	gen uint64
	ch  chan struct{}
}

func (b *reconBox) Reconnects() (uint64, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gen, b.ch
}

func (b *reconBox) reconnect() {
	b.mu.Lock()
	b.gen++
	close(b.ch)
	b.ch = make(chan struct{})
	b.mu.Unlock()
}
