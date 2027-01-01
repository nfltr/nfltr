// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/sha256"
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// endedCalls is a set of at most endedCallsMax transaction ids, the least
// recently added forgotten first. It keeps an id's hash, not the id, whose
// length its sender chose. The zero value is empty and holds no storage.
type endedCalls struct {
	mu  sync.Mutex
	ids *simplelru.LRU[[sha256.Size]byte, struct{}]
}

func (e *endedCalls) add(id string) {
	k := sha256.Sum256([]byte(id))
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ids == nil {
		e.ids, _ = simplelru.NewLRU[[sha256.Size]byte, struct{}](endedCallsMax, nil) // errors only on a size < 1
	}
	e.ids.Add(k, struct{}{})
}

func (e *endedCalls) has(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ids != nil && e.ids.Len() > 0 && e.ids.Contains(sha256.Sum256([]byte(id)))
}

func (e *endedCalls) remove(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ids != nil && e.ids.Len() > 0 {
		e.ids.Remove(sha256.Sum256([]byte(id)))
	}
}

func (e *endedCalls) len() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ids == nil {
		return 0
	}
	return e.ids.Len()
}
