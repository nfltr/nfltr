// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package keyfile

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"sync"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// KeyRecord holds metadata about a machine of the file.
type KeyRecord struct {
	MachineID identity.MachineID `json:"machine_id"`
	Name      string             `json:"name"`
	Account   identity.MachineID `json:"account"`              // its account (Machine.AccountOf)
	KeyPrefix string             `json:"key_prefix"`           // its key's SHA-256 prefix, for identification
	CreatedAt time.Time          `json:"created_at,omitempty"` // its enrolment (zero: read from the file)
}

// KeyManager adds, persists and revokes the key file's machines. It
// manages both the in-memory Store and the on-disk key file. It is safe for
// concurrent use; its writes to the file are serialised.
type KeyManager struct {
	mu       sync.Mutex
	store    *Store
	filePath string
	records  map[identity.MachineID]KeyRecord
	logger   *slog.Logger
	onRevoke func(subject string)
}

// OnRevoke sets what Revoke and Reload call after they removed a machine's
// key, with its subject (the machine id: the relay ends its connections).
func (km *KeyManager) OnRevoke(fn func(subject string)) {
	km.mu.Lock()
	defer km.mu.Unlock()
	km.onRevoke = fn
}

// NewKeyManager creates a key manager backed by the given file and live store.
// If the store is nil, a new empty store is created.
func NewKeyManager(filePath string, store *Store, logger *slog.Logger) *KeyManager {
	if store == nil {
		store = NewStore()
	}
	km := &KeyManager{
		store:    store,
		filePath: filePath,
		records:  make(map[identity.MachineID]KeyRecord),
		logger:   logger,
	}
	store.mu.RLock()
	for key, m := range store.keys {
		km.records[m.ID] = fileRecord(m, key)
	}
	store.mu.RUnlock()
	return km
}

// fileRecord is the record of a line read from the file: its hash's prefix.
func fileRecord(m Machine, hash [32]byte) KeyRecord {
	return KeyRecord{MachineID: m.ID, Name: m.Name, Account: m.AccountOf(), KeyPrefix: hex.EncodeToString(hash[:4]) + "..."}
}

// accountOfMember is the account of the machine member names (its id, or
// a name only one machine of the file holds); km.mu held. A machine the
// file does not hold is refused (spec/KeyAccount.tla AccountRooted).
func (km *KeyManager) accountOfMember(member string) (identity.MachineID, error) {
	if r, ok := km.records[identity.MachineID(member)]; ok {
		return r.Account, nil
	}
	var found []KeyRecord
	for _, r := range km.records {
		if r.Name == member {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("keyfile: --account %q: no such machine in the key file%s", member, km.someNames())
	case 1:
		return found[0].Account, nil
	}
	return "", fmt.Errorf("keyfile: --account %q: %d machines have that name; give its machine id", member, len(found))
}

// someNames names up to five machines of the file, for a refusal of a name
// it does not hold ("" when it holds none); km.mu held.
func (km *KeyManager) someNames() string {
	var names []string
	for _, r := range km.records {
		if r.Name != "" && !slices.Contains(names, r.Name) {
			names = append(names, r.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	more := ""
	if n := len(names) - 5; n > 0 {
		names, more = names[:5], fmt.Sprintf(" and %d more", n)
	}
	return ", which holds " + strings.Join(names, ", ") + more
}

// Revoke removes machine id's line from the on-disk key file, durably,
// and then from the live store, ending its connections. A write that fails
// is returned with the machine unchanged (live and in the file), so the
// caller's failure is true and a restart cannot bring the machine back
// after a revoke that returned nil; the revoke can be run again.
func (km *KeyManager) Revoke(id identity.MachineID) error {
	km.mu.Lock()
	defer km.mu.Unlock()

	if _, exists := km.records[id]; !exists {
		return fmt.Errorf("no machine %q in the key file", id)
	}
	if err := km.setLine(id, ""); err != nil {
		return fmt.Errorf("persist revocation (the machine is still enrolled; run the revoke again): %w", err)
	}
	km.store.Remove(id)
	if km.onRevoke != nil {
		km.onRevoke(string(id))
	}
	delete(km.records, id)
	km.logger.Info("security: revoked machine", "machine_id", id)
	return nil
}

// List returns the file's machines.
func (km *KeyManager) List() []KeyRecord {
	km.mu.Lock()
	defer km.mu.Unlock()

	records := make([]KeyRecord, 0, len(km.records))
	for _, r := range km.records {
		records = append(records, r)
	}
	return records
}

// appendLine appends machine m's line for hash h to the key file.
func (km *KeyManager) appendLine(m Machine, h [32]byte) error {
	if km.filePath == "" {
		return nil // no file persistence (a test's store)
	}
	return editFile(km.filePath, func(lines []string) []string { return append(lines, m.line(h)) })
}

// setLine makes machine id's line in the key file line ("" removes it).
func (km *KeyManager) setLine(id identity.MachineID, line string) error {
	if km.filePath == "" {
		return nil
	}
	return editFile(km.filePath, func(lines []string) []string {
		lines = dropMachine(lines, id)
		if line != "" {
			lines = append(lines, line)
		}
		return lines
	})
}
