// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgenrol

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// TestWatchDirSeesALogAppendedInPlace: another process appends to the audit
// log and the member log (nfltr org token, a revoke) without a rename, which
// changes no entry of the directory.
func TestWatchDirSeesALogAppendedInPlace(t *testing.T) {
	t.Parallel()
	for _, name := range []string{orgissuer.LogFile, orgissuer.MemberLogFile} {
		dir := t.TempDir()
		check(t, os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600))
		wake, stop := watchDir(dir, quiet())
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_APPEND, 0)
		check(t, err)
		_, err = f.WriteString("{}\n")
		check(t, err)
		check(t, f.Close())
		<-wake // go test's -timeout is the bound
		stop()
	}
}

// TestARunningIssuerMakesNoDirectory: nfltr join moves the directory of an
// organisation of one away under the running daemon, and the watch says at
// once that its files are gone. A round then must not make the directory
// again: the join renames the joined organisation to that path.
func TestARunningIssuerMakesNoDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "org")
	s := &service{Service: Service{Dir: dir, Logger: quiet()}}
	err := s.with(func(*orgpki.Issuer, *orgissuer.Store) error { t.Error("a round without an organisation"); return nil })
	if !errors.Is(err, orgissuer.ErrNoOrganisation) {
		t.Errorf("a round: %v", err)
	}
	s.maintained(err, time.Now())
	if _, err := ReadAudit(dir, time.Now()); !errors.Is(err, orgissuer.ErrNoOrganisation) {
		t.Errorf("the audit: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the directory is there again: %v", err)
	}
}
