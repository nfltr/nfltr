// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
)

// openFDs counts the process's open file descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	d := "/proc/self/fd"
	if _, err := os.Stat(d); err != nil {
		d = "/dev/fd" // macOS
	}
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

// A watch of an organisation directory started and stopped again and
// again gives back every descriptor it opened: fsnotify v1.9's kqueue
// Close kept one per watched file open on macOS (the org issuer, which
// nfltr up restarts, leaked the same way).
func TestWatchOrgStartStopLeaksNoFDs(t *testing.T) {
	now := time.Now()
	o := orgmachinetest.New(t, now)
	web := filepath.Join(t.TempDir(), "web")
	o.Enrol(t, web, "web", now, "web")
	cycle := func() {
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			watchOrg(web, func(time.Time) (bool, error) { return false, nil }, time.Hour, stop)
		}()
		time.Sleep(10 * time.Millisecond) // the watch is up
		close(stop)
		<-done
	}
	cycle()
	base := openFDs(t)
	const n = 20
	for range n {
		cycle()
	}
	if got := openFDs(t); got > base+2 {
		t.Fatalf("%d open descriptors after %d watch start/stops, %d before", got, n, base)
	}
}
