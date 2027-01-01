// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// switches are the words a held list may say of feature, and whether it is
// on then: only its own name turns it off.
func switches(feature string) map[string]struct {
	off []string
	on  bool
} {
	var others []string
	for _, f := range relaylist.Features() {
		if f != feature {
			others = append(others, f)
		}
	}
	return map[string]struct {
		off []string
		on  bool
	}{
		"nothing off":        {nil, true},
		"the others off":     {others, true},
		"an unknown one off": {[]string{"a-later-one", feature + "s", ""}, true},
		"off":                {[]string{"a-later-one", feature}, false},
	}
}

// TestSwitchLocalNetwork (mutant switch-local-ignored): a list that turns the
// local network off leaves a share as it is without the feature: no relay is
// ErrNoRelay, no socket opens, and a code of the local network is a newer
// version's. Any other list, and none, leave the feature on.
func TestSwitchLocalNetwork(t *testing.T) {
	t.Parallel()
	const code = "L370-memory-toast-beyond"
	for name, sw := range switches(relaylist.FeatureLocalNetwork) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLocalLab(t, simnet.DatagramFaults{}, 0)
				k := tenv(t).relays.held()
				k.Off = sw.off
				tenv(t).useList(k)
				o, err := Share(WithLocalNetwork(l.send), "", []string{l.src})
				_, perr := tenv(t).parseTarget("", code)
				if sw.on {
					must(t, err)
					must(t, perr)
					if !o.Local {
						t.Error("the share is not local")
					}
					must(t, o.Close())
					return
				}
				if !errors.As(err, new(ErrNoRelay)) || !errors.Is(perr, anonshare.ErrUpdate) {
					t.Errorf("share: %v, want ErrNoRelay; code: %v, want ErrUpdate", err, perr)
				}
				if _, err := Share(l.send, "", []string{l.src}); !errors.As(err, new(ErrNoRelay)) {
					t.Errorf("a share that finds no relay: %v, want ErrNoRelay", err)
				}
				if n := l.w.Opened(); n != 0 {
					t.Errorf("%d sockets opened on the local network", n)
				}
			})
		})
	}
	t.Run("no list", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			l := newLocalLab(t, simnet.DatagramFaults{}, 0)
			tenv(t).relays = &relaySource{e: tenv(t).env, dir: t.TempDir()}
			o, err := Share(WithLocalNetwork(l.send), "", []string{l.src})
			must(t, err)
			if !o.Local {
				t.Error("the share is not local")
			}
			must(t, o.Close())
		})
	})
}

// TestSwitchLeavesAShareUnderWay: a list that comes while a share is open or
// waits for its receiver's answer changes nothing in it.
func TestSwitchLeavesAShareUnderWay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLocalLab(t, simnet.DatagramFaults{}, 1<<20)
		o, done := l.share(t, l.send, nil)
		in := l.claim(t, o.Code)
		var told atomic.Int64
		in.OnVerified = func(_ int, _ string, from, to int64) { told.Add(to - from) }
		for _, e := range []*env{tenv(t).env, l.renv} {
			k := e.relays.held()
			k.Off = relaylist.Features()
			e.useList(k)
		}
		dir := t.TempDir()
		_, err := in.Accept(l.recv, dir, nil)
		must(t, err)
		must(t, <-done)
		same(t, l.src, filepath.Join(dir, "photos"))
		if told.Load() < 1<<20 {
			t.Errorf("%d bytes told while the rest arrives", told.Load())
		}
		l.quiet(t)
	})
}

// TestSwitchCopyBehind (mutant switch-behind-ignored): a list that turns it
// off has the app told of no range, and every file arrives all the same.
func TestSwitchCopyBehind(t *testing.T) {
	t.Parallel()
	for name, sw := range switches(relaylist.FeatureCopyBehind) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				k := tenv(t).relays.held()
				k.Off = sw.off
				tenv(t).useList(k)
				src := tree(t)
				s := l.send(t, src)
				in := l.claim(t, s.o.Code)
				var told atomic.Int64
				in.OnVerified = func(_ int, _ string, from, to int64) { told.Add(to - from) }
				dir := t.TempDir()
				_, err := in.Accept(l.ctx, dir, nil)
				must(t, err)
				must(t, <-s.done)
				same(t, src, filepath.Join(dir, "photos"))
				if (told.Load() > 0) != sw.on {
					t.Errorf("%d bytes told, want some: %v", told.Load(), sw.on)
				}
			})
		})
	}
}

// TestSwitchedOffStaysOff: a feature a list turned off comes back only by a
// newer list. An older one served again, one another key signed, a list host
// that is down, a restart and the list's own expiry leave it off; a list that
// does not verify turns nothing off either.
func TestSwitchedOffStaysOff(t *testing.T) {
	t.Parallel()
	off := func(l relaylist.List) relaylist.List {
		l.Off = []string{relaylist.FeatureLocalNetwork}
		return l
	}
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	forged, _, _ := startList(t, off(list(90, rl(5, "a.example", 1))))
	is := func(when string, want bool) {
		t.Helper()
		if got := current(t).IsOff(relaylist.FeatureLocalNetwork); got != want {
			t.Fatalf("%s: off %v, want %v", when, got, want)
		}
	}
	restart := func() { tenv(t).relays = &relaySource{e: tenv(t).env, dir: tenv(t).relays.dir} }
	older := s.file
	is("a list with nothing off", false)
	s.setRaw(forged.file, http.StatusOK)
	is("another key's list", false)
	s.set(t, off(list(20, rl(5, "a.example", 1))))
	is("the newer list", true)
	s.setRaw(older, http.StatusOK)
	is("the older list again", true)
	restart()
	is("the older list after a restart", true)
	forged.set(t, list(91, rl(5, "a.example", 1)))
	s.setRaw(forged.file, http.StatusOK)
	is("another key's list with nothing off", true)
	s.setRaw(nil, http.StatusBadGateway)
	s.advance(30 * 24 * time.Hour)
	restart()
	is("expired, and its host down", true)
	fresh := list(21, rl(5, "a.example", 1))
	fresh.Expires = listT0.Add(31 * 24 * time.Hour)
	s.setRaw(nil, http.StatusOK)
	s.set(t, fresh)
	is("a newer list with nothing off", false)
}

// TestHeldListNeverWaits: a share that starts, or a code that is read, while
// another share fetches the list from a host that says nothing takes the
// list held at once.
func TestHeldListNeverWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		simListServer(t, list(10, rl(5, "a.example", 1)))
		current(t)
		ln, err := simNet(t).Listen("silent.sim:80") // it takes connections and says nothing
		must(t, err)
		defer ln.Close() //nolint:errcheck
		tenv(t).listURL = "http://silent.sim:80/relays.v2.json"
		done := make(chan struct{})
		go func() { defer close(done); current(t) }()
		synctest.Wait()
		at := time.Now()
		if l := tenv(t).relays.held(); l.Seq != 10 || time.Since(at) != 0 {
			t.Errorf("seq %d after %v, want 10 at once", l.Seq, time.Since(at))
		}
		select {
		case <-done:
			t.Error("the fetch ended: nothing was under way")
		default:
		}
		<-done
	})
}
