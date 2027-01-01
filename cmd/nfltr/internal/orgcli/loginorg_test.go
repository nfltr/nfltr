// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// relayFunc is a relay account's API as one function.
type relayFunc func(method, path string, out any) error

func (relayFunc) RelayName() (string, error) { return "relay.example.com", nil }

func (f relayFunc) Do(method, path string, _, out any) error { return f(method, path, out) }

// nfltr login's organisation of one is nfltr org init with no
// flags: this machine joins it, nfltr machines add's default
// group is the organisation's and nfltr org status exits 0.
func TestLoginInitMakesAnOrganisationOfOne(t *testing.T) {
	h := newHarness(t)
	h.setNow(time.Now())
	box := newMemBox()
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return box, nil }
	h.env.self = func() (string, error) { return "laptop", nil }
	rec := filepath.Join(h.home, "nfltr-recovery", recoveryFile)
	code, out, errs := h.run("", "init")
	if code != 0 || !strings.Contains(out, "this machine (laptop) is in it") || !strings.Contains(out, "The recovery key is in "+rec+": move it offline now") {
		t.Fatalf("init: exit %d\n%s%s", code, out, errs)
	}
	if code, _, errs := h.run("", "token", "--name", "work-laptop", "--group", "all"); code != 0 {
		t.Fatalf("a code in nfltr machines add's default group: exit %d\n%s", code, errs)
	}
	// The service init installs (nfltr daemon) serves the issuer: it holds
	// the serve lock, then publishes (its first round's root). Waited for
	// on the mailbox, not by polling orgenrol.Serving, whose probe of the
	// lock is what a starting issuer can take for another server.
	box.mu.Lock()
	before := box.seq
	box.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = transportcli.OrgIssuer(h.env.dir, box, slog.New(slog.NewTextHandler(io.Discard, nil)), h.env.now).Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for {
		box.mu.Lock()
		published, wake := box.seq > before, box.wake
		box.mu.Unlock()
		if published {
			break
		}
		select {
		case <-wake:
		case <-done:
			t.Fatalf("the issuer stopped: %v", runErr)
		case <-time.After(time.Minute):
			t.Fatal("the issuer published nothing")
		}
	}
	if code, out, errs := h.run("", "status"); code != 0 {
		t.Fatalf("status after the login's init: exit %d\n%s%s", code, out, errs)
	}
}

// AccountOrg reads the relay's GET of the bind: its org_id, "" for none;
// a relay that names no org_id is an error (the account may hold one).
func TestAccountOrg(t *testing.T) {
	for _, c := range []struct {
		name, body, want string
		err              bool
	}{
		{name: "none", body: `{"account":"a","org_id":""}`},
		{name: "one", body: `{"account":"a","org_id":"o-1"}`, want: "o-1"},
		{name: "older relay", body: `{"account":"a"}`, err: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := accountOrg(relayFunc(func(method, path string, out any) error {
				if method != http.MethodGet || path != orgBindPath {
					t.Fatalf("%s %s", method, path)
				}
				return json.Unmarshal([]byte(c.body), out)
			}))
			if got != c.want || (err != nil) != c.err {
				t.Fatalf("%q, %v", got, err)
			}
		})
	}
	if _, err := accountOrg(relayFunc(func(string, string, any) error { return errors.New("down") })); err == nil {
		t.Fatal("a relay error is no organisation")
	}
}
