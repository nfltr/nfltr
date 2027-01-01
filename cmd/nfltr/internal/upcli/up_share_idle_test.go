// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestUpVisitedSharesOutliveTheirLifetime: the share URL `nfltr up` prints
// for an http service keeps answering while it is visited, past the
// relay's share lifetime (http.share_ttl, a few seconds here), for a
// service run as its own agent and for one under `agent:`.
func TestUpVisitedSharesOutliveTheirLifetime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	const shareTTL = 4 * time.Second
	relay, _ := startTestRelay(t, "HTTP_SHARE_TTL="+shareTTL.String())
	common := Common{Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: orchlocal.ProxyURL(relay.Config)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ha") }))
	t.Cleanup(srv.Close)

	client := shareClient(relay.ProxyPort)
	defer client.CloseIdleConnections()
	for _, c := range []struct{ name, config string }{
		{"own agent", "services:\n  web%[1]d: { http: %[2]q, mode: inspectable }\n"},
		{"agent:", "agent: home%[1]d\nmode: inspectable\nservices:\n  web%[1]d: { http: %[2]q }\n"},
	} {
		// A share whose visits a loaded machine kept a lifetime apart says
		// nothing: then the service runs again, under new names (the relay
		// refuses an agent's name just after it left), for a new share.
		for attempt := 1; ; attempt++ {
			f, err := Load(writeConfig(t, 0o600, fmt.Sprintf(c.config, attempt, srv.URL)), common)
			if err != nil {
				t.Fatal(err)
			}
			before := time.Now()
			rows, stop := startRun(t, 1, func(ctx context.Context, out io.Writer) error { return Run(ctx, f, out, RunOptions{}) })
			served, err := visitPastLifetime(t, client, rows[fmt.Sprintf("web%d", attempt)].Access, before, shareTTL)
			stop()
			if err != nil {
				t.Fatalf("%s share: %v", c.name, err)
			}
			if served {
				break
			}
			if attempt == 10 {
				t.Fatalf("%s share: 10 shares in a row had visits a lifetime apart: the machine is too loaded to judge", c.name)
			}
			t.Logf("%s share: a loaded machine kept its visits a lifetime apart; again with a new share", c.name)
		}
	}
}

// visitPastLifetime visits link, a share issued after issued, every quarter
// lifetime until three lifetimes have passed, and says whether every visit
// was served. A visit that was not served is an error when it came within a
// lifetime of the last served visit (of issued, for the first): its share
// ended although visited. Else a loaded machine kept the visits a lifetime
// apart, and the share's end says nothing: served is false and err nil.
func visitPastLifetime(t *testing.T, client *http.Client, link string, issued time.Time, lifetime time.Duration) (served bool, err error) {
	last := issued // the start of the last served visit
	for end := stalltest.NewDeadline(3 * lifetime); !end.Passed(); {
		sent := time.Now()
		got := get(t, client, link, "")
		if !strings.HasPrefix(got, "200 ha") {
			if gap := time.Since(last); gap < lifetime {
				return false, fmt.Errorf("%s ended %v after the last visit: %s", link, gap.Round(time.Millisecond), got)
			}
			return false, nil
		}
		last = sent
		time.Sleep(time.Until(sent.Add(lifetime / 4)))
	}
	return true, nil
}
