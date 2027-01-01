// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"log"
	"sort"
	"time"
)

// A share ends only after its lifetime (the relay's http.share_ttl, or
// --share-ttl) passes with no visit: each visit moves its end, on the relay.
// The agent checks its share
// when the end it last heard of has passed, by asking for it again: the
// relay answers the same code with a later end when it was visited, or a
// new code when it ended. Then the agent reports the link expired
// (OnShareExpired, a log line) and does not use the new code: its
// certificate and E2EE policy are the old link's, and a link nobody knows
// is no link. The command is restarted for a new one.
const (
	shareCheckMin   = time.Second      // never sooner: no busy loop near or past an end
	shareRetryFirst = time.Second      // after a failed check, doubling ...
	shareRetryMax   = 30 * time.Second // ... up to this
)

// shareCheckWait is how long to wait before checking a share that ends at
// expires (a second past it: the relay states the end to the second), or
// after failed consecutive failed checks a doubling retry wait; never
// less than shareCheckMin.
func shareCheckWait(now, expires time.Time, failed int) time.Duration {
	if failed > 0 {
		return min(shareRetryFirst<<min(failed-1, 6), shareRetryMax)
	}
	return max(expires.Sub(now)+time.Second, shareCheckMin)
}

// watchShare checks the share issued as first through issue (the share
// request again) each time its end passes, until ctx ends or the relay
// answers another code: then the share ended and watchShare calls expired
// and returns.
func watchShare(ctx context.Context, first ShareIssueResult, issue func() ShareIssueResult, expired func()) {
	cur, failed := first, 0
	for {
		expires, err := time.Parse(time.RFC3339, cur.Expires)
		if err != nil {
			return // the relay states no end
		}
		timer := time.NewTimer(shareCheckWait(time.Now(), expires, failed))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		next := issue()
		switch {
		case next.URL == "":
			failed++ // RequestShareURL logged why
		case next.Code != first.Code:
			expired()
			return
		default:
			cur, failed = next, 0
		}
	}
}

// renewalConfig is cfg's share request again, with the credentials the
// relay issued (generated ones included), so asking again never rotates
// them.
func renewalConfig(cfg *Config, issued ShareIssueResult) *Config {
	one := *cfg
	if p := issued.Policy; p != nil {
		if p.BasicAuth != "" {
			one.ShareAuth = p.BasicAuth
		}
		if p.BearerToken != "" {
			one.ShareBearer = p.BearerToken
		}
		if len(p.RequiredHeaders) > 0 {
			one.ShareHeaders = nil
			for name, value := range p.RequiredHeaders {
				one.ShareHeaders = append(one.ShareHeaders, name+"="+value)
			}
			sort.Strings(one.ShareHeaders)
		}
	}
	return &one
}

// watchShare watches the share cfg's request issued for as long as the
// run lasts (close ends it).
func (t *tunnelRun) watchShare(cfg *Config, issued ShareIssueResult) {
	if issued.URL == "" {
		return
	}
	again := renewalConfig(cfg, issued)
	onExpired, service := t.cfg.OnShareExpired, cfg.shareService
	t.watches.Add(1)
	go func() {
		defer t.watches.Done()
		watchShare(t.watchCtx, issued, func() ShareIssueResult { return RequestShareURL(t.watchCtx, again) }, func() {
			log.Printf("WARNING: share URL %s expired: no visit within its lifetime; restart the command for a new one", issued.URL)
			if onExpired != nil {
				onExpired(service, issued.URL)
			}
		})
	}()
}
