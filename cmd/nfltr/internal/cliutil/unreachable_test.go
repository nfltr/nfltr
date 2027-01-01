// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// A relay that does not answer is said in words with the commands that
// check and change it, not as Go's dial error (`nfltr services: Get
// "https://…/api/v1/presence/agents": dial tcp …: connection refused`).
func TestRelayUnreachableNamesTheFix(t *testing.T) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t)))
	_, refused := http.Get("http://" + addr + "/api/v1/presence/agents") //nolint:noctx // a closed port
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr, nil)
	_, timedOut := http.DefaultClient.Do(req)
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"refused": {refused, "not running"},
		"timeout": {timedOut, "did not answer"},
	} {
		got := RelayUnreachable(tc.err, addr)
		if got == nil || !strings.Contains(got.Error(), tc.want) || !strings.Contains(got.Error(), "nfltr status") || !strings.Contains(got.Error(), addr) {
			t.Errorf("%s: %v", name, got)
		}
		if strings.Contains(got.Error(), "dial tcp") || strings.Contains(got.Error(), "Get \"") {
			t.Errorf("%s: Go's error text: %v", name, got)
		}
	}
	other := errors.New("HTTP 500: boom")
	if got := RelayUnreachable(other, addr); got != other {
		t.Errorf("a relay answer changed: %v", got)
	}
	if RelayUnreachable(nil, addr) != nil {
		t.Error("nil became an error")
	}
}
